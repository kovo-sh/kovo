/**
 * Has a worker build a release and brings it here. The devbox sends the commit's files itself, so the worker needs no
 * access to the repository, and nothing is installed or built on the devbox.
 */
import { spawnSync } from 'node:child_process'
import {
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readlinkSync,
  renameSync,
  rmSync,
} from 'node:fs'
import { join } from 'node:path'
import { matching, object, type Read } from '../json-shape.ts'
import { RSYNC_SHELL, rsyncPath, SSH_OPTIONS } from '../remote.ts'
import { COMMIT, readRelease } from '../server/release.ts'
import { childEnv, run, UNFINISHED, VIEWER } from './commands.ts'

/** What the build says it made: the folder names under `releases/` and `packages/`. */
const builtRelease = object({ commit: matching(COMMIT), packages: matching(/^[0-9a-f]{64}$/) })
export type BuiltRelease = Read<typeof builtRelease>

export interface Builders {
  /** Asked in this order until one can be reached. */
  readonly workers: readonly string[]
  /** The checkout on a worker, which holds `build-release.ts` and its packages. */
  readonly repoOf: (worker: string) => string
  /** On the worker, for its builds. */
  readonly dir: string
}

/** ssh's own failures, a lost connection among them. */
const SSH_FAILED = 255

type Attempt =
  | { readonly kind: 'built'; readonly built: BuiltRelease }
  | { readonly kind: 'unreachable'; readonly why: string }

function buildOn(worker: string, builders: Builders, commit: string, archive: string): Attempt {
  const program = `${builders.repoOf(worker)}/${VIEWER}/deploy/build-release.ts`
  // No login shell, whose profile could print into the answer: `childEnv` finds npm there.
  const command = `node ${program} --app ${builders.dir} --commit ${commit}`
  const input = openSync(archive, 'r')
  try {
    const { error, status, signal, stdout, stderr } = spawnSync(
      'ssh',
      [...SSH_OPTIONS, worker, command],
      { env: childEnv(), encoding: 'utf8', maxBuffer: Infinity, stdio: [input, 'pipe', 'pipe'] },
    )
    if (error) throw new Error(`ssh did not run: ${error.message}`)
    if (status === SSH_FAILED) return { kind: 'unreachable', why: `${worker}: ${stderr.trim()}` }
    if (status !== 0)
      throw new Error(
        `The build on ${worker} failed (${signal ?? `exit code ${status}`}):\n${stderr}${stdout}`.trim(),
      )
    try {
      const built = builtRelease(JSON.parse(stdout), 'its answer')
      if (built.commit !== commit) throw new Error(`it built ${built.commit}, not ${commit}`)
      return { kind: 'built', built }
    } catch (cause) {
      const why = cause instanceof Error ? cause.message : String(cause)
      throw new Error(
        `The build on ${worker} did not say what it made; its checkout may be too old: ${why}`,
        { cause },
      )
    }
  } finally {
    closeSync(input)
  }
}

/** Brings `<folder>/<name>` here under a name nothing uses yet, and gives it its own once `check` has passed. */
function fetchFolder(
  app: string,
  from: string,
  folder: 'releases' | 'packages',
  name: string,
  check: (arrived: string) => void,
): void {
  const done = join(app, folder, name)
  if (existsSync(done)) return
  const arrived = join(app, folder, `${UNFINISHED}${name}`)
  rmSync(arrived, { recursive: true, force: true })
  mkdirSync(arrived, { recursive: true })
  const options = [...RSYNC_SHELL, '-rlpt', '--chmod=go=']
  run('rsync', [...options, '--', `${from}/${folder}/${name}/`, `${arrived}/`], app)
  check(arrived)
  renameSync(arrived, done)
}

/** Puts `releases/<commit>`, and the packages it runs with, into `app`, unless it is there. */
export function fetchRelease(app: string, repo: string, commit: string, builders: Builders): void {
  if (existsSync(join(app, 'releases', commit))) return
  const archive = join(app, '.source.tar.gz')
  try {
    // The tests are most of the repository, and no part of the viewer.
    const files = [commit, '--', '.', ':(exclude)tests']
    run('git', ['archive', '--format=tar.gz', '-o', archive, ...files], repo)
    const unreachable: string[] = []
    for (const worker of builders.workers) {
      const attempt = buildOn(worker, builders, commit, archive)
      if (attempt.kind === 'unreachable') {
        unreachable.push(attempt.why)
        continue
      }
      const { packages } = attempt.built
      const from = `${worker}:${rsyncPath(builders.dir)}`
      fetchFolder(app, from, 'packages', packages, () => {})
      fetchFolder(app, from, 'releases', commit, arrived => {
        if (readRelease(join(arrived, VIEWER))?.commit !== commit)
          throw new Error(`What ${worker} built does not say it is ${commit}.`)
        if (readlinkSync(join(arrived, 'node_modules')) !== `../../packages/${packages}/node_modules`)
          throw new Error(`What ${worker} built does not use the packages it named.`)
      })
      return
    }
    throw new Error(`No worker could be reached to build on:\n${unreachable.join('\n')}`)
  } finally {
    rmSync(archive, { force: true })
  }
}
