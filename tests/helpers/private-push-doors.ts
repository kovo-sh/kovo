/**
 * The rig of private-push-rig.ts on a merge-train host: a state directory, an environment for real child processes, and
 * the train's own landing publisher.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import { createLandingPublisher, defaultRunHook } from '../../scripts/lib/merge-batch-publish.mts'
import { seedThisHostTrainRecord } from './merge-train-host-record.ts'
import { type Files, pushRig } from './private-push-rig.ts'

export const BRANCH = 'agents/work'
const MANIFEST = { 'scripts/kernel-manifest.json': '{"version":1,"files":[]}\n' }

/** Everything written below `dir`, as one text. */
export const written = (dir: string): string =>
  readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter(e => e.isFile())
    .map(e => readFileSync(join(e.parentPath, e.name), 'utf8'))
    .join('\n')

export const queuedIn = (state: string): number => {
  const file = join(state, 'merge-train-queue.json')
  return existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')).entries.length : 0
}

/** The rig with a state directory, this host as its train host, and an environment no real state leaks into. */
export function doorRig(t: TestContext, baseFiles: Files = {}) {
  const r = pushRig(t, { ...MANIFEST, ...baseFiles })
  const state = join(r.root, 'state')
  mkdirSync(state)
  seedThisHostTrainRecord(state)
  const env = {
    ...Object.fromEntries(Object.entries(r.gitEnv).filter(([k]) => !/^_?KOVO_|^NODE_TEST/.test(k))),
    ...r.env,
    ...{ HOME: r.root, KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state },
    ...{ KOVO_TMPDIR: join(r.root, 'tmp'), KOVO_POOL_OFF: '1', KOVO_NO_REMOTE_SYNC: '1' },
    KOVO_MERGE_LOCK_DIR: join(state, 'merge.lock'),
  }
  // The in-process callers read `process.env`.
  const saved = { ...process.env }
  Object.assign(process.env, r.env, { KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state })
  t.after(() => void (process.env = saved))
  /** A branch whose first commit holds `files` and whose second deletes them again. */
  const addedAndDeleted = (files: Files) => {
    r.git('checkout', '-q', '-B', BRANCH, 'main')
    const first = r.commit({ ...files, 'kept.txt': 'kept\n' })
    const head = r.commit(Object.fromEntries(Object.keys(files).map(f => [f, null])))
    r.git('checkout', '-q', 'main')
    return { first, head }
  }
  const run = (cmd: string, args: string[], over: Record<string, string> = {}) => {
    const p = spawnSync(cmd, args, { cwd: r.repo, encoding: 'utf8', env: { ...env, ...over } })
    return { status: p.status, stdout: p.stdout, stderr: p.stderr, out: p.stdout + p.stderr }
  }
  return { ...r, env, state, run, addedAndDeleted }
}

/** The train's publisher on the rig's repository; `land` fast-forwards the local main as merge-batch does. */
export function publisher(r: ReturnType<typeof doorRig>) {
  const said: string[] = []
  const say = (l: string) => void said.push(l)
  const at = { repo: r.repo, base: 'main', stateDir: r.state, push: true, timeoutMs: 60_000 }
  const pub = createLandingPublisher({
    ...{ ...at, now: Date.now, say, warn: say, startSync: () => {}, onLanded: () => {} },
    run: defaultRunHook,
    revParse: ref => r.git('rev-parse', ref),
    isAncestor: (a, b) =>
      spawnSync('git', ['merge-base', '--is-ancestor', a, b], { cwd: r.repo }).status === 0,
  })
  const land = (sha: string, branches: string[]) =>
    pub.land({ group: 1, sha, branches, passedAt: Date.now() }, stage => {
      if (stage !== 'prepare') r.git('merge', '-q', '--ff-only', sha)
      return { ok: true } as never
    })
  const finish = () =>
    pub.finish(r.git('rev-parse', 'main'), { repo: r.repo, base: 'main' }, { warn: say })
  return { land, finish, said }
}
