/**
 * The base-side I/O of merge-batch-main-red's test re-run (makeRerunTestsOnBase): the per-file base probe and the
 * detached-worktree run on this host.
 *
 * Which of `files` exist at `baseSha`: one `git cat-file --batch-check` read with three distinguished outcomes.
 * A `<sha> <type> <size>` line is present, git's documented `<object> missing` line is absent, and anything else
 * (spawn error, signal, null or non-zero status, a short or unparseable reply) is a fault: inconclusive, never
 * "absent on base" (an all-absent probe is a conclusive clean base re-run that runs nothing).
 */
import { spawn, spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { SCOPED_FILE_TIMEOUT_SEC } from './fast-test-hang-classifier.mts'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { linkWorktreeDeps } from './link-worktree-deps.mts'
import type { BaseRerun } from './merge-batch-main-red.mts'
import {
  type InfraVerdict,
  childVerdict,
  closeExit,
  conclusive,
  inconclusive,
  spawnSyncExit,
} from './merge-infra-verdict.mts'
import type { FailedCases } from './scoped-rerun-verdict.mts'

/** One `git` invocation as `spawnSync` reports it (tests inject faults through this seam). */
export interface GitRunResult {
  readonly status: number | null
  readonly signal: string | null
  readonly stdout: string
  readonly stderr: string
  readonly error?: Error
}
export type GitRun = (cwd: string, args: readonly string[], input: string) => GitRunResult

/** The real `git` (stdin carries `input`). */
export const spawnGit: GitRun = (cwd, args, input) =>
  spawnSync('git', [...args], {
    cwd,
    input,
    encoding: 'utf8',
    env: ensureKovoTmpEnv(),
    maxBuffer: 16 << 20,
  })

/** `files` present at `baseSha` (in order), or an inconclusive `setup` fault. */
export function probeFilesOnBase(
  git: GitRun,
  repo: string,
  baseSha: string,
  files: readonly string[],
): InfraVerdict<readonly string[]> {
  if (!files.length) return conclusive([])
  const bad = files.find(f => f.includes('\n'))
  if (bad !== undefined)
    return inconclusive('setup', `base probe: unprobeable path ${JSON.stringify(bad)}`)
  const queries = files.map(f => `${baseSha}:${f}`)
  const r = git(repo, ['cat-file', '--batch-check'], `${queries.join('\n')}\n`)
  const exit = spawnSyncExit(r)
  if (exit.kind !== 'exited' || exit.code !== 0) {
    const why = exit.kind === 'exited' ? `exit ${exit.code}` : JSON.stringify(exit)
    return inconclusive('setup', `base probe git cat-file faulted (${why}): ${r.stderr.trim()}`)
  }
  const lines = r.stdout.split('\n')
  if (lines.at(-1) === '') lines.pop()
  if (lines.length !== files.length)
    return inconclusive('setup', `base probe: ${lines.length} replies for ${files.length} paths`)
  const present: string[] = []
  for (const [i, line] of lines.entries()) {
    if (line === `${queries[i]} missing`) continue
    const fields = line.split(' ')
    if (fields.length !== 3 || !/^[0-9a-f]{40,64}$/.test(fields[0] ?? ''))
      return inconclusive('setup', `base probe: unparseable reply ${JSON.stringify(line)}`)
    present.push(files[i] as string)
  }
  return conclusive(present)
}

/**
 * The one base probe of every base re-run (local and remote placement): `baseSha` must be a commit of `repo`, then
 * `files` present there (probeFilesOnBase). A base that is not a commit locally, or any git fault, is an inconclusive
 * `setup` verdict, never "absent on base".
 */
export function probeBaseFiles(
  git: GitRun,
  repo: string,
  baseSha: string,
  files: readonly string[],
): InfraVerdict<readonly string[]> {
  const commit = git(repo, ['cat-file', '-e', `${baseSha}^{commit}`], '')
  const exit = spawnSyncExit(commit)
  if (exit.kind !== 'exited' || exit.code !== 0)
    return inconclusive(
      'setup',
      `base ${baseSha} is not a commit of ${repo}: ${commit.stderr.trim()}`,
    )
  return probeFilesOnBase(git, repo, baseSha, files)
}

/** The detached-worktree re-run of `present` (files on base) on this host; `cases` parses the scoped runner output. */
export async function rerunInLocalWorktree(
  git: GitRun,
  repo: string,
  baseSha: string,
  present: readonly string[],
  cases: (rc: number, out: string) => FailedCases | null,
): Promise<BaseRerun> {
  const wt = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-merge-batch-main-red-'))
  rmSync(wt, { recursive: true, force: true })
  try {
    const add = git(repo, ['worktree', 'add', '--quiet', '--detach', wt, baseSha], '')
    if (add.status !== 0)
      return inconclusive('setup', `worktree add rc=${add.status}: ${add.stderr.trim()}`)
    linkWorktreeDeps(repo, wt)
    const args = ['scripts/run-fast-tests.sh', '--files', present.join(',')]
    const wallMs = (present.length + 1) * SCOPED_FILE_TIMEOUT_SEC * 1000
    return await new Promise<BaseRerun>(done => {
      const child = spawn('bash', args, {
        cwd: wt,
        env: ensureKovoTmpEnv(),
        stdio: ['ignore', 'pipe', 'pipe'],
      })
      const chunks: Buffer[] = []
      child.stdout.on('data', (c: Buffer) => chunks.push(c))
      child.stderr.on('data', (c: Buffer) => chunks.push(c))
      let timedOut = ''
      const timer = setTimeout(() => {
        timedOut = `wall clock ${wallMs}ms`
        child.kill('SIGKILL')
      }, wallMs)
      child.on('error', err => {
        clearTimeout(timer)
        done(
          childVerdict<FailedCases>(
            { kind: 'spawn_error', message: err.message },
            'base re-run',
            () => null,
          ),
        )
      })
      child.on('close', (code, signal) => {
        clearTimeout(timer)
        const out = Buffer.concat(chunks).toString('utf8')
        const exit = closeExit(code, signal, timedOut)
        done(childVerdict(exit, 'base re-run', rc => cases(rc, out)))
      })
    })
  } finally {
    git(repo, ['worktree', 'remove', '--force', wt], '')
    rmSync(wt, { recursive: true, force: true })
  }
}
