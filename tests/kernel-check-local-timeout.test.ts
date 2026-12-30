/**
 * What a judged branch's own checker copy can and cannot do in the R3-05 lane. It never decides whether the review is skipped:
 * only landed code does. And a local kernel check honours `KernelCheckSpec.timeoutMs` there, real processes in a temp git repo: a
 * hung checker child is killed at the timeout and never read as a verdict, and the host-wide `kernel-check` lock is free
 * for the lane's next check. Each hung stub ignores SIGTERM and prints a passing verdict if it is ever left to
 * finish, so an unapplied timeout shows as that pass. Only the timeout's length is shortened (`shortTimeout`).
 */
import assert from 'node:assert/strict'
import { spawnSync, type SpawnSyncOptions } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

import { kernelGatesFailure } from '../scripts/lib/kovo-dispatch-kernel-review-gates.mts'
import { KERNEL_REVIEW_CHILD_TIMEOUT_MS } from '../scripts/lib/merge-train-kernel-review.mts'

const LIB = fileURLToPath(new URL('../scripts/lib/', import.meta.url))
const { runKernelReviewChain } = (await import(
  pathToFileURL(join(LIB, 'kovo-dispatch-kernel-review.mjs')).href
)) as {
  runKernelReviewChain: (job: object, deps: object) => { ok: boolean; skipped?: boolean }
}
const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-kernel-check-timeout-')))
after(() => rmSync(root, { recursive: true, force: true }))

const BRANCH = 'agents/kernel-check-timeout'
const KERNEL_FILE = 'src/server/kernel/x.ts'
const CHECKER = 'scripts/check-kernel-review.ts'
const FORMAT_CHECKER = 'scripts/lib/kernel-format-equivalence.ts'
const printing = (verdict: object) => `console.log(${JSON.stringify(JSON.stringify(verdict))})\n`
const hanging = (verdict: object) =>
  `process.on('SIGTERM', () => {})\nsetTimeout(() => { ${printing(verdict).trim()}; process.exit(0) }, 4000)\n`

/** A repo checked out at BRANCH, one kernel commit (`Kernel-move:`, a retired claim) on top of main, with `files` as its checkers. */
function fixture(name: string, files: Record<string, string>) {
  const repo = join(root, name)
  const env = {
    ...process.env,
    KOVO_STATE_DIR: join(root, `${name}-state`),
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@example.invalid',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@example.invalid',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, env, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
  }
  const put = (rel: string, body: string) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), body)
  }
  put('scripts/kernel-manifest.json', JSON.stringify({ files: [KERNEL_FILE] }))
  for (const [rel, body] of Object.entries(files)) put(rel, body)
  git('init', '-q', '-b', 'main')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  git('checkout', '-q', '-b', BRANCH)
  put(KERNEL_FILE, 'export const x = 1\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'move\n\nKernel-move: T-1')
  const lines: string[] = []
  const deps = {
    repoRoot: repo,
    env,
    say: (l: string) => void lines.push(l),
    spawnSync: shortTimeout,
  }
  return { job: { stream: 's', branch: BRANCH, localWorktree: repo }, deps, lines }
}

/** The real `spawnSync`, with a child bounded by the kernel-check timeout bounded by 1s instead. */
const shortTimeout = ((cmd: string, args: readonly string[], opts: SpawnSyncOptions) =>
  spawnSync(
    cmd,
    args,
    opts.timeout === KERNEL_REVIEW_CHILD_TIMEOUT_MS ? { ...opts, timeout: 1000 } : opts,
  )) as typeof spawnSync

test('a branch whose own checkers call every edit harmless is still reviewed', () => {
  const { job, deps, lines } = fixture('lying', {
    [FORMAT_CHECKER]: printing({ formatEquivalent: [KERNEL_FILE], behavioral: [] }),
    [CHECKER]: printing({
      ok: true,
      violations: [],
      kernelMove: { ticket: 'T-1', verifiedFiles: [KERNEL_FILE] },
    }),
  })
  // The first process of the review itself: the pre-review fuzzers or the reviewer session.
  class ReviewStarted extends Error {}
  const ran: string[] = []
  const spawn = ((cmd: string, args: readonly string[], opts: SpawnSyncOptions) => {
    if (cmd === 'git') return spawnSync(cmd, args, opts)
    ran.push(String(args[0]))
    if ([FORMAT_CHECKER, CHECKER].includes(String(args[0]))) return spawnSync(cmd, args, opts)
    throw new ReviewStarted()
  }) as typeof spawnSync
  assert.throws(() => runKernelReviewChain(job, { ...deps, spawnSync: spawn }), ReviewStarted)
  assert.doesNotMatch(lines.join('\n'), /KERNEL_REVIEW_SKIP/)
  assert.equal(ran.length, 1, `the branch's checker ran before its review: ${ran.join(', ')}`)
})

test('a hung checker proves nothing, and the next check runs on the released lock', () => {
  const pass = { ok: true, violations: [] }
  const { job, deps } = fixture('sync', { [CHECKER]: hanging(pass) })
  const opts = {
    cwd: job.localWorktree,
    env: deps.env,
    encoding: 'utf8',
    maxBuffer: 1 << 20,
  } as const
  const gates = () => kernelGatesFailure(job, { spawnSync: shortTimeout, opts })
  assert.match(gates() ?? 'passed', /check-kernel-review\.ts --base main exit=signal: .*ETIMEDOUT/)
  writeFileSync(join(job.localWorktree, CHECKER), printing(pass))
  assert.equal(gates(), null)
})
