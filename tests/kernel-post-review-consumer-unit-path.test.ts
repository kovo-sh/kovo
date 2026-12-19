/**
 * PATH incident 2026-12-16: a merge-queue consumer woken from a plain non-login ssh shell inherits PATH=/usr/bin:/bin
 * (no `~/.local/bin`), and the async R3-05 kernel post-review it dispatched on landing died in 6 s with "Failed to
 * find executable claude" (handoff 42 / review_error -> REVIEW_BLIND). The landing (`post-land-orchestrator.mts`,
 * run by the consumer with its inherited env) must give the review child the standing consumer unit's PATH
 * (`%h/.local/bin:/usr/local/bin:/usr/bin:/bin`), and a reviewer CLI missing from that PATH is a typed
 * `preflight_fault` / `cli_missing`: no `review_started` row, no review attempt, no `review_failed`.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { runPostMergeKernelLane } from '../scripts/lib/kernel-async-post-review.mts'
import { reviewHostUnitShim } from './helpers/review-host-unit.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CHECKER = join(REPO_ROOT, 'scripts/check-kernel-review.ts')
const ORCHESTRATOR = join(REPO_ROOT, 'scripts/post-land-orchestrator.mts')
const IMPL = 'src/server/kernel/oracles/alpha-oracle.ts'
const FUZZ_TEST = 'tests/kernel-property-fn-fp-fuzzer.test.ts'
/** Per real-process child; a hang guard, not a latency budget. */
const CHILD_HANG_GUARD_MS = 30_000
/** The non-login ssh shell PATH the consumer inherited in the incident. */
const SSH_SHELL_PATH = '/usr/bin:/bin'
const CHECK_WRAPPER = `import { spawnSync } from 'node:child_process'
const argv = [${JSON.stringify(CHECKER)}, ...process.argv.slice(2), '--root', process.cwd()]
process.exitCode = spawnSync(process.execPath, argv, { stdio: 'inherit' }).status ?? 1
`
/** dispatch-worker stand-in: execs the bare reviewer CLI as dispatch-worker does, records it, rejects on stdout. */
const REVIEWER = `import { spawnSync } from 'node:child_process'
import { writeFileSync } from 'node:fs'
const r = spawnSync('claude', ['--version'], { encoding: 'utf8' })
writeFileSync(process.env.KOVO_TEST_REVIEW_PROBE, JSON.stringify({ path: process.env.PATH, error: r.error?.code ?? null, out: r.stdout }))
console.log('VERDICT: REJECTED')
console.log('- consumer-unit PATH probe')
console.log('[dispatch-worker] DONE status=clean exit=0 mode=implement')
`

function sandbox(t: TestContext, o: { cli: boolean }) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-kpr-unit-path-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [repo, state, home] = ['repo', 'state', 'home'].map(d => join(root, d))
  for (const d of [state, home]) mkdirSync(d, { recursive: true })
  const localBin = join(home, '.local', 'bin')
  mkdirSync(localBin, { recursive: true })
  symlinkSync(process.execPath, join(localBin, 'node')) // node on the unit PATH, as on a provisioned host
  if (o.cli) {
    const marker = join(root, 'claude-ran')
    writeFileSync(
      join(localBin, 'claude'),
      `#!/bin/sh\necho "$0" > ${JSON.stringify(marker)}\necho stub\n`,
    )
    chmodSync(join(localBin, 'claude'), 0o755)
  }
  const unitPath = [localBin, '/usr/local/bin', '/usr/bin', '/bin'].join(delimiter)
  // Only `systemctl` sits in front of the ssh-shell PATH (it answers for the consumer unit); no `~/.local/bin`.
  const shellPath = `${reviewHostUnitShim(t, { unitPath })}${delimiter}${SSH_SHELL_PATH}`
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    PATH: shellPath,
    GIT_AUTHOR_NAME: 'r305',
    GIT_AUTHOR_EMAIL: 'r305@test.local',
    GIT_COMMITTER_NAME: 'r305',
    GIT_COMMITTER_EMAIL: 'r305@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    HOME: home,
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_R305_POOL_SCHEDULER_BIN: join(REPO_ROOT, 'tests/helpers/fake-pool-scheduler.mts'),
    KOVO_REDBLUE_DISPATCH_BIN: join(root, 'reviewer.mjs'),
    KOVO_TEST_REVIEW_PROBE: join(root, 'probe.json'),
  }
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'NODE_TEST_CONTEXT', 'CI'])
    delete env[k]
  delete env.KOVO_COMPUTE_POOL
  delete env.KOVO_DISPATCH_CLAUDE_BIN
  writeFileSync(join(root, 'reviewer.mjs'), REVIEWER)
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (cwd: string, file: string, body: string) => {
    mkdirSync(dirname(join(cwd, file)), { recursive: true })
    writeFileSync(join(cwd, file), body)
  }
  const fn = (op: string) => `export function alpha(n: number): boolean {\n  return n ${op} 0\n}\n`
  mkdirSync(repo)
  git(repo, 'init', '-q', '-b', 'main')
  write(repo, 'scripts/kernel-manifest.json', JSON.stringify({ version: 1, files: [IMPL] }))
  write(repo, 'scripts/check-kernel-review.ts', CHECK_WRAPPER)
  write(repo, FUZZ_TEST, "import { test } from 'node:test'\ntest('fp fuzz stand-in', () => {})\n")
  write(repo, IMPL, fn('>'))
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'base')
  const wt = join(root, 'wt', 'feat-a')
  const branch = 'agents/feat-a'
  git(repo, 'worktree', 'add', '-q', '-b', branch, wt, 'main')
  write(wt, IMPL, fn('>='))
  git(wt, 'add', '-A')
  git(wt, 'commit', '-q', '-m', 'feat: kernel boundary >=')
  const job = {
    stream: 'feat-a',
    branch,
    localWorktree: wt,
    baseSha: git(repo, 'rev-parse', 'main'),
  }
  const lines: string[] = []
  const lane = runPostMergeKernelLane(job, { repoRoot: repo, env, say: l => void lines.push(l) })
  assert.ok(lane.ok && lane.postReviewId, lines.join('\n'))
  git(repo, 'merge', '-q', '--no-ff', '-m', `Merge ${branch} (merge batch)`, branch)
  const ledger = join(state, 'post-merge-reviews.jsonl')
  const rows = (): Array<Record<string, unknown>> =>
    existsSync(ledger)
      ? readFileSync(ledger, 'utf8')
          .split('\n')
          .filter(Boolean)
          .map(l => JSON.parse(l) as Record<string, unknown>)
      : []
  /** The landing step the woken consumer runs, with the consumer's inherited (ssh shell) env. */
  const land = () => {
    const landing = git(repo, 'rev-parse', 'HEAD')
    const args = [
      ORCHESTRATOR,
      '--json',
      '--repo-dir',
      repo,
      '--state-dir',
      state,
      '--sha',
      landing,
    ]
    const p = spawnSync(process.execPath, args, {
      cwd: repo,
      env,
      encoding: 'utf8',
      timeout: CHILD_HANG_GUARD_MS,
    })
    return { status: p.status, stderr: p.stderr, report: JSON.parse(p.stdout) }
  }
  return { root, localBin, env, rows, land, reviewId: `kernel-${lane.postReviewId}` }
}

test('a consumer woken with PATH=/usr/bin:/bin gives the kernel review child the unit PATH; it resolves ~/.local/bin/claude', async t => {
  const s = sandbox(t, { cli: true })
  const run = s.land()
  assert.equal(run.status, 0, run.stderr)
  assert.equal(run.report.kernelReviews?.[0]?.kind, 'dispatched', JSON.stringify(run.report))
  const deadline = Date.now() + 2 * CHILD_HANG_GUARD_MS
  const terminal = () =>
    s
      .rows()
      .find(
        r => r.reviewId === s.reviewId && (r.kind === 'review_done' || r.kind === 'review_error'),
      )
  while (!terminal()) {
    assert.ok(Date.now() < deadline, `no review outcome: ${JSON.stringify(s.rows())}`)
    await new Promise(r => setTimeout(r, 100))
  }
  const probe = JSON.parse(readFileSync(join(s.root, 'probe.json'), 'utf8'))
  assert.equal(probe.error, null, `review child could not exec claude on PATH=${probe.path}`)
  assert.equal(probe.out.trim(), 'stub')
  assert.equal(probe.path.split(delimiter)[0], s.localBin, probe.path)
  assert.equal(readFileSync(join(s.root, 'claude-ran'), 'utf8').trim(), join(s.localBin, 'claude'))
  assert.equal(terminal()?.kind, 'review_done', JSON.stringify(terminal()))
})

test('a reviewer CLI missing from the unit PATH is a typed cli_missing preflight fault, never a review attempt', t => {
  const s = sandbox(t, { cli: false })
  for (let landing = 0; landing < 2; landing++) {
    const run = s.land()
    assert.equal(run.status, 1, run.stderr)
    const [k] = run.report.kernelReviews
    assert.equal(k.kind, 'preflight_fault', JSON.stringify(k))
    assert.equal(k.fault, 'cli_missing')
    assert.match(k.detail, /claude not found on PATH=/)
    assert.deepEqual(
      s.rows().filter(r => r.reviewId === s.reviewId),
      [],
      'no review_started / review_error row: a missing CLI is not a review attempt',
    )
  }
})
