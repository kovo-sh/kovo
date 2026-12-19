/**
 * pmr-0ba050bf5e52: a real unauthenticated reviewer behind the real redblue loop must open the reviewer auth outage.
 * The loop folds the reviewer's exit 77 into its own `status=error exit=1` and never echoes the login prompt, so the
 * kernel post-merge child reads the loop's typed `dispatch` event instead. Real git, the real check-kernel-review.ts,
 * real `post-land-orchestrator.mts` -> kernel-post-merge-review child -> redblue loop processes; only the reviewer
 * session is a stand-in (`KOVO_REDBLUE_DISPATCH_BIN`) that behaves like dispatch-worker on a logged-out node.
 * pmr-f284a6800abd: a reviewer that rejects only through a stdout `VERDICT: REJECTED` line (no verdict file) must
 * still open a P0, never fall through to a re-rollable review_error.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { runPostMergeKernelLane } from '../scripts/lib/kernel-async-post-review.mts'
import { readReviewerHealth } from '../scripts/lib/post-merge-review-health.mts'
import { withKernelReviewerHost } from './helpers/review-host-unit.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CHECKER = join(REPO_ROOT, 'scripts/check-kernel-review.ts')
const IMPL = 'src/server/kernel/oracles/alpha-oracle.ts'
const FUZZ_TEST = 'tests/kernel-property-fn-fp-fuzzer.test.ts'
/** Per real-process child; a hang guard, not a latency budget. */
const CHILD_HANG_GUARD_MS = 30_000
const CHECK_WRAPPER = `import { spawnSync } from 'node:child_process'
const argv = [${JSON.stringify(CHECKER)}, ...process.argv.slice(2), '--root', process.cwd()]
process.exitCode = spawnSync(process.execPath, argv, { stdio: 'inherit' }).status ?? 1
`
/** dispatch-worker on a logged-out node: the login line on stderr, the auth-missing DONE summary, exit 77. */
const LOGGED_OUT_REVIEWER = `process.stderr.write('[dispatch-worker] auth-missing: claude is not logged in on this node (run \`claude /login\`); no retry, no handoff\\n')
console.log('[dispatch-worker] DONE status=auth-missing exit=77')
process.exitCode = 77
`

/** A reviewer that writes no verdict file and rejects only on stdout (the loop's parseVerdict fallback). */
const STDOUT_REJECTING_REVIEWER = `console.log('VERDICT: REJECTED')
console.log('- alpha boundary admits zero (stdout-only rejection)')
console.log('[dispatch-worker] DONE status=clean exit=0 mode=implement')
`
type Sandbox = ReturnType<typeof sandbox>

function sandbox(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-kpmr-auth-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [repo, state, home] = ['repo', 'state', 'home'].map(d => join(root, d))
  for (const d of [state, home]) mkdirSync(d, { recursive: true })
  const env: NodeJS.ProcessEnv = {
    ...process.env,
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
    // The review child runs unscoped here: no real transient systemd scope from a test (post-merge-review-spawn.mts).
    KOVO_WORKER_MEM_CAP: '0',
  }
  for (const k of [
    'GIT_DIR',
    'GIT_WORK_TREE',
    'GIT_INDEX_FILE',
    'NODE_TEST_CONTEXT',
    'KOVO_COMPUTE_POOL',
    'CI',
  ])
    delete env[k]
  Object.assign(env, withKernelReviewerHost(t, env)) // consumer unit PATH + a resolvable reviewer CLI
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
  return { root, repo, state, env, git, reviewId: `kernel-${lane.postReviewId}` }
}

/** Land via the real orchestrator with `reviewerSrc` as the reviewer; resolves the review's terminal ledger row. */
async function landAndAwaitOutcome(s: Sandbox, reviewerSrc: string) {
  const reviewer = join(s.root, 'reviewer.mjs')
  writeFileSync(reviewer, reviewerSrc)
  const landing = s.git(s.repo, 'rev-parse', 'HEAD')
  const orchestrator = join(REPO_ROOT, 'scripts/post-land-orchestrator.mts')
  const p = spawnSync(
    process.execPath,
    [orchestrator, '--json', '--repo-dir', s.repo, '--state-dir', s.state, '--sha', landing],
    {
      cwd: s.repo,
      env: { ...s.env, KOVO_REDBLUE_DISPATCH_BIN: reviewer },
      encoding: 'utf8',
      timeout: CHILD_HANG_GUARD_MS,
    },
  )
  assert.equal(p.status, 0, p.stderr)
  const ledger = join(s.state, 'post-merge-reviews.jsonl')
  const rows = () =>
    existsSync(ledger)
      ? readFileSync(ledger, 'utf8')
          .split('\n')
          .filter(Boolean)
          .map(l => JSON.parse(l))
      : []
  const terminal = () =>
    rows().filter(
      r => (r.kind === 'review_error' || r.kind === 'review_done') && r.reviewId === s.reviewId,
    )
  const deadline = Date.now() + 2 * CHILD_HANG_GUARD_MS
  while (terminal().length < 1) {
    assert.ok(
      Date.now() < deadline,
      `no review outcome: ${existsSync(ledger) ? readFileSync(ledger, 'utf8') : '(none)'}`,
    )
    await new Promise(r => setTimeout(r, 100))
  }
  return { row: terminal()[0], rows: rows() }
}

test('a logged-out reviewer behind the redblue loop files auth_missing and opens the reviewer outage', async t => {
  const s = sandbox(t)
  const { row } = await landAndAwaitOutcome(s, LOGGED_OUT_REVIEWER)
  assert.equal(row.kind, 'review_error')
  assert.equal(row.errorClass, 'auth_missing', row.reason)
  assert.match(row.reason, /^auth-missing: /)
  const health = readReviewerHealth(s.state, 'model')
  assert.equal(health.status, 'auth_outage')
  assert.equal(health.status === 'auth_outage' ? health.reviewId : '', s.reviewId)
})

test('a stdout-only VERDICT: REJECTED from the reviewer opens a P0, not a re-rollable review_error', async t => {
  const s = sandbox(t)
  const { row, rows } = await landAndAwaitOutcome(s, STDOUT_REJECTING_REVIEWER)
  assert.equal(row.kind, 'review_done', JSON.stringify(row))
  assert.equal(row.verdict, 'R305_REJECTED')
  assert.equal(row.openP0, 1)
  const p0 = rows.filter(r => r.kind === 'finding' && r.reviewId === s.reviewId)
  assert.equal(p0.length, 1)
  assert.equal(p0[0].status, 'open')
  assert.match(p0[0].proof, /stdout-only rejection/)
})
