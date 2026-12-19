/**
 * QA bug-hunt 10845539f (aa0db7008459 / b1f1263abcd5 errored 3x each on 2026-12-17): a one-round async R3-05 reviewer
 * whose approval failed the loop's independent gates (missing pin signature, malformed veto) repeated the same
 * mistake on every re-run, blind. Now the errored attempt's `gateFailures` ride its review_error row, the state
 * machine hands them to the next attempt (`priorGateFailures`), and the kernel child passes them to the redblue loop
 * (`--prior-gate-failures`), which renders them into the reviewer prompt.
 * Real git, the real check-kernel-review.ts, real `post-land-orchestrator.mts` -> dispatcher -> kernel child ->
 * redblue loop processes; only the reviewer session is a stand-in that records its prompt.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { runPostMergeKernelLane } from '../scripts/lib/kernel-async-post-review.mts'
import { appendLedger, readLedger } from '../scripts/lib/post-merge-review-ledger.mts'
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
const GATES = [
  'no reviewer commit in this round carries the git trailer Reviewed-by: claude-opus-5-5 pin-fp',
  'tests/parity/corpus/pin-fp.json must be a rejecting case: side=fp with expected.confirmed=false',
]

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

test('a re-run after a gate-failed attempt renders the previous gate failures in the reviewer prompt', async t => {
  const s = sandbox(t)
  const ledger = join(s.state, 'post-merge-reviews.jsonl')
  const range = {
    reviewId: s.reviewId,
    base: 'a'.repeat(40),
    head: 'b'.repeat(40),
    landed: ['c'.repeat(40)],
  }
  // The previous attempt: its approval failed the loop's independent gates.
  appendLedger(ledger, [
    { kind: 'review_started', ...range, ts: '2026-12-17T01:00:00.000Z', backstopSec: 60 },
    {
      ...{
        kind: 'review_error',
        ...range,
        ts: '2026-12-17T01:30:00.000Z',
        reason: 'redblue status=exhausted exit=1',
      },
      ...{ errorClass: 'review_failed', gateFailures: GATES },
    },
  ])
  const capture = join(s.root, 'reviewer-prompt.md')
  const reviewer = join(s.root, 'reviewer.mjs')
  writeFileSync(
    reviewer,
    `import { readFileSync, writeFileSync } from 'node:fs'
const argv = process.argv.slice(2)
writeFileSync(${JSON.stringify(capture)}, readFileSync(argv[argv.indexOf('--prompt-file') + 1], 'utf8'))
console.log('VERDICT: REJECTED')
console.log('- alpha boundary admits zero')
console.log('[dispatch-worker] DONE status=clean exit=0 mode=implement')
`,
  )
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
  const outcome = () =>
    readLedger(ledger).records.filter(r => r.kind === 'review_done' && r.reviewId === s.reviewId)
  const deadline = Date.now() + 2 * CHILD_HANG_GUARD_MS
  while (outcome().length < 1) {
    assert.ok(
      Date.now() < deadline,
      `no review outcome: ${existsSync(ledger) ? readFileSync(ledger, 'utf8') : '(none)'}`,
    )
    await new Promise(r => setTimeout(r, 100))
  }
  const prompt = readFileSync(capture, 'utf8')
  assert.match(prompt, /## Previous approval failed the loop's independent gate/)
  for (const g of GATES) assert.ok(prompt.includes(`- ${g}`), `prompt lists: ${g}`)
  const starts = readLedger(ledger).records.filter(
    r => r.kind === 'review_started' && r.reviewId === s.reviewId,
  )
  assert.equal(starts.length, 2, 'one re-run of the errored attempt')
})
