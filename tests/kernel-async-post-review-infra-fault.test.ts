/**
 * Kernel post-review lane infra faults (kernel-async-post-review.mts `runPostMergeKernelLane`): a checker child that
 * reached no verdict (killed, no status) is an `infra_fault`, re-run once; one still without a verdict ends as the
 * retryable `kernel-review-infra-fault` (never `kernel-review-failed`, never a pass, nothing stamped) and logs the token
 * the P0 retry schedule reads; a JSON verdict that disagrees with its exit code still fails closed as a verdict with no
 * retry; a worktree off the job branch is re-checked out once. Real git and real checker processes (a stand-in
 * `scripts/check-kernel-review.ts` in the job worktree, run locally under `KOVO_POOL_OFF=1`).
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  KERNEL_REVIEW_INFRA_FAULT,
  runPostMergeKernelLane,
} from '../scripts/lib/kernel-async-post-review.mts'
import { readP0Stall } from '../scripts/lib/post-merge-p0-stall.mts'
import {
  KERNEL_LANE_INFRA_FAULT_TOKEN,
  isKernelLaneInfraStall,
} from '../scripts/lib/post-merge-p0-retry-schedule.mts'

const PASS = JSON.stringify({ ok: true, required: false, kernelFilesTouched: [], violations: [] })
/** Stand-in checker: appends one line per run to `runs.log`, then plays the scripted outcome for that run index. */
const checker = (
  plan: readonly ('kill' | 'pass' | 'disagree')[],
) => `import { appendFileSync, readFileSync } from 'node:fs'
const log = ${JSON.stringify('RUNS')}
appendFileSync(log, 'run\\n')
const n = readFileSync(log, 'utf8').split('\\n').filter(Boolean).length
const step = ${JSON.stringify(plan)}[Math.min(n, ${plan.length}) - 1]
if (step === 'kill') process.kill(process.pid, 'SIGKILL')
if (step === 'disagree') { process.stdout.write(${JSON.stringify(PASS)}); process.exit(1) }
if (step === 'pass') process.stdout.write(${JSON.stringify(PASS)})
`

function sandbox(t: TestContext, plan: readonly ('kill' | 'pass' | 'disagree')[]) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-lane-infra-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [repo, wt, state, runs] = ['repo', 'wt', 'state', 'runs.log'].map(d => join(root, d))
  mkdirSync(state)
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: 'lane',
    GIT_AUTHOR_EMAIL: 'lane@test.local',
    GIT_COMMITTER_NAME: 'lane',
    GIT_COMMITTER_EMAIL: 'lane@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_POOL_OFF: '1',
  }
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'KOVO_COMPUTE_POOL']) delete env[k]
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  git(repo, 'init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'scripts/check-kernel-review.ts'), checker(plan).replace('RUNS', runs))
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'base')
  git(repo, 'worktree', 'add', '-q', '-b', 'agents/feat', wt, 'main')
  git(wt, 'commit', '-q', '--allow-empty', '-m', 'feat: fix')
  const job = { stream: 'feat', branch: 'agents/feat', localWorktree: wt, baseSha: null }
  const lane = () => {
    const lines: string[] = []
    const r = runPostMergeKernelLane(job, { repoRoot: repo, env, say: l => void lines.push(l) })
    return { r, log: lines.join('\n') }
  }
  const runCount = () => readFileSync(runs, 'utf8').split('\n').filter(Boolean).length
  return { root, wt, git, lane, runCount }
}

describe('kernel post-review lane: typed verdict vs infra_fault', () => {
  test('a killed checker is an infra_fault, re-run once, and the retry verdict wins', t => {
    const s = sandbox(t, ['kill', 'pass'])
    const head = s.git(s.wt, 'rev-parse', 'HEAD')
    const { r, log } = s.lane()
    assert.deepEqual(r, { ok: true, head, kernelFiles: [], postReviewId: null, skipped: true }, log)
    assert.equal(s.runCount(), 2, log)
    assert.match(
      log,
      /KERNEL_POST_REVIEW_INFRA_RETRY job=feat step=range-gate fault=crash reason=.*killed by SIGKILL/,
    )
    assert.doesNotMatch(log, /KERNEL_POST_REVIEW_FAILED/)
  })

  test('a checker killed twice ends as a retryable infra fault: never kernel-review-failed, never a pass', t => {
    const s = sandbox(t, ['kill'])
    const head = s.git(s.wt, 'rev-parse', 'HEAD')
    const { r, log } = s.lane()
    assert.equal(r.ok, false, log)
    assert.ok(!r.ok && r.kind === 'infra_fault' && r.detail === KERNEL_REVIEW_INFRA_FAULT, log)
    assert.ok(!r.ok && /retried once; first: .*killed by SIGKILL/.test(r.reason), log)
    assert.equal(s.runCount(), 2, 'exactly one retry')
    assert.equal(s.git(s.wt, 'rev-parse', 'HEAD'), head, 'nothing stamped')
    assert.doesNotMatch(log, /KERNEL_POST_REVIEW_FAILED/)
    // The dispatcher log line is the P0 stall verdict the retry schedule never counts as an attempt.
    const dispatchLog = join(s.root, 'dispatch.log')
    writeFileSync(
      dispatchLog,
      `${log}\n[kovo-dispatch] DONE exit=1 jobs=1 ok=0 handoff=0 failed=1 merged=0\n`,
    )
    const stall = readP0Stall({ kind: 'attempt', file: dispatchLog, offset: 0 }, 4096)
    assert.match(stall.verdict, new RegExp(KERNEL_LANE_INFRA_FAULT_TOKEN))
    assert.equal(isKernelLaneInfraStall(stall.verdict), true)
    assert.equal(stall.laneInfra, true)
  })

  test('a JSON verdict that disagrees with its exit code fails closed as a verdict, never retried', t => {
    const s = sandbox(t, ['disagree'])
    const { r, log } = s.lane()
    assert.ok(!r.ok && r.kind === 'verdict' && r.detail === 'kernel-review-failed', log)
    assert.ok(!r.ok && /disagrees with its JSON ok=true/.test(r.reason), log)
    assert.equal(s.runCount(), 1, 'an untrusted verdict is not an infra fault')
    assert.doesNotMatch(log, /KERNEL_POST_REVIEW_INFRA/)
    // A real review failure stays a counted stall.
    assert.equal(isKernelLaneInfraStall(log), false)
  })

  test('a worktree off the job branch is re-checked out once, then reviewed at the branch tip', t => {
    const s = sandbox(t, ['pass'])
    const head = s.git(s.wt, 'rev-parse', 'HEAD')
    s.git(s.wt, 'checkout', '-q', '--detach', 'HEAD~1')
    const { r, log } = s.lane()
    assert.deepEqual(r, { ok: true, head, kernelFiles: [], postReviewId: null, skipped: true }, log)
    assert.match(
      log,
      /KERNEL_POST_REVIEW_INFRA_RETRY job=feat step=worktree-branch .*not checked out/,
    )
    assert.match(log, /KERNEL_POST_REVIEW_RECHECKOUT job=feat branch=agents\/feat exit=0/)
    assert.equal(s.git(s.wt, 'rev-parse', '--abbrev-ref', 'HEAD'), 'agents/feat')
  })
})
