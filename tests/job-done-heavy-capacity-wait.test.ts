/**
 * The deliverable check (host-deliverable-gate.mts, job-done heavy kind `deliverableExitCmd`) waits out a saturated
 * pool through the ONE job-done heavy placer (job-done-offload.mts + post-job-capacity-wait.mts) instead of folding a
 * `pick: pool_saturated` miss straight into DELIVERABLE_CHECK_FAILED:
 *  (a) pool_saturated or priority_yield, then a place: the check runs remotely and its exit is the verdict (pass and fail twins);
 *  (b) a non-capacity unplaced reason fails closed at once (one pick, no wait);
 *  (c) a pool full for longer than the deliverable budget is still waited out: the budget bounds the run, not the wait.
 *
 * Real git fixture + real scratch worktree; the pool scheduler and the wait clock are injected (no ssh, no sleep).
 * The fixture borrows this checkout's objects (alternates) so it holds the pool genesis commit (`poolServesRepo`).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { isAbsolute, join } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { DELIVERABLE_TIMEOUT_ENV } from '../scripts/lib/cutover-manifest-check.mts'
import { runHostDeliverableGate } from '../scripts/lib/host-deliverable-gate.mts'
import { jobDoneHeavyRunner } from '../scripts/lib/job-done-offload.mts'
import type { WaitClock } from '../scripts/lib/post-job-placement.mts'
import type { SchedulerSpawn } from '../scripts/lib/post-job-remote-offload.mts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const BUDGET_MS = 60_000
const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-jd-capwait-')))
after(() => rmSync(root, { recursive: true, force: true }))
const gitEnv = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_CONFIG_GLOBAL: '/dev/null',
}
const git = (cwd: string, args: string[]) => {
  const r = spawnSync('git', ['-C', cwd, ...args], { env: gitEnv, encoding: 'utf8' })
  return { code: r.status ?? 1, stdout: String(r.stdout ?? '').trim(), stderr: String(r.stderr) }
}
const repo = join(root, 'repo')
const sh = (...args: string[]): string => {
  const r = git(repo, args)
  assert.equal(r.code, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout
}

mkdirSync(repo)
sh('init', '-q', '-b', 'main')
const common = git(ROOT, ['rev-parse', '--git-common-dir']).stdout
const objects = join(isAbsolute(common) ? common : join(ROOT, common), 'objects')
writeFileSync(join(repo, '.git', 'objects', 'info', 'alternates'), `${objects}\n`)
writeFileSync(join(repo, 'a.txt'), 'a\n')
sh('add', '-A')
sh('commit', '-q', '-m', 'base')
sh('checkout', '-q', '-b', 'agents/feat')
writeFileSync(join(repo, 'b.txt'), 'b\n')
sh('add', '-A')
sh('commit', '-q', '-m', 'feat')

const state = join(root, 'state')
mkdirSync(state)
const pool = { nodes: [{ name: 'local', disabled: true }, 'kovo-test-nohost-1'] }
writeFileSync(join(state, 'compute-pool.json'), JSON.stringify(pool))
const promptFile = join(root, 'brief.md')
const manifest = JSON.stringify({ exit_commands: [{ id: 'proof', cmd: ['true'] }] })
writeFileSync(
  promptFile,
  `# Stream: feat\n\n## Deliverable Check\n\n\`\`\`json\n${manifest}\n\`\`\`\n`,
)

/** Fake clock: `sleep` advances time, no real wait. */
function fakeClock(): WaitClock & { slept: number[] } {
  let t = 0
  const slept: number[] = []
  return {
    slept,
    now: () => t,
    sleep: ms => void (slept.push(ms), (t += ms)),
    mark: () => ({ path: null, offset: 0 }),
    wake: () => 'journal_off',
  }
}

/** pool-scheduler stand-in: `picks` answers the picks in order (last one repeats); remote-exec exits `exit`. */
function scheduler(picks: readonly string[], exit: number, seen: string[][]): SchedulerSpawn {
  let n = 0
  return args => {
    seen.push([...args])
    if (args[0] === 'pick') {
      const why = picks[Math.min(n++, picks.length - 1)]!
      const d =
        why === 'place'
          ? { action: 'place', node: 'kovo-worker-1', host: 'kovo-worker-1', leaseId: 'L1' }
          : { action: 'wait', reason: why }
      return { status: 0, stdout: `${JSON.stringify(d)}\n`, stderr: '' }
    }
    if (args[0] === 'release') return { status: 0, stdout: '{}\n', stderr: '' }
    assert.equal(args[0], 'remote-exec')
    const res = { ok: exit === 0, exitCode: exit, fallbackLocal: false }
    return { status: exit, stdout: `${JSON.stringify(res)}\n`, stderr: `remote-check exit=${exit}` }
  }
}

function gate(picks: readonly string[], exit = 0) {
  const lines: string[] = []
  const seen: string[][] = []
  const clock = fakeClock()
  const env = {
    ...gitEnv,
    KOVO_TMPDIR: root,
    KOVO_STATE_DIR: state,
    KOVO_POOL_OFF: undefined,
    [DELIVERABLE_TIMEOUT_ENV]: String(BUDGET_MS),
  }
  const verdict = runHostDeliverableGate(
    { stream: 'feat', branch: 'agents/feat', promptFile },
    {
      repoRoot: repo,
      env,
      git,
      say: l => void lines.push(l),
      runHeavy: jobDoneHeavyRunner(scheduler(picks, exit, seen), clock),
    },
  )
  const count = (verb: string) => seen.filter(a => a[0] === verb).length
  return {
    verdict,
    log: lines.join('\n'),
    picks: count('pick'),
    execs: count('remote-exec'),
    clock,
  }
}

test('(a) pool_saturated, then placed: the deliverable check runs remotely and its exit is the verdict', () => {
  const pass = gate(['pool_saturated', 'pool_saturated', 'place'], 0)
  assert.equal(pass.verdict.ok, true, JSON.stringify(pass))
  assert.equal(pass.picks, 3)
  assert.equal(pass.execs, 1)
  assert.equal(pass.clock.slept.length, 2)
  assert.match(
    pass.log,
    /POST_JOB_OFFLOAD_WAIT label=deliverable-exit-cmd reason="pick: pool_saturated"/,
  )
  assert.doesNotMatch(pass.log, /JOB_DONE_OFFLOAD_UNPLACED|DELIVERABLE_CHECK_FAILED/)

  const fail = gate(['pool_saturated', 'place'], 1)
  assert.equal(fail.verdict.ok, false, JSON.stringify(fail))
  assert.match(fail.verdict.why, /^exit=1 .*remote-check exit=1/)
  assert.equal(fail.execs, 1)
})

test('(a) priority_yield (a critical job is waiting for the nodes) is waited out like a full pool', () => {
  const r = gate(['priority_yield', 'pool_saturated', 'priority_yield', 'place'], 0)
  assert.equal(r.verdict.ok, true, JSON.stringify(r))
  assert.equal(r.picks, 4)
  assert.equal(r.execs, 1)
  assert.match(
    r.log,
    /POST_JOB_OFFLOAD_WAIT label=deliverable-exit-cmd reason="pick: priority_yield"/,
  )
  assert.doesNotMatch(r.log, /JOB_DONE_OFFLOAD_UNPLACED|DELIVERABLE_CHECK_INFRA_FAULT/)
})

test('(b) a non-capacity unplaced reason fails closed at once (no wait)', () => {
  const r = gate(['no_capacity'])
  assert.equal(r.verdict.ok, false, JSON.stringify(r))
  assert.equal(r.picks, 1)
  assert.equal(r.execs, 0)
  assert.deepEqual(r.clock.slept, [])
  assert.match(
    r.log,
    /JOB_DONE_OFFLOAD_UNPLACED kind=deliverable-exit-cmd reason="pick: no_capacity"/,
  )
  assert.match(r.verdict.why, /deliverable-exit-cmd not run \(pick: no_capacity\); failing closed/)
})

test('(c) a pool full for longer than the deliverable budget: the check still runs once, and its exit is the verdict', () => {
  const full = Array.from({ length: 10 }, () => 'pool_saturated')
  const r = gate([...full, 'place'], 1)
  assert.ok(r.clock.slept.reduce((a, b) => a + b, 0) > 3 * BUDGET_MS, `${r.clock.slept}`)
  assert.deepEqual([r.picks, r.execs], [11, 1])
  assert.match(r.verdict.why, /^exit=1 .*remote-check exit=1/)
  assert.doesNotMatch(r.log, /JOB_DONE_OFFLOAD_UNPLACED|DELIVERABLE_CHECK_INFRA_FAULT/)
  // A wait that ends without a machine still names no verdict: the typed infra fault, never a pass or a branch FAIL.
  const never = gate([...full, 'no_eligible_node'])
  assert.deepEqual([never.verdict.ok, never.execs], [false, 0])
  assert.match(never.log, /DELIVERABLE_CHECK_INFRA_FAULT job=feat branch=agents\/feat/)
})
