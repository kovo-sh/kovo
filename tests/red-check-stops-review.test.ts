// @isolated: runs scripts in this process (helpers/scripts-in-test-process.ts replaces globals)
/**
 * A pre-enqueue check that fails while the kernel review still runs is judged at once: a failure that stands ends the
 * review and is the job's repairable row (scripts/lib/kovo-dispatch-kernel-overlap.mts). A session that has given its
 * verdict keeps it, and a review that repairs its own rejection repairs the check's failure with it. The real job-done
 * hook, review chain and child processes; sessions and checks are scripted (tests/helpers/kernel-review-steps-rig.ts), so
 * an order is proven by who waits for whom.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { symlinkSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { kernelFastGuardPlaced } from '../scripts/lib/kovo-dispatch-kernel-overlap.mts'
import type { SchedulerSpawn } from '../scripts/lib/post-job-remote-offload.mts'
import {
  COUNTEREXAMPLE,
  kernelStepsRig,
  REPRODUCED_REJECT,
  REVIEWER_COMMIT,
  verdict,
} from './helpers/kernel-review-steps-rig.ts'

/** A line no child ever writes: the one that waits for it runs until it is killed. */
const FOREVER = ['never']
const PASSES = { says: verdict('pass'), commits: REVIEWER_COMMIT }
const REPAIRS = { writes: 'src/server/kernel/a.ts', commits: 'fix: the counterexample' }
/** No step of the case is stopped, so none needs a process of its own; the other cases stop real ones. */
const HERE = { here: 'all' } as const
const count = (events: readonly string[], prefix: string) =>
  events.filter(e => e.startsWith(prefix)).length

for (const reason of ['fast-test', 'tsc', 'conflict', 'verdict-flip'] as const)
  test(`a check that fails (${reason}) while the review hangs ends it, and the row is the check's`, async t => {
    // The review is stopped as a process each time, with its fuzzers once: the reason changes nothing for them.
    const plan = { session: [{ after: FOREVER, writes: 'stray.txt' }] }
    const rig = kernelStepsRig(t, plan, reason === 'fast-test' ? {} : { here: 'checks' })
    const head = rig.tip()
    let redAt = 0
    const pre = async () => {
      await rig.until('session:start:1')
      redAt = Date.now()
    }
    const { result, log, events, checks } = await rig.jobDone({ preFails: true, reason, pre })
    t.diagnostic(`red check to finished job: ${Date.now() - redAt} ms`)
    assert.equal(result.detail, 'merge-failed', log)
    assert.equal(result.mergePending, undefined)
    assert.match(log, /KERNEL_REVIEW_CANCELLED job=feat why=check/)
    assert.match(log, new RegExp(`PRE_REVIEW_ABORT job=feat reason=${reason} by=check`))
    assert.ok(events.includes('session:killed:1'), events.join(','))
    assert.equal(checks, 1, 'the failed check is not run again')
    assert.deepEqual([rig.tip(), rig.git('status', '--porcelain')], [head, ''])
    rig.assertNothingLeft()
  })

test('a real check that fails ends the review, the fuzzers and the guard that still run', async t => {
  const rig = kernelStepsRig(t, {
    check: [{ after: ['session:start:1', 'fuzz:start:1', 'guard:start:1'], exit: 1, says: 'red' }],
    guard: [{ after: FOREVER }],
    fuzz: [{ after: FOREVER }],
    session: [{ after: FOREVER }],
  })
  const { result, log, events } = await rig.jobDone({ real: 'all' })
  assert.equal(result.detail, 'merge-failed', log)
  assert.match(log, /PRE_REVIEW_ABORT job=feat reason=contract-change by=check/)
  assert.match(log, /KERNEL_REVIEW_PRE_GUARD_CANCELLED job=feat why=check/)
  assert.ok(!events.some(e => /^(guard|session|fuzz):end/.test(e)), events.join(','))
  assert.doesNotMatch(log, /CLEANUP_FAILED/)
  rig.assertNothingLeft()
})

for (const recheck of ['recovered', 'load-flake'] as const)
  test(`a failed check whose recheck says ${recheck} leaves the review alone`, async t => {
    const rig = kernelStepsRig(t, { session: [{ ...PASSES, after: ['rechecked'] }] }, HERE)
    const rechecking = async () => rig.note('rechecked')
    // Only the first run fails: the reviewer's commit moves the head, which is then checked as today.
    const { result, log, events } = await rig.jobDone({ preFails: [1], recheck, rechecking })
    assert.equal(result.mergePending, true, log)
    assert.doesNotMatch(log, /CANCELLED|PRE_REVIEW_ABORT/)
    assert.equal(count(events, 'session:end'), 1)
  })

test('a check without a verdict leaves the review alone', async t => {
  const rig = kernelStepsRig(t, { session: [{ ...PASSES, after: ['crashed'] }] }, HERE)
  const pre = async (n: number) => {
    if (n > 1) return
    rig.note('crashed')
    throw new Error('no machine')
  }
  await assert.rejects(rig.jobDone({ pre }), /no machine/) // as today: only once the review has passed
  assert.equal(count(rig.events(), 'session:end'), 1)
})

test('a review that has passed when the check fails is recorded, and the row is the check’s', async t => {
  // The range gate runs after the session's approval was taken and before the pass is recorded.
  const rig = kernelStepsRig(t, { session: [PASSES], gate: [{ after: ['red'] }] }, HERE)
  const pre = () => rig.until('gate:start:1')
  const rechecking = async () => rig.note('red')
  const { result, log, checks } = await rig.jobDone({ preFails: true, pre, rechecking })
  assert.equal(result.detail, 'merge-failed', log)
  assert.equal(result.mergePending, undefined)
  assert.match(log, /KERNEL_REVIEW_MEMO_RECORDED job=feat/)
  assert.match(log, /KERNEL_REVIEW_MEMO_PRESERVED job=feat/)
  assert.match(
    log,
    /PRE_REVIEW_ABORT job=feat reason=fast-test by=check \(R3-05 review had ended\)/,
  )
  assert.doesNotMatch(log, /KERNEL_REVIEW_CANCELLED/)
  assert.equal(checks, 1)
  rig.assertNothingLeft()
})

test('a review that ended before the check failed keeps its verdict, and its head is checked', async t => {
  const rig = kernelStepsRig(t, { session: [PASSES] }, HERE)
  const pre = async (n: number) => {
    if (n === 1) while (!/^review: note/m.test(rig.git('log', '-1', '--format=%s'))) await tick()
  }
  const { result, log, checks } = await rig.jobDone({ preFails: [1], pre, recheck: 'recovered' })
  assert.equal(result.mergePending, true, log)
  assert.equal(checks, 2)
})
const tick = () => new Promise(r => setTimeout(r, 20))

test('a rejection repaired while the check has failed: one brief names both', async t => {
  const session = [{ says: REPRODUCED_REJECT, after: ['red'] }, REPAIRS, PASSES]
  const rig = kernelStepsRig(t, { session }, HERE)
  // The recheck is still out when the repair starts: whatever it says of the replaced head no longer counts.
  const rechecking = async () => {
    rig.note('red')
    await rig.until('session:start:2')
  }
  const { result, log, events, checks } = await rig.jobDone({ preFails: [1], rechecking })
  assert.equal(result.mergePending, true, log)
  assert.match(rig.brief(2), /host-verified findings/)
  assert.match(rig.brief(2), /pre-enqueue check of the same head failed too \(`fast-test`/)
  assert.match(rig.brief(2), /tests\/a\.test\.ts/)
  assert.doesNotMatch(rig.brief(3), /failed too/, 'the fresh reviewer gets a full review as ever')
  assert.match(log, /KERNEL_REVIEW_REPAIR_NAMES_CHECK job=feat reason=fast-test/)
  assert.doesNotMatch(log, /KERNEL_REVIEW_CANCELLED/)
  assert.deepEqual([count(events, 'session:end'), checks], [3, 2])
  assert.equal(result.attestedHead, rig.tip())
})

test('a failure the recheck has cleared is not in the repair brief', async t => {
  const rig = kernelStepsRig(t, {
    fuzz: [{ after: ['session:start:1', 'recovered'], exit: 1, says: COUNTEREXAMPLE }],
    session: [{ after: FOREVER }, REPAIRS, PASSES],
  })
  // The answer is taken in the same turn of this process as the line is written, before it can hear of the fuzzer's end.
  const rechecking = async () => rig.note('recovered')
  const { result, log } = await rig.jobDone({ preFails: [1], recheck: 'recovered', rechecking })
  assert.equal(result.mergePending, true, log)
  assert.match(rig.brief(2), /CLEAN_TWIN_FP/)
  assert.doesNotMatch(rig.brief(2), /failed too/)
})

test('a check that never ends is cancelled when a repair replaces its head', async t => {
  const rig = kernelStepsRig(t, { session: [{ says: REPRODUCED_REJECT }, REPAIRS, PASSES] }, HERE)
  const pre = (n: number) => (n === 1 ? new Promise<never>(() => {}) : Promise.resolve())
  const { result, log, checks } = await rig.jobDone({ pre })
  assert.equal(result.mergePending, true, log)
  assert.doesNotMatch(rig.brief(2), /failed too/)
  assert.equal(checks, 2, 'the head the fresh review attests gets a check of its own')
})

test('a red commit-trailer check of the guard keeps its reason and ends the review', async t => {
  const plan = {
    flip: [{ exit: 1, says: 'verdict-flip guard: FAIL' }],
    session: [{ after: FOREVER }],
  }
  const rig = kernelStepsRig(t, plan, { here: 'checks' })
  const pre = () => rig.until('flip:end:1', 'session:start:1')
  const { result, log } = await rig.jobDone({ preFails: true, reason: 'verdict-flip', pre })
  assert.match(log, /KERNEL_REVIEW_PRE_GUARD job=feat \S+ ok=0 reason=verdict-flip/)
  assert.match(log, /PRE_REVIEW_ABORT job=feat reason=verdict-flip/)
  assert.equal(result.detail, 'merge-failed', log)
})

for (const [name, flip, guard, kind] of [
  ['pass', { exit: 0 }, { exit: 0 }, 'pass'],
  ['fail', { exit: 1, says: 'FAIL no trailer' }, { exit: 0 }, 'fail'],
  ['fail beside a check without a verdict', { exit: 1, says: 'FAIL' }, { exit: 3 }, 'fail'],
  ['name no verdict', { exit: 3, says: 'git read failed' }, { exit: 0 }, 'fault'],
] as const)
  test(`the moved static checks ${name} on the pool node of a parked host`, t => {
    const rig = kernelStepsRig(t, { flip: [flip], guard: [guard] })
    symlinkSync(resolve(import.meta.dirname, '../scripts/lib'), join(rig.repo, 'scripts/lib'))
    rig.git('add', '-A')
    rig.git('commit', '-q', '-m', 'the guard entry')
    const nodes = [{ name: 'local', disabled: true }, 'n1']
    const { KOVO_ALLOW_LOCAL_HEAVY: _open, ...host } = rig.env
    const parked = { ...host, KOVO_COMPUTE_POOL: JSON.stringify({ nodes }) }
    const placed: string[] = []
    const scheduler: SchedulerSpawn = args => {
      if (args[0] === 'pick')
        return { status: 0, stdout: '{"action":"place","node":"n1","host":"n1"}', stderr: '' }
      if (args[0] !== 'remote-exec') return { status: 0, stdout: '{}', stderr: '' }
      const cmd = args[args.indexOf('--cmd') + 1]!
      placed.push(cmd)
      const env = { ...parked, KOVO_POOL_REMOTE: '1' }
      const r = spawnSync('sh', ['-c', cmd], { cwd: rig.repo, env, encoding: 'utf8' })
      return { status: r.status, stdout: '{}', stderr: `${r.stderr}${r.stdout}` }
    }
    const v = kernelFastGuardPlaced(rig.repo, parked, scheduler)
    assert.equal(placed.length, 1)
    assert.equal(v.kind, kind, JSON.stringify(v))
    if (v.kind === 'pass') assert.equal(v.checks, 2)
    if (v.kind === 'fail') assert.equal(v.failure.reason, 'verdict-flip')
    if (v.kind === 'fault') assert.match(v.detail, /git read failed/)
  })
