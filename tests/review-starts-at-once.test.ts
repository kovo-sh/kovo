/**
 * A kernel review starts the moment coding ends: job-done runs the review, the kernel fast guard and the fuzzers side by
 * side (scripts/lib/kovo-dispatch-kernel-steps.mts), and enqueues nothing before all of them passed on one head. The real
 * job-done hook and review chain, and in the first case every step as its own process; the sessions and checks themselves
 * are scripted (tests/helpers/kernel-review-steps-rig.ts).
 */
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  COUNTEREXAMPLE,
  kernelStepsRig,
  REVIEWER_COMMIT,
  verdict,
} from './helpers/kernel-review-steps-rig.ts'

/** A line no child ever writes: the one that waits for it runs until it is killed. */
const FOREVER = ['never']
const PASSES = { says: verdict('pass'), commits: REVIEWER_COMMIT }
/** Nothing in the case has a reason to stop a step, so none needs a process of its own. */
const HERE = { here: 'all' } as const
/** Only the review is stopped, or must be seen not to be: it is a process, the guard and the fuzzers are not. */
const GUARD_AND_FUZZERS_HERE = { here: 'checks' } as const
const count = (events: readonly string[], prefix: string) =>
  events.filter(e => e.startsWith(prefix)).length
const step = (log: string, name: string) =>
  new RegExp(`KERNEL_REVIEW_STEP job=feat step=${name} ms=\\d+ start=\\S+Z end=\\S+Z`).test(log)

test('the review, the guard and the fuzzers overlap, and the branch is enqueued once all passed', async t => {
  // Each of the three ends only after the other two have started: run one after the other, this never finishes.
  const rig = kernelStepsRig(t, {
    guard: [{ after: ['session:start:1', 'fuzz:start:1'] }],
    fuzz: [{ after: ['session:start:1', 'guard:start:1'] }],
    session: [{ ...PASSES, after: ['guard:start:1', 'fuzz:start:1'] }],
  })
  const { result, log } = await rig.jobDone()
  assert.equal(result.exit, 0, log)
  assert.equal(result.mergePending, true)
  assert.equal(result.attestedHead, rig.tip())
  for (const name of ['guard', 'fuzz', 'wait', 'review'])
    assert.ok(step(log, name), `${name}\n${log}`)
})

test('a red guard cancels the running review and is the job failure', async t => {
  const rig = kernelStepsRig(
    t,
    {
      guard: [{ after: ['session:start:1'], exit: 1, says: 'secret found' }],
      session: [{ after: FOREVER, writes: 'stray.txt' }],
    },
    GUARD_AND_FUZZERS_HERE,
  )
  const head = rig.tip()
  // The check agrees with the guard once that is known to be red.
  const pre = (_n: number, said: (line: RegExp) => Promise<void>) => said(/step=guard /)
  const { result, log, events } = await rig.jobDone({ preFails: true, pre })
  assert.equal(result.exit, 1)
  assert.equal(result.detail, 'merge-failed')
  assert.equal(result.mergePending, undefined)
  assert.ok(events.includes('session:killed:1'), events.join(','))
  assert.match(log, /KERNEL_REVIEW_CANCELLED job=feat why=guard/)
  assert.match(log, /PRE_REVIEW_ABORT job=feat reason=fast-test/)
  assert.deepEqual([rig.tip(), rig.git('status', '--porcelain')], [head, ''])
})

test('a guard that fails once and passes its recheck does not cancel the review', async t => {
  const rig = kernelStepsRig(
    t,
    {
      guard: [{ exit: 1, says: 'flake' }],
      session: [{ ...PASSES, after: ['guard:end:1'] }],
    },
    GUARD_AND_FUZZERS_HERE,
  )
  const { result, log, events } = await rig.jobDone({ preFails: true, recheck: 'recovered' })
  assert.match(log, /PRE_REVIEW_FLAKE_RECOVERED/)
  assert.doesNotMatch(log, /KERNEL_REVIEW_CANCELLED/)
  assert.equal(count(events, 'session:end'), 1)
  assert.equal(result.exit, 0, log)
})

test('a review that rejects first waits for the fuzzer, then is the job failure', async t => {
  const rig = kernelStepsRig(
    t,
    {
      fuzz: [{ after: ['session:end:1'] }, { after: ['session:end:2'] }],
      session: [{ says: verdict('reject') }, { says: verdict('reject') }],
    },
    HERE,
  )
  const { result, log, events } = await rig.jobDone()
  assert.equal(result.detail, 'kernel-review-failed', log)
  assert.equal(result.mergePending, undefined)
  assert.match(log, /reviewer rejected twice without a host-verified repro/)
  assert.ok(events.includes('fuzz:end:1'), events.join(','))
})

test('a head that moves under the review fails closed', async t => {
  const rig = kernelStepsRig(
    t,
    {
      session: [{ says: verdict('pass'), commits: 'feat: someone else' }],
    },
    HERE,
  )
  const { result, log } = await rig.jobDone()
  assert.equal(result.detail, 'kernel-review-failed')
  assert.equal(result.mergePending, undefined)
  assert.match(log, /branch moved during the review/)
})

test('a review that passes before a fuzzer fails enqueues and records nothing', async t => {
  const rig = kernelStepsRig(
    t,
    {
      fuzz: [{ after: ['session:end:1'], exit: 1, says: COUNTEREXAMPLE }],
      session: [PASSES],
    },
    GUARD_AND_FUZZERS_HERE,
  )
  const { result, log } = await rig.jobDone({ job: { allowKernel: false } })
  assert.equal(result.detail, 'kernel-review-failed', log)
  assert.equal(result.mergePending, undefined)
  assert.match(log, /KERNEL_REVIEW_FAILED job=feat clean-twin fuzzer rejected: CLEAN_TWIN_FP/)
  assert.doesNotMatch(log, /KERNEL_REVIEW_PASS|MEMO_RECORDED/)
  assert.ok(!existsSync(join(rig.env.KOVO_STATE_DIR!, 'kernel-reviewer-sessions.jsonl')))
})

test('a fuzzer without a verdict cancels nothing, and the review fails closed on it', async t => {
  const rig = kernelStepsRig(
    t,
    {
      fuzz: [{ after: ['session:start:1'], exit: 3 }],
      session: [{ ...PASSES, after: ['fuzz:end:1'] }],
    },
    GUARD_AND_FUZZERS_HERE,
  )
  const { result, log, events } = await rig.jobDone()
  assert.equal(result.detail, 'kernel-review-failed', log)
  assert.match(log, /clean-twin fuzzer failed closed \(exit=3\)/)
  assert.deepEqual([count(events, 'session:end'), count(events, 'session:killed')], [1, 0])
})

test('a counterexample ends the session at once; its repair gets a review with fuzzers beside it', async t => {
  const rig = kernelStepsRig(
    t,
    {
      fuzz: [
        { after: ['session:start:1'], exit: 1, says: COUNTEREXAMPLE },
        { after: ['session:start:3'] },
      ],
      session: [
        { after: FOREVER, writes: 'stray.txt' },
        { writes: 'src/server/kernel/a.ts', commits: 'fix: the counterexample' },
        { ...PASSES, after: ['fuzz:start:2'] },
      ],
    },
    GUARD_AND_FUZZERS_HERE,
  )
  const job = { allowKernel: true, lease: ['src/server/kernel/**'] }
  const { result, log, events } = await rig.jobDone({ job })
  assert.equal(result.exit, 0, log)
  assert.equal(result.mergePending, true)
  assert.ok(events.includes('session:killed:1'), events.join(','))
  assert.equal(count(events, 'session:start'), 3)
  assert.match(log, /KERNEL_REVIEW_AUTO_REVISE job=feat attempt=1\/1/)
  assert.ok(step(log, 'repair'), log)
  assert.ok(!existsSync(join(rig.repo, 'stray.txt')), 'the cancelled session left no edit')
})
