/**
 * A Docker suite (merge-docker-suite.mts) that failed on its node runs again on another one, which decides, for the check before
 * queueing and the landing alike. Real processes over `pool-scheduler.mjs remote-exec` (helpers/docker-suite-rig.ts).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { INFRA_FAULT_EXIT, SUITE_TIMED_OUT_EXIT } from '../scripts/lib/merge-infra-verdict.mts'
import { unclassifiedBounceRepair } from '../scripts/lib/kovo-dispatch-gate-repair.mts'
import { preEnqueueMerge } from '../scripts/lib/kovo-dispatch-merge-failure.mts'
import { BOTH, inTurn, lane, NODE } from './helpers/docker-suite-rig.ts'

test('a suite that fails and then passes on another worker is cleared for both callers, with one line each', async t => {
  const l = lane(t, BOTH, 1, inTurn('exit 1', 'exit 0'))
  for (const { got, retries, stderr } of Object.values(await l.both())) {
    assert.ok(got.ok, JSON.stringify(got))
    assert.equal(retries.length, 1, stderr)
    const [suite, from, to, what] = retries[0]!
    assert.deepEqual([suite, what], [l.files[0], 'failed outcome=passed decides=host_cleared'])
    assert.deepEqual([from, to].toSorted(), BOTH)
  }
})

test('a suite that fails on two workers rejects the branch with both and the second error, and auto-repair gets its file', async t => {
  const l = lane(
    t,
    BOTH,
    1,
    inTurn('echo the slow one >&2; exit 1', 'echo the real one >&2; exit 1'),
  )
  const file = l.files[0]!
  const why = ({ retries: [r] }: { retries: string[][] }) =>
    new RegExp(`${file} failed: on ${r![1]} and ${r![2]}: .*the real one`)
  const repair = (merge: { line?: string; summary?: string; logPath?: string }) => {
    const verdict = unclassifiedBounceRepair({
      ...{ stream: 's', branch: 'agents/s', lease: ['src/a.ts'], merge, say: () => {} },
      ...{ isRedLock: false, touchesKernel: false, priorRepairRounds: 0 },
      deriveLease: () => assert.fail('the lease is declared'),
    })
    assert.ok(verdict.kind === 'bounded_repair', JSON.stringify(verdict))
    assert.deepEqual(verdict.decision.failingTests, [file])
  }
  const { queued: queue, landed: landing } = await l.both()
  assert.ok(!queue.got.ok, JSON.stringify(queue.got))
  assert.deepEqual([queue.got.reason, queue.got.failedFiles], ['docker-suite', [file]])
  assert.match(queue.got.firstError, why(queue))
  assert.equal(queue.retries.length, 1, queue.stderr)
  repair(preEnqueueMerge('s', queue.got))
  assert.ok(!landing.got.ok && landing.got.fault === 'lane', JSON.stringify(landing.got))
  assert.match(landing.got.reason, why(landing))
  assert.equal(landing.retries.length, 1, landing.stderr)
  repair({ line: landing.got.reason, logPath: landing.got.logPath })
})

test('without a second worker the first failure stands, and the line says that none ran', async t => {
  const l = lane(t, [NODE], 1, inTurn('echo the only one >&2; exit 1', 'exit 0'))
  for (const { got, retries, stderr } of Object.values(await l.both())) {
    assert.ok(!got.ok, JSON.stringify(got))
    const text = 'detail' in got ? got.detail : got.reason
    assert.match(text, /failed: on kovo-test-a, no result from a second worker: .*the only one/)
    assert.deepEqual(retries, [])
    assert.match(
      stderr,
      /^\[docker-suite\] DOCKER_SUITE_CROSS_HOST_RETRY_SKIPPED suite=\S+ from=kovo-test-a first=failed decides=first_failure reason="/m,
    )
  }
})

for (const [name, end] of [
  ['has no image or daemon', `exit ${INFRA_FAULT_EXIT}`],
  ['dies on its worker', 'kill -s KILL $$'],
  ['runs out of time', `exit ${SUITE_TIMED_OUT_EXIT}`],
] as const)
  test(`a second run that ${name} gives no result: the first failure stands`, async t => {
    const l = lane(t, BOTH, 1, inTurn('echo the first one >&2; exit 1', end))
    for (const { got, retries } of Object.values(await l.both())) {
      assert.ok(!got.ok, JSON.stringify(got))
      const text = 'detail' in got ? got.detail : got.reason
      assert.match(text, /failed: on \S+, no result from a second worker: .*the first one/)
      assert.match(retries[0]![3]!, / decides=first_failure$/)
    }
  })
