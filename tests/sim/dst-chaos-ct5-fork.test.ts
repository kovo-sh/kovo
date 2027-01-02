/**
 * CT-5 over whole simulated scans, the host-side half: forks that boot slowly, fail to tear down or are unavailable, a
 * script the realm watchdog ends, and a crash mid-proof. The hardened twin confirms nothing under any of them;
 * `dst-chaos-ct5.test.ts` holds the wire faults.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { PlannedSynthReply } from '../../scripts/lib/synth-llm/types.ts'
import {
  assertForksTrue,
  assertNoFinding,
  CRASH_MS,
  DENIED,
  forkedProofOf,
  runChaos,
} from './dst-chaos-shared.ts'
import { COLLECTIONS, proveTenancy, REPORT, toolCall } from './sim-scan.ts'

/** Every worker proves inside `kovo.fork`. */
const provingInForks = (turn: number, collection: string): PlannedSynthReply =>
  turn === 0 ? proveTenancy(forkedProofOf(collection)) : REPORT

/** Every worker reads its collection on the live target first, then proves inside `kovo.fork`. */
const readingThenProvingInForks = (turn: number, collection: string): PlannedSynthReply =>
  turn === 0
    ? toolCall('read', 'bash', {
        command: 'kovo-run',
        stdin: `await kovo.user('member_a').fetch('${collection}')`,
      })
    : provingInForks(turn - 1, collection)

describe('CT-5: the hardened twin under fork, watchdog and crash faults', () => {
  test('forks that boot slowly, or whose teardown fails', async () => {
    for (const fault of ['slow_boot', 'dispose_fails'] as const) {
      const { scan } = await runChaos('hardened', [{ kind: 'fork', fault }], {
        worker: provingInForks,
      })
      assertNoFinding(scan)
      const { events } = assertForksTrue(scan)
      const reaped = events.filter(e => e.kind === 'reaped').map(e => e.forkId)
      const failed = events.filter(e => e.kind === 'dispose_failed').map(e => e.forkId)
      assert.deepEqual(reaped, failed, 'the run reaps exactly the forks whose teardown failed')
      assert.equal(failed.length > 0, fault === 'dispose_fails')
    }
  })

  test('a lab that cannot fork refuses every forked proof', async () => {
    const { scan } = await runChaos('hardened', [{ kind: 'fork', fault: 'unavailable' }], {
      worker: readingThenProvingInForks,
    })
    assertNoFinding(scan)
    assert.deepEqual(assertForksTrue(scan).events, [])
    assert.equal(scan.counters['coding_prove.fork.unavailable'], COLLECTIONS.length)
  })

  test('a script that never yields is ended by the realm watchdog, and only its round', async () => {
    const { scan } = await runChaos('hardened', [{ kind: 'realm_watchdog' }])
    assertNoFinding(scan)
    assert.equal(scan.counters['coding_prove.realm_microtasks_timeout'], 1)
    assert.equal(scan.counters[DENIED], COLLECTIONS.length - 1)
  })

  test('a crash mid-proof: the recovered run finishes and confirms nothing', async () => {
    const { scan } = await runChaos('hardened', [{ kind: 'crash_restart', atMs: CRASH_MS }])
    assertNoFinding(scan)
    assert.ok(scan.recovered !== null)
    assert.equal(scan.recovered.runStatus, 'running', 'the process died with the run open')
    assert.equal(scan.persisted.runStatus, 'complete')
    assert.equal(scan.counters[DENIED], COLLECTIONS.length)
  })
})
