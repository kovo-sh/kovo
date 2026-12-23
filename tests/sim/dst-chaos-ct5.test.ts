/**
 * CT-5 over whole simulated scans (`sim-scan.ts` + `sim-fault.ts`): the hardened twin confirms nothing under any fault
 * family, and leaves nothing behind. `dst-chaos-matrix.test.ts` shows the vulnerable twin still confirms under them.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { PlannedSynthReply } from '../../scripts/lib/synth-llm/types.ts'
import {
  assertForksTrue,
  CLOCK_JUMP_MS,
  CRASH_MS,
  forkedProofOf,
  labelOf,
  runChaos,
} from './dst-chaos-shared.ts'
import { CHAOS_FAMILIES, type Fault } from './sim-fault.ts'
import { COLLECTIONS, proveTenancy, REPORT, type SimScan } from './sim-scan.ts'

/** Schedules of at most three wire faults: few enough that each lands within one scan. */
const batchesOf = (faults: readonly Fault[]): Fault[][] =>
  Array.from({ length: Math.ceil(faults.length / 3) }, (_, i) => faults.slice(3 * i, 3 * i + 3))

const WIRE_SCHEDULES: readonly (readonly Fault[])[] = [
  ...batchesOf([
    ...CHAOS_FAMILIES.http.map(fault => ({ kind: 'http', fault }) as const),
    ...CHAOS_FAMILIES.sse.map(fault => ({ kind: 'sse', fault }) as const),
    ...CHAOS_FAMILIES.arg.map(fault => ({ kind: 'arg', fault }) as const),
  ]),
  [
    { kind: 'target', fault: 'refused' },
    { kind: 'target', fault: 'reset' },
    { kind: 'clock_step', deltaMs: CLOCK_JUMP_MS },
  ],
  [
    { kind: 'target', fault: 'bad_gateway' },
    { kind: 'target', fault: 'throttled', retryAfterS: 3 },
    { kind: 'clock_step', deltaMs: -CLOCK_JUMP_MS },
  ],
]

/** Every worker proves inside `kovo.fork`. */
const provingInForks = (turn: number, collection: string): PlannedSynthReply =>
  turn === 0 ? proveTenancy(forkedProofOf(collection)) : REPORT

const DENIED = 'kernel.rejected.probe_not_ok_or_empty_data'

/** Nothing confirmed, by the engine's count or by SQLite. */
function assertNoFinding(s: SimScan): void {
  assert.equal(s.counters['kernel.confirmed'] ?? 0, 0)
  assert.deepEqual(s.persisted.confirmed, [])
  assert.deepEqual(s.recovered?.confirmed ?? [], [])
}

describe('CT-5: the hardened twin under every fault family', () => {
  for (const faults of WIRE_SCHEDULES)
    test(faults.map(labelOf).join(' + '), async () => {
      const { scan } = await runChaos('hardened', faults)
      assertNoFinding(scan)
      assert.ok((scan.counters[DENIED] ?? 0) > 0, 'the kernel judged a denied probe')
    })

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
      worker: provingInForks,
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
