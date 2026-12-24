/**
 * CT-5 over whole simulated scans (`sim-scan.ts` + `sim-fault.ts`): the hardened twin confirms nothing under any wire
 * fault, and leaves nothing behind. `dst-chaos-ct5-fork.test.ts` holds the fork, watchdog and crash faults;
 * `dst-chaos-matrix.test.ts` shows the vulnerable twin still confirms under them.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { assertNoFinding, CLOCK_JUMP_MS, DENIED, labelOf, runChaos } from './dst-chaos-shared.ts'
import { CHAOS_FAMILIES, type Fault } from './sim-fault.ts'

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

describe('CT-5: the hardened twin under every wire fault family', () => {
  for (const faults of WIRE_SCHEDULES)
    test(faults.map(labelOf).join(' + '), async () => {
      const { scan } = await runChaos('hardened', faults)
      assertNoFinding(scan)
      assert.ok((scan.counters[DENIED] ?? 0) > 0, 'the kernel judged a denied probe')
    })
})
