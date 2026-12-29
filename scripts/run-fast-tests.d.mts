import type { GateRankStats } from './lib/dynamic-test-slots.mts'

/** Type surface for `run-fast-tests.mjs` consumed by `.mts` / `.ts` modules (extend when a typed caller needs more). */
export interface TestSlotStats {
  readonly waited: number
  readonly acquisitions: number
  readonly waitedMs: number
  readonly maxWaitMs: number
  readonly slots: number
  readonly dir: string
  readonly heavy: number
  readonly maxWeight: number
  readonly watchErrors: number
  /** Slots the host offered at the last claim or hand-back, and the fewest it offered during the run. */
  readonly capacity: number
  readonly minCapacity: number
  /** Host slot claims behind the unit acquisitions (lib/test-slot-custody.mts): O(lanes), not O(files). */
  readonly hostClaims: number
  /** How a merge gate's capacity counted lower-priority load (`createHostTestSlotPool`); null for every other run. */
  readonly rank?: GateRankStats | null
}
export declare function formatTestSlotStats(stats: TestSlotStats | null | undefined): string | null
