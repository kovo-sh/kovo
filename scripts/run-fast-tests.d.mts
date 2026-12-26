/** Type surface for `run-fast-tests.mjs` consumed by `.mts` / `.ts` modules (extend when a typed caller needs more). */
import type { HostSlotPool, TestSlotCustody } from './lib/test-slot-custody.mts'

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
}
export declare function formatTestSlotStats(stats: TestSlotStats | null | undefined): string | null
export declare function createTestSlotPool(o: {
  readonly dir: string
  readonly slots: number
}): HostSlotPool & { releaseAll(): void }
/** `null`: a runner nested in a plain `node --test` suite is not metered (dynamic-test-slots.mts `isNestedInPlainTest`). */
export declare function createHostTestSlotPool(env?: NodeJS.ProcessEnv): TestSlotCustody | null
