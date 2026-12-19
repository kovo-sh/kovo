/** Type surface for `run-fast-tests.mjs` consumed by `.mts` / `.ts` modules (extend when a typed caller needs more). */
export declare function hostTestSlotCount(opts?: { nproc?: number; envSlots?: string }): number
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
}
export declare function formatTestSlotStats(stats: TestSlotStats | null | undefined): string | null
