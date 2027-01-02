/** Type surface for `pool-heavy-procs.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
/** Heavy process trees: the total, plus per-kind counts and ramped cores when the census has the breakdown. */
export interface HeavyCensus {
  readonly total: number
  readonly kindCores?: Readonly<Record<string, number>>
  readonly [kind: string]: unknown
}
/** Launch-burst window of a heavy group (the load1 lag bridge). */
export declare const HEAVY_RAMP_MS: number
export declare const HEAVY_PS_ARGS: readonly string[]
export declare const PGID_PS_ARGS: readonly string[]
export declare const REMOTE_HEAVY_PROC_AWK: string
export declare function countHeavyProcesses(psText: string): HeavyCensus
export declare function parseHeavyField(token: unknown): HeavyCensus | null
