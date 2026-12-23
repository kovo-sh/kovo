/**
 * The ONE owner of a run's deadline reserve: the wall clock a run keeps between its admission deadline and its outer
 * hard stop. Every deadline reader (`computeV9DeadlineMs`, `computeV9RunHardStop`, the CLI and the realistic bench,
 * which hand the operator's whole timeout through as `maxDurationMs`) subtracts it exactly once.
 */

/** Reserve ceiling (ms): drain, settlement and report persistence of a run of any length. */
// kovo-cap: physical:RUN_DEADLINE_RESERVE (wall clock kept before the outer hard stop; never a work cap)
const RUN_DEADLINE_RESERVE_MAX_MS = 15_000
/** Short runs keep this share of their total instead, so a short run is never reserve-only. */
const RUN_DEADLINE_RESERVE_SHARE = 0.1

/** The run's single deadline reserve: `min(15s, 10% of the total)`. */
export const runDeadlineReserveMs = (totalMs: number): number =>
  Math.min(RUN_DEADLINE_RESERVE_MAX_MS, Math.round(RUN_DEADLINE_RESERVE_SHARE * totalMs))

/**
 * How long past its deadline a run lets proof rounds ALREADY in flight settle: half the reserve, so the drain and the
 * report still have the other half before the hard stop. Nothing new is admitted in it.
 */
export const runSettleGraceMs = (totalMs: number): number =>
  Math.floor(Math.max(0, runDeadlineReserveMs(totalMs)) / 2)

/** The last instant a session opened at `nowMs` may still be settling a proof round (`undefined`: no deadline). */
export const settleDeadlineMs = (
  deadlineMs: number | undefined,
  nowMs: number,
): number | undefined =>
  deadlineMs === undefined ? undefined : deadlineMs + runSettleGraceMs(deadlineMs - nowMs)
