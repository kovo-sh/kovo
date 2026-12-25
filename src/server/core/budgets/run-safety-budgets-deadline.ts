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

/** Share of the total the settle grace may grow to for a run whose forks boot slowly. */
// kovo-cap: physical:RUN_SETTLE_BOOT_GRACE (share of the operator's wall clock, inside it; never a work cap)
const RUN_SETTLE_BOOT_SHARE = 0.1

/** The reserve of a run with no measured fork boot: `min(15s, 10% of the total)`. */
const fixedReserveMs = (totalMs: number): number =>
  Math.min(RUN_DEADLINE_RESERVE_MAX_MS, Math.round(RUN_DEADLINE_RESERVE_SHARE * totalMs))

/**
 * How long past its deadline a run lets proof rounds ALREADY in flight settle: half the fixed reserve, so the drain and
 * the report still have the other half before the hard stop. A run whose latest fork checkout waited longer than that
 * (`observedForkBootMs`; `null`: none measured) gets that wait instead, at most `RUN_SETTLE_BOOT_SHARE` of the total.
 * Nothing new is admitted in it.
 */
export const runSettleGraceMs = (
  totalMs: number,
  observedForkBootMs: number | null = null,
): number => {
  const fixedMs = Math.floor(Math.max(0, fixedReserveMs(totalMs)) / 2)
  if (observedForkBootMs === null || !Number.isFinite(observedForkBootMs)) return fixedMs
  const ceilingMs = Math.floor(RUN_SETTLE_BOOT_SHARE * totalMs)
  return Math.max(fixedMs, Math.min(Math.ceil(observedForkBootMs), ceilingMs))
}

/**
 * The run's single deadline reserve: `min(15s, 10% of the total)`, plus whatever a measured fork boot adds to the settle
 * grace. The drain half never changes, so a longer grace starts earlier and never ends later.
 */
export const runDeadlineReserveMs = (
  totalMs: number,
  observedForkBootMs: number | null = null,
): number =>
  fixedReserveMs(totalMs) +
  runSettleGraceMs(totalMs, observedForkBootMs) -
  runSettleGraceMs(totalMs)

/** The last instant a session opened at `nowMs` may still be settling a proof round (`undefined`: no deadline). */
export const settleDeadlineMs = (
  deadlineMs: number | undefined,
  nowMs: number,
): number | undefined =>
  deadlineMs === undefined ? undefined : deadlineMs + runSettleGraceMs(deadlineMs - nowMs)
