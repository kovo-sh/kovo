/**
 * Merge-gate hang / waiver ceilings, re-exported by the `src/server/run-safety-budgets.ts` facade. The consumers are
 * merge-train scripts (`scripts/lib/remote-gate-ceiling.mts`, `merge-batch-main-red.mts`, `merge-batch-publish.mts`,
 * `post-merge-p0-dispatch.mts`),
 * which import this leaf directly: the facade's import closure would double `pool-scheduler.mjs` start-up on every
 * placement poll.
 */
import { resolveBoundedBudgetCap } from './run-safety-budgets-bounds.ts'
/**
 * A hung remote gate (e.g. a test thread blocked in a sync wait, deaf to every JS signal handler) holds its pool slot
 * forever unless something outside it kills the process tree.
 * - `remoteGateWallMs`: wall-clock ceiling on one `pool-scheduler remote-gate` run; past it the remote process tree is
 *   SIGKILLed by pid over a second ssh and the gate exits INFRA_FAULT (inconclusive, run elsewhere).
 * - `remoteGateKillGraceMs`: after that remote kill, how long the local ssh may take to close before it is SIGKILLed.
 * - `flakyRedWaiverMaxMs`: how long an open FLAKY ledger record (opened by its first flaky row since the last landed
 *   fix) may waive an N/N base reproduction. Past it the reproduction is MAIN_RED (the 24h auto-quarantine window).
 * - `landingPushOutageMaxMs`: how long a landing push incident (origin refusing pushes since its `at`) stays a free
 *   `environment` re-queue. Past it every refused landing is LANDING_PUSH_OUTAGE_EXHAUSTED: it spends a re-queue
 *   attempt and the incident ledger says so (the train stops cycling tickets through gates origin will not take).
 * - `dispatchStartIdleMs`: no-progress window of a post-merge fix dispatcher before its `[kovo-dispatch] start` marker
 *   (`scripts/lib/post-merge-p0-dispatch.mts` `awaitStart`). Every byte its log gains restarts the window; a
 *   dispatcher silent for the whole window is SIGTERMed (process group) and its claim released.
 * - `p0UnownedRetryPeriodMs`: the standing merge-queue consumer's timer (`scripts/lib/post-merge-p0-retry-timer.mts`)
 *   period; it is also the first step of the per-P0 start-failure backoff (`post-merge-p0-retry-schedule.mts`:
 *   period * 2^(failures-1)), so an unowned P0 is re-dispatched without waiting for the next landing.
 * - `p0RetryBackoffCapMs`: ceiling of that doubling backoff; past MAX_RECLAIMS a P0 is still retried at this pace.
 * Env overrides (`MERGE_GATE_HANG_ENV_KEYS`) may only lower a value: the defaults are the hard ceilings.
 */
export const MERGE_GATE_HANG_BUDGETS = {
  remoteGateWallMs: 3_600_000,
  remoteGateKillGraceMs: 10_000,
  flakyRedWaiverMaxMs: 24 * 3_600_000,
  landingPushOutageMaxMs: 3_600_000,
  dispatchStartIdleMs: 120_000,
  p0UnownedRetryPeriodMs: 180_000,
  p0RetryBackoffCapMs: 1_800_000,
} as const
const MERGE_GATE_HANG_ENV_KEYS = {
  remoteGateWallMs: 'KOVO_REMOTE_GATE_WALL_MS',
  remoteGateKillGraceMs: 'KOVO_REMOTE_GATE_KILL_GRACE_MS',
  flakyRedWaiverMaxMs: 'KOVO_FLAKY_RED_WAIVER_MAX_MS',
  landingPushOutageMaxMs: 'KOVO_LANDING_PUSH_OUTAGE_MAX_MS',
  dispatchStartIdleMs: 'KOVO_DISPATCH_START_IDLE_MS',
  p0UnownedRetryPeriodMs: 'KOVO_P0_UNOWNED_RETRY_PERIOD_MS',
  p0RetryBackoffCapMs: 'KOVO_P0_RETRY_BACKOFF_CAP_MS',
} as const
/** `MERGE_GATE_HANG_ENV_KEYS[key]` (lower-only) > default, clamped to `[1, default]`. */
export function resolveMergeGateHangBudget(
  key: keyof typeof MERGE_GATE_HANG_BUDGETS,
  env: Readonly<Record<string, string | undefined>>,
): number {
  const ceiling = MERGE_GATE_HANG_BUDGETS[key]
  return resolveBoundedBudgetCap(undefined, MERGE_GATE_HANG_ENV_KEYS[key], ceiling, ceiling, env)
}
/**
 * Physical read ceiling (OOM guard) of the gate-unit shadow p50 history: `scripts/lib/gate-unit-cache.mts` summary
 * reads only this tail of the append-only `shadow-runs.jsonl` (the partial first line dropped) and reports
 * `history_truncated_bytes=<n>` when it bounds the read.
 */
export const GATE_UNIT_SHADOW_HISTORY_TAIL_BYTES = 4 * 1024 * 1024
