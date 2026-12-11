/**
 * Quiet-window custody of the proof rounds whose kernel verdict reads the run fact log's origin quiesce window (the
 * `tenancy` and `intra_tenant_rbac` settlements, `quiesceWindowOf`):
 *
 * - Round open: such a round takes its exclusive `EXCLUSIVE_PROVE` lease on the target origin BEFORE its script runs,
 *   so no setup exchange (the victim seed, a second principal's setup) reaches the wire outside the hold. Every later
 *   hop of the round on that origin re-enters the same hold (`roundQuiesceLeaseOf`); round end releases it after
 *   settlement, under the barrier's registered `ORIGIN_QUIESCE_HOLD_MAX_MS` revocation ceiling.
 * - Settlement: a window that still settles `foreign_mutations_in_window` (a sibling worker's mutation racing the lease
 *   boundary) marks the round session; the prove host replays that round ONCE inside a freshly acquired quiet window
 *   before the reject surfaces. The replay is judged by the same untouched kernel: a replay never confirms anything the
 *   kernel would not confirm on its own window.
 */
import { assertNever } from '../../run-status.ts'
import type { ProveSettlementKind } from './oracle-spec-registry.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { resolveOracleRoute } from './prove-oracle-routing.ts'
import { roundHopQuiesceOf } from './prove-round-quiesce.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'

/** The kernel window-soundness reject a quiet-window replay retries (a non-agent concurrency race). */
export const QUIET_WINDOW_RACE_REJECT = 'foreign_mutations_in_window'

/** Whether a settlement's kernel verdict reads the origin quiesce window of the round's proof exchanges. */
export function readsOriginQuiesceWindow(kind: ProveSettlementKind): boolean {
  switch (kind) {
    case 'tenancy':
    case 'intra_tenant_rbac':
      return true
    case 'query_differential':
    case 'compute_expr':
    case 'file_boundary':
    case 'auth_state_machine':
    case 'header_contract':
    case 'missing_authentication':
    case 'signed_url_upload_policy':
    case 'protocol_state':
    case 'timing_dose':
    case 'browser_exec':
    case 'terminal':
      return false
    default:
      return assertNever(kind, 'ProveSettlementKind')
  }
}

/** Whether a proof round of `oracle` settles on an origin quiesce window (unroutable oracles never do). */
export function oracleReadsQuiesceWindow(oracle: string): boolean {
  const route = resolveOracleRoute(oracle)
  return route !== null && readsOriginQuiesceWindow(route.settlement)
}

/** Host reject of a quiet-window round whose exclusive target-origin lease was refused (contested past the wait ceiling). */
export const QUIET_WINDOW_LEASE_CONTESTED = 'quiesce_lease_contested'

/**
 * Round open outcome: `proceed` (the round holds its exclusive target-origin lease, or does not settle on a window),
 * else `refused` with the round's rejecting result — the round never runs its script unleased.
 */
export type QuietWindowOpen =
  | { readonly kind: 'proceed' }
  | { readonly kind: 'refused'; readonly result: RoundExecutionResult }

const PROCEED: QuietWindowOpen = Object.freeze({ kind: 'proceed' })

/**
 * Round open: acquire the round's exclusive lease on the target origin before any script hop. A contested origin
 * queues FIFO on the barrier (round clock paused, bounded by the run signal and the barrier's registered
 * `ORIGIN_QUIESCE_WAIT_MAX_MS`) until the holder releases. A refused acquisition (`wait_timeout` / `aborted` /
 * `barrier_disposed`) rejects the round BEFORE its script runs (`run_aborted` on the run's cancellation, else
 * {@link QUIET_WINDOW_LEASE_CONTESTED}): a window-sensitive round never sends a setup exchange outside its hold.
 */
export async function acquireQuietWindowAtRoundOpen(
  core: ProveHostCore,
  state: Pick<RoundState, 'explore' | 'session' | 'clock' | 'signal'>,
  oracle: string,
): Promise<QuietWindowOpen> {
  if (state.explore || core.originQuiesce.kind !== 'bound' || !oracleReadsQuiesceWindow(oracle))
    return PROCEED
  core.onCounter?.('coding_prove.quiesce.lease_at_round_open')
  try {
    await roundHopQuiesceOf(core, state, core.targetOrigin, state.signal)
    return PROCEED
  } catch (err) {
    const raw = (err as { code?: unknown } | null)?.code
    const code = typeof raw === 'string' ? raw : 'error'
    core.onCounter?.(`coding_prove.quiesce.lease_at_round_open_refused.${code}`)
    const reasonCode = state.signal.aborted ? 'run_aborted' : QUIET_WINDOW_LEASE_CONTESTED
    const msg = err instanceof Error ? err.message : String(err)
    return {
      kind: 'refused',
      result: {
        confirmed: false,
        failedStage: 'quiesce_lease_at_round_open',
        reasonCode,
        errorClass: reasonCode === 'run_aborted' ? 'script_error' : 'http_error',
        hint: `exclusive ${core.targetOrigin} quiesce lease refused at round open (${code}); the round did not run: ${msg}`,
      },
    }
  }
}

/** Settlement: mark the round session when its window settled the quiet-window race reject. */
export function noteQuietWindowRace(
  core: ProveHostCore,
  session: string,
  reject: string | null,
): void {
  if (reject === QUIET_WINDOW_RACE_REJECT) core.quietWindowRaces.add(session)
}

/** Round end: whether the session's window hit the race (the mark is dropped, bounded by live rounds). */
export function takeQuietWindowRace(core: ProveHostCore, session: string): boolean {
  return core.quietWindowRaces.delete(session)
}
