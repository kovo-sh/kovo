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
import type { RoundState } from './prove-round-state.ts'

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

/**
 * Round open: acquire the round's exclusive lease on the target origin before any script hop. A refused acquisition
 * (`wait_timeout` / `aborted` / `barrier_disposed`) stays the session's rejected hold, so every hop of the round on the
 * origin fails closed on it; it is counted here and never becomes a verdict.
 */
export async function acquireQuietWindowAtRoundOpen(
  core: ProveHostCore,
  state: Pick<RoundState, 'explore' | 'session' | 'clock' | 'signal'>,
  oracle: string,
): Promise<void> {
  if (state.explore || core.originQuiesce.kind !== 'bound' || !oracleReadsQuiesceWindow(oracle))
    return
  core.onCounter?.('coding_prove.quiesce.lease_at_round_open')
  try {
    await roundHopQuiesceOf(core, state, core.targetOrigin, state.signal)
  } catch (err) {
    const code = (err as { code?: unknown } | null)?.code
    core.onCounter?.(
      `coding_prove.quiesce.lease_at_round_open_refused.${typeof code === 'string' ? code : 'error'}`,
    )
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
