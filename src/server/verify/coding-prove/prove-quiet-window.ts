/**
 * Quiet-window custody of the proof rounds whose kernel verdict reads the run fact log's origin quiesce window (the
 * `tenancy` and `intra_tenant_rbac` settlements, incl. the C59 `self_role_grant` / `resource_scoped_rbac` sub-oracles
 * that route through `intra_tenant_rbac`; {@link roundQuiesceWindowOf}):
 *
 * - Round open: such a round takes its exclusive `EXCLUSIVE_PROVE` lease on the target origin BEFORE its script runs,
 *   so no setup exchange (the victim seed, a second principal's setup) reaches the wire outside the hold. Every later
 *   hop of the round on that origin re-enters the same hold (`roundQuiesceLeaseOf`); round end releases it after
 *   settlement, under the barrier's registered `ORIGIN_QUIESCE_HOLD_MAX_MS` revocation ceiling.
 * - Settlement: a window that still settles `foreign_mutations_in_window` (a sibling worker's mutation racing the lease
 *   boundary) marks the round session; the prove host replays that round ONCE inside a freshly acquired quiet window
 *   before the reject surfaces. The replay is judged by the same untouched kernel: a replay never confirms anything the
 *   kernel would not confirm on its own window.
 * - Restore custody (C59): a self-grant round whose post-write read of `G` was served (confirmed or not) leaves the
 *   principal's privilege epoch open until the round's own `kovo.defer` restore ran. The host re-probes `G` and the
 *   principal's self read LAST in the cleanup phase, still under the round's exclusive lease; a principal `G` no longer
 *   denies, or whose session the restore killed, is quarantined on the origin (the run's prior-run grant veto every
 *   later C59 settlement is fed, and the denial witnesses every RBAC settlement drops), keyed by its C50 anchor.
 */
import { isHttpAuthDenied } from '../../kernel/fact-graph/predicates.ts'
import { assertNever } from '../../run-status.ts'
import type { ProveSettlementKind } from './oracle-spec-registry.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { resolveOracleRoute } from './prove-oracle-routing.ts'
import {
  proveOriginQuiesceWindow,
  quiesceWindowReject,
  type ProveQuiesceWindow,
} from './prove-prior-run-grants.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import { roundHopQuiesceOf } from './prove-round-quiesce.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import type {
  PrincipalCustodyAnchor,
  PrincipalEpochLedgerPort,
} from './prove-self-grant-settlement.ts'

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

/**
 * C47 W1-S3b: the round's proof-window origin quiescence off the run fact log (`window` = the anchor .. readback
 * exchanges the kernel judges; absent slots skipped) and its SE-08 telemetry: `kernel.<family>.quiesce_proof_verified`
 * when the minted proof holds, `coding_prove.quiesce.rejected.<code>` when it does not. A race reject marks the session.
 */
export function roundQuiesceWindowOf(
  core: ProveHostCore,
  state: Pick<RoundState, 'exchanges' | 'session'>,
  window: readonly (RecordedProveExchange | undefined)[],
  mode: string,
  family: 'tenancy' | 'rbac',
): ProveQuiesceWindow {
  const members = window.filter((e): e is RecordedProveExchange => e !== undefined)
  const quiesce = proveOriginQuiesceWindow(core.evidence, state.exchanges, members)
  const reject = quiesceWindowReject(quiesce, mode)
  noteQuietWindowRace(core, state.session, reject)
  core.onCounter?.(
    quiesce.kind === 'single_worker_transcript'
      ? 'coding_prove.quiesce.single_worker_transcript'
      : reject
        ? `coding_prove.quiesce.rejected.${reject}`
        : `kernel.${family}.quiesce_proof_verified`,
  )
  return quiesce
}

/** A principal's open privilege epoch on one origin (awaiting its round's restore, or quarantined) + its C50 anchor. */
interface GrantEpoch {
  readonly epoch: 'pending_restore' | 'quarantined'
  readonly anchor: PrincipalCustodyAnchor | null
}

/**
 * Run-scoped principal grant ledger, one per prove host core (dropped with it): origin -> persona -> epoch. Bounded by
 * the run's configured persona set times its allowed origins.
 */
const GRANT_LEDGERS = new WeakMap<ProveHostCore, Map<string, Map<string, GrantEpoch>>>()

function grantLedgerOf(core: ProveHostCore, origin: string): Map<string, GrantEpoch> {
  let byOrigin = GRANT_LEDGERS.get(core)
  if (!byOrigin) GRANT_LEDGERS.set(core, (byOrigin = new Map()))
  let ledger = byOrigin.get(origin)
  if (!ledger) byOrigin.set(origin, (ledger = new Map()))
  return ledger
}

/**
 * The run's prior-run grant principals on `origin`: every persona whose grant was never verified restored (quarantined,
 * or a restore re-probe that never completed: fail closed). Fed to the C59 kernels' grant veto and used to drop the
 * persona's stale denial witnesses.
 */
export function priorRunGrantedPrincipals(core: ProveHostCore, origin: string): readonly string[] {
  return [...grantLedgerOf(core, origin).keys()]
}

/**
 * The shared denial ledger's epoch seam for one settling principal: a confirmed grant opens the persona's epoch on the
 * origin under its C50 `principalSelfIdentity` anchor (never a credential key).
 */
export function principalEpochLedgerOf(
  core: ProveHostCore,
  persona: string,
): PrincipalEpochLedgerPort {
  return {
    invalidatePrincipalEpoch: (anchor, origin) =>
      void grantLedgerOf(core, origin).set(persona, { epoch: 'pending_restore', anchor }),
  }
}

/** One principal's restore custody leg: `G` replayed as the principal, then an id-free self read as the principal. */
export interface GrantRestoreProbe {
  readonly persona: string
  /** `G` as the principal: its recorded pre-grant denial, else its served post-write read of `G` (replayed verbatim). */
  readonly gate: RecordedProveExchange
  /** The pre-grant denial status `G` must answer again (`null`: none recorded, any 401 / 403 re-denies). */
  readonly deniedStatus: number | null
  /** The round's id-free self read, replayed as the principal (`null`: none recorded, liveness unverifiable). */
  readonly alive: RecordedProveExchange | null
}

/** Host replay of a recorded exchange as `persona` (the restore re-probe transport). */
export type GrantRestoreReprobe = (
  src: RecordedProveExchange,
  persona: string,
) => Promise<RecordedProveExchange>

/**
 * Restore custody of a wire-served grant (a confirmed round, or ANY round whose post-write read of `G` came back 2xx,
 * whatever the kernel ruled): keep each principal's epoch open (an anchor already recorded stays), then re-probe as the
 * LAST cleanup of the round, after the script's `kovo.defer` restores and before the exclusive lease releases
 * (`EXCLUSIVE_PROVE` is held through the re-probe). The epoch closes only when `G` denies the principal again (its
 * recorded pre-grant denial status) AND the principal's id-free self read is still served 2xx afterwards (a restore
 * that bricked / revoked the principal proves nothing about its role). Anything else (served, another status, a dead
 * session, no self read, a failed send) quarantines the principal on the origin by its custody anchor.
 */
export function holdQuietWindowUntilRestored(
  core: ProveHostCore,
  state: Pick<RoundState, 'deferred'>,
  origin: string,
  probes: readonly GrantRestoreProbe[],
  reprobe: GrantRestoreReprobe,
): void {
  if (probes.length === 0) return
  const ledger = grantLedgerOf(core, origin)
  for (const p of probes)
    ledger.set(p.persona, {
      epoch: 'pending_restore',
      anchor: ledger.get(p.persona)?.anchor ?? null,
    })
  const failed = (leg: string) => (err: unknown) => {
    core.onCounter?.(`coding_prove.self_grant.restore_${leg}_failed.${errorCodeOf(err)}`)
    return false
  }
  // `kovo.defer` cleanups run LIFO: the first entry runs last, after every script restore.
  state.deferred.unshift(async () => {
    for (const p of probes) {
      const denied = await reprobe(p.gate, p.persona).then(
        re =>
          re.actorPersona === p.persona &&
          isHttpAuthDenied(re.status) &&
          (p.deniedStatus === null || re.status === p.deniedStatus),
        failed('reprobe'),
      )
      const alive =
        denied &&
        p.alive !== null &&
        (await reprobe(p.alive, p.persona).then(
          re => re.actorPersona === p.persona && isHttp2xx(re.status),
          failed('alive'),
        ))
      const anchor = ledger.get(p.persona)?.anchor ?? null
      if (denied && alive) {
        ledger.delete(p.persona)
        core.onCounter?.('coding_prove.self_grant.restore_verified')
        continue
      }
      if (denied) core.onCounter?.('coding_prove.self_grant.restore_principal_not_alive')
      ledger.set(p.persona, { epoch: 'quarantined', anchor })
      const by = anchor ? 'custody_anchor' : 'persona'
      core.onCounter?.(`coding_prove.self_grant.principal_quarantined.${by}`)
    }
  })
}

function errorCodeOf(err: unknown): string {
  const raw = (err as { code?: unknown; reasonCode?: unknown } | null) ?? null
  const code = raw?.reasonCode ?? raw?.code
  return typeof code === 'string' && /^[a-z0-9_]+$/i.test(code) ? code : 'error'
}
