/**
 * Quiet-window custody of the proof rounds whose kernel verdict reads the run fact log's origin quiesce window (the
 * `tenancy` and `intra_tenant_rbac` settlements, incl. the C59 `self_role_grant` / `resource_scoped_rbac` sub-oracles
 * that route through `intra_tenant_rbac`; {@link roundQuiesceWindowOf}), plus the `anti_abuse_parity` burst, whose
 * settlement rejects ANY foreign target-origin exchange inside its burst -> control span ({@link quietWindowHoldOf}):
 *
 * - Round open: such a round arms its exclusive lease on the target origin and takes it on its FIRST target-origin
 *   hop, before that hop reaches the wire (C96 M3 SC-1) — a standard `exclusive_prove` hold (foreign mutations wait,
 *   foreign reads pass) for a mutation-epoch window, an `exclusive_burst` hold (every foreign exchange waits) for the
 *   burst window — so no setup exchange (the victim seed, a second principal's setup) reaches the wire outside the
 *   hold, and a script that crashes before any traffic never queues on the barrier. Every later hop of the round on that origin
 *   re-enters the same hold (`roundQuiesceLeaseOf`); round end releases it after settlement, under the barrier's
 *   registered `ORIGIN_QUIESCE_HOLD_MAX_MS` revocation ceiling.
 * - Settlement: a window that still settles `foreign_mutations_in_window` (a sibling worker's mutation racing the lease
 *   boundary) marks the round session; the prove host replays that round ONCE inside a freshly acquired quiet window
 *   before the reject surfaces. The replay is judged by the same untouched kernel: a replay never confirms anything the
 *   kernel would not confirm on its own window.
 * - Restore custody (C59): a self-grant round whose post-write read of `G` was served (confirmed or not) leaves the
 *   principal's privilege epoch open until the round's own `afterEach` restore ran. The host re-probes `G` and the
 *   principal's self read LAST in the cleanup phase, still under the round's exclusive lease; a principal `G` no longer
 *   denies, or whose session the restore killed, is quarantined on the origin (the run's prior-run grant veto every
 *   later C59 settlement is fed, and the denial witnesses every RBAC settlement drops), keyed by its C50 anchor. The
 *   epoch ledger itself lives in `prove-origin-state-epoch.ts` (`OriginStateEpochLedger`).
 */
import type { QuiesceHoldKind } from '../../boundary/transport/origin-quiesce-barrier.ts'
import { assertNever } from '../../run-status.ts'
import type { BoundKernel } from '../../kernel/index.ts'
import type { ProveSettlementKind } from './oracle-spec-compile.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { TappedTenancyEvaluation } from './prove-settlement-tenancy-tap.ts'
import type { ProveCanaryMint } from './prove-tenant-choreography.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { resolveOracleRoute, type ProveOracleRoute } from './prove-oracle-routing.ts'
import { originDispatchLedgerOf } from './prove-origin-dispatch-ledger.ts'
import {
  proveOriginQuiesceWindow,
  quiesceWindowReject,
  roundLeaseWindowOf,
  type ProveQuiesceWindow,
} from './prove-prior-run-grants.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import { ProveHttpTransportError } from './prove-transport-error.ts'

/** The kernel window-soundness reject a quiet-window replay retries (a non-agent concurrency race). */
export const QUIET_WINDOW_RACE_REJECT = 'foreign_mutations_in_window'

/**
 * The `missing_authentication`-kind route whose settlement (`oracles/anti-abuse-parity.variant.ts`) window-guards its burst ->
 * control span against ANY foreign target-origin exchange (`foreign_exchange_in_burst_window`).
 */
const ANTI_ABUSE_PARITY_ROUTE = 'anti_abuse_parity'

/**
 * The exclusive target-origin hold a route's settlement needs for its whole round (`null` = no quiet window): the
 * mutation-epoch window settlements take a standard `exclusive_prove` hold, the anti-abuse burst an all-traffic
 * `exclusive_burst` hold; plain CWE-306 `missing_authentication` rounds stay unleased at round open.
 */
function routeQuietWindowHold(route: ProveOracleRoute): QuiesceHoldKind | null {
  const kind: ProveSettlementKind = route.settlement
  switch (kind) {
    case 'tenancy':
    case 'intra_tenant_rbac':
    // The kernel vetoes any committed mutation inside the mask window: no unrecorded write may land there.
    case 'field_scope_rls':
      return 'exclusive_prove'
    case 'missing_authentication':
      return route.canonical === ANTI_ABUSE_PARITY_ROUTE ? 'exclusive_burst' : null
    case 'query_differential':
    case 'compute_expr':
    case 'file_boundary':
    case 'auth_state_machine':
    case 'header_contract':
    case 'signed_url_upload_policy':
    case 'egress_exfil':
    case 'protocol_state':
    case 'timing_dose':
    case 'blind_exec_sentinel':
    case 'browser_exec':
    case 'terminal':
      return null
    default:
      return assertNever(kind, 'ProveSettlementKind')
  }
}

/** The quiet-window hold a proof round of `oracle` takes at round open (`null`: none; unroutable oracles never do). */
export function quietWindowHoldOf(oracle: string): QuiesceHoldKind | null {
  const route = resolveOracleRoute(oracle)
  return route === null ? null : routeQuietWindowHold(route)
}

/**
 * C100 M3: what a round's DECLARED oracle (its claim) alone says about the origin isolation its verdict needs — a pure
 * host function of the route table, never a model choice:
 * - `quiet_window`: the kernel (or settlement) judges the round's origin quiesce window ({@link quietWindowHoldOf}).
 * - `token_unique`: the verdict binds a round-unique host-minted token on the wire / OOB channel (a math challenge
 *   product, an OOB / fs / blind-exec / browser-exec / redirect / CORS canary): foreign traffic cannot forge it.
 * - `plant_scoped`: isolation follows each hop's host plant provenance ({@link hostIsolationOf}).
 * - `origin_bound`: the verdict compares responses over shared origin state (boolean differential, timing dose, an
 *   unroutable claim): only host-minted fresh-jar sign-ins ride lock-free; every other hop holds the origin.
 */
export type IsolationClaim =
  | { readonly kind: 'quiet_window'; readonly hold: QuiesceHoldKind }
  | { readonly kind: 'token_unique' }
  | { readonly kind: 'plant_scoped' }
  | { readonly kind: 'origin_bound' }

/** One hop's host plant provenance (computed from host mint / jar state at admission, never model-supplied). */
export type HopPlantProvenance =
  /** A host sign-in hop into a round-private fresh jar generation (`user.loginAs` external flow). */
  | { readonly kind: 'fresh_jar_generation' }
  /** The hop addresses only round-planted host-minted canary keys, or is a fresh victim-canary plant write. */
  | { readonly kind: 'planted_twin_key' }
  | { readonly kind: 'unplanted' }

/** A hop with no host plant provenance (`kovo.ws` conversations, `kovo.browser` subrequests, unplanted `kovo.http`). */
export const UNPLANTED_HOP: HopPlantProvenance = Object.freeze({ kind: 'unplanted' })
/** A host sign-in hop into a round-private fresh jar generation (`user.loginAs`'s external flow sends). */
export const FRESH_JAR_GENERATION_HOP: HopPlantProvenance = Object.freeze({
  kind: 'fresh_jar_generation',
})
const PLANTED_TWIN_KEY_HOP: HopPlantProvenance = Object.freeze({ kind: 'planted_twin_key' })

/**
 * A `kovo.http` hop's host plant provenance from the host mint handles it carries: `planted_twin_key` when its URL
 * addresses at least one handle and EVERY one is a host-minted canary of this round already planted by a 2xx owner
 * write (`attributeCanaryMints` stamped `mintedInExchangeId`), or when it is a fresh plant write — no URL handle, and
 * every handle it carries (>= 1) is a still-unplanted `victimCanary` (it can only create round-private state). Any
 * other hop is `unplanted`.
 */
export function hopPlantOf(
  canaries: readonly Pick<ProveCanaryMint, 'handle' | 'kind' | 'mintedInExchangeId'>[],
  urlHandles: ReadonlySet<string>,
  usedHandles: ReadonlySet<string>,
): HopPlantProvenance {
  const canaryOf = (handle: string) => canaries.find(c => c.handle === handle)
  const planted = (handle: string) => canaryOf(handle)?.mintedInExchangeId !== undefined
  const freshVictim = (handle: string) => {
    const canary = canaryOf(handle)
    return canary?.kind === 'victimCanary' && canary.mintedInExchangeId === undefined
  }
  const witnessed =
    urlHandles.size > 0
      ? [...urlHandles].every(planted)
      : usedHandles.size > 0 && [...usedHandles].every(freshVictim)
  return witnessed ? PLANTED_TWIN_KEY_HOP : UNPLANTED_HOP
}

/**
 * The closed host-computed isolation of one round hop ({@link hostIsolationOf}): the three lock-free witnesses ride
 * the broker's per-hop lease (`hop_lease`, zero exclusive hold); `quiet_window` holds the round's armed window
 * (whole round, the kernel reads it); `origin_subspan` holds a standard `exclusive_prove` lease (foreign reads pass)
 * from its first hop until the round settles, yielded across throttle sleeps and `afterEach` cleanups.
 */
export type IsolationWitness =
  | { readonly kind: 'token_unique' }
  | { readonly kind: 'twin_key_isolated' }
  | { readonly kind: 'fresh_jar_generation' }
  | { readonly kind: 'quiet_window'; readonly hold: QuiesceHoldKind }
  | { readonly kind: 'origin_subspan' }

/**
 * A proof round's isolation state on the host: `proving` until its settlement (and the host's auto refused-then-done
 * replays) ran; then a non-quiet-window round is `settled` and its `afterEach` cleanups ride per-hop leases.
 */
export type RoundIsolation =
  | { readonly phase: 'proving'; readonly claim: IsolationClaim }
  | { readonly phase: 'settled' }

const TOKEN_UNIQUE: IsolationClaim = Object.freeze({ kind: 'token_unique' })
const PLANT_SCOPED: IsolationClaim = Object.freeze({ kind: 'plant_scoped' })
const ORIGIN_BOUND: IsolationClaim = Object.freeze({ kind: 'origin_bound' })

/** The route's isolation claim (see {@link IsolationClaim}); exhaustive over every settlement kind. */
function routeIsolationClaim(route: ProveOracleRoute): IsolationClaim {
  const hold = routeQuietWindowHold(route)
  if (hold !== null) return { kind: 'quiet_window', hold }
  const kind: ProveSettlementKind = route.settlement
  switch (kind) {
    case 'compute_expr':
    case 'egress_exfil':
    case 'blind_exec_sentinel':
    case 'file_boundary':
    case 'browser_exec':
    case 'header_contract':
      return TOKEN_UNIQUE
    case 'terminal':
      // The terminal OOB custody class settles only on a host-minted OOB canary hit; any other terminal claim does not.
      return route.kernelVulnClass === OOB_KERNEL_CLASS ? TOKEN_UNIQUE : PLANT_SCOPED
    case 'auth_state_machine':
    case 'protocol_state':
    case 'signed_url_upload_policy':
    case 'missing_authentication':
      return PLANT_SCOPED
    case 'query_differential':
    case 'timing_dose':
      return ORIGIN_BOUND
    case 'tenancy':
    case 'intra_tenant_rbac':
    case 'field_scope_rls':
      // Unreachable: these routes always declare a quiet-window hold (returned above); fail toward the held origin.
      return ORIGIN_BOUND
    default:
      return assertNever(kind, 'ProveSettlementKind')
  }
}

/** The kernel vuln class of the terminal OOB custody route (its verdict needs a host-minted OOB canary callback). */
const OOB_KERNEL_CLASS = 'oob'

/** The isolation claim of a proof round of `oracle` (an unroutable oracle is `origin_bound`: it holds the origin). */
export function isolationClaimOf(oracle: string): IsolationClaim {
  const route = resolveOracleRoute(oracle)
  return route === null ? ORIGIN_BOUND : routeIsolationClaim(route)
}

/**
 * C100 M3: the TOTAL host isolation function of one round hop: the round's {@link IsolationClaim} and the hop's host
 * plant provenance decide it (never the model). A twin-key plant is lock-free only for a `plant_scoped` claim, a fresh
 * jar generation sign-in for every claim but a quiet window (whose window must cover the round's setup traffic).
 */
export function hostIsolationOf(
  claim: IsolationClaim,
  plant: HopPlantProvenance,
): IsolationWitness {
  switch (claim.kind) {
    case 'quiet_window':
      return { kind: 'quiet_window', hold: claim.hold }
    case 'token_unique':
      return { kind: 'token_unique' }
    case 'plant_scoped':
    case 'origin_bound':
      switch (plant.kind) {
        case 'fresh_jar_generation':
          return { kind: 'fresh_jar_generation' }
        case 'planted_twin_key':
          return claim.kind === 'plant_scoped'
            ? { kind: 'twin_key_isolated' }
            : { kind: 'origin_subspan' }
        case 'unplanted':
          return { kind: 'origin_subspan' }
        default:
          return assertNever(plant, 'HopPlantProvenance')
      }
    default:
      return assertNever(claim, 'IsolationClaim')
  }
}

/** Whether a proof round of `oracle` settles on an origin quiet window ({@link quietWindowHoldOf}). */
export function oracleReadsQuiesceWindow(oracle: string): boolean {
  return quietWindowHoldOf(oracle) !== null
}

/** Host reject of a quiet-window round whose exclusive target-origin lease was refused (contested past the wait ceiling). */
export const QUIET_WINDOW_LEASE_CONTESTED = 'quiesce_lease_contested'

/**
 * Round open (C96 M3 SC-1): arm the round's exclusive target-origin quiet window WITHOUT touching the barrier. The
 * round's first target-origin hop acquires it (`roundHopQuiesceOf`) before that hop reaches the wire, so every
 * exchange of the round still lands inside its hold, while a script that fails before sending any traffic never queues
 * behind (or blocks) a sibling worker on `OriginQuiesceBarrier`.
 */
export function armQuietWindowAtRoundOpen(
  core: ProveHostCore,
  state: Pick<RoundState, 'explore' | 'session'>,
  oracle: string,
): void {
  if (state.explore) return
  const claim = isolationClaimOf(oracle)
  // C100 M3: every proof round's hops resolve their isolation witness from this claim (`roundHopQuiesceOf`).
  core.roundIsolation.set(state.session, { phase: 'proving', claim })
  if (core.originQuiesce.kind !== 'bound' || claim.kind !== 'quiet_window') return
  core.roundQuietWindows.set(state.session, { hold: claim.hold, outcome: { kind: 'pending' } })
}

/**
 * The round's failure when the barrier refused its armed quiet window (contested past the registered
 * `ORIGIN_QUIESCE_WAIT_MAX_MS`, or a disposed barrier): a {@link QUIET_WINDOW_LEASE_CONTESTED} transport failure the
 * script phase classifies, whatever the script did with its failed hop (nothing reached the target origin). A refusal
 * caused by the round's own abort (cancellation / timeout) is left to the script-phase classification
 * (`run_aborted` / `sandbox_timeout`); `null` when nothing was refused.
 */
export function quietWindowRefusalOf(
  core: ProveHostCore,
  session: string,
): ProveHttpTransportError | null {
  const outcome = core.roundQuietWindows.get(session)?.outcome
  if (outcome?.kind !== 'refused' || outcome.aborted) return null
  return new ProveHttpTransportError(
    `exclusive ${core.targetOrigin} quiesce lease refused on the round's first hop there (${outcome.code}); ` +
      `the round sent nothing to the origin: ${outcome.message}`,
    QUIET_WINDOW_LEASE_CONTESTED,
  )
}

/**
 * Round end: drop the session's armed quiet window and isolation claim; `true` when the window was armed but never
 * requested (no target hop).
 */
export function releaseQuietWindow(core: ProveHostCore, session: string): boolean {
  const window = core.roundQuietWindows.get(session)
  core.roundQuietWindows.delete(session)
  core.roundIsolation.delete(session)
  return window?.outcome.kind === 'pending'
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
 *
 * EP-W0 M4a: a foreign fact the run dispatch ledger holds no send mark for under its observed `concurrent_live` mode
 * is `unstamped` and counts as sent before the readback (overlapping the window, never skipped as post-window); the
 * window mint reports the ledger's observed mode as `dispatch_ledger.mode.<mode>`.
 */
export function roundQuiesceWindowOf(
  core: ProveHostCore,
  state: Pick<RoundState, 'exchanges' | 'session'>,
  window: readonly (RecordedProveExchange | undefined)[],
  mode: string,
  family: 'tenancy' | 'rbac',
): ProveQuiesceWindow {
  const members = window.filter((e): e is RecordedProveExchange => e !== undefined)
  const quiesce = proveOriginQuiesceWindow(
    core.evidence,
    state.exchanges,
    members,
    roundLeaseWindowOf(core, state.session),
  )
  const reject = quiesceWindowReject(quiesce, mode)
  noteQuietWindowRace(core, state.session, reject)
  const factLog = evidenceFactLog(core.evidence)
  if (factLog) core.onCounter?.(`dispatch_ledger.mode.${originDispatchLedgerOf(factLog).mode}`)
  // EP-PROBE-ISO E9: the run-window quiescence proof (M5's stamped post-window cutoff reads the same run axis).
  if (quiesce.kind === 'run_window')
    core.onCounter?.('ep_probe_iso.quiesce_window.run_window_minted')
  core.onCounter?.(
    quiesce.kind === 'single_worker_transcript'
      ? 'coding_prove.quiesce.single_worker_transcript'
      : reject
        ? `coding_prove.quiesce.rejected.${reject}`
        : `kernel.${family}.quiesce_proof_verified`,
  )
  return quiesce
}

/**
 * Whether replaying a quiet-window race round over real HTTP could possibly confirm (C96 M3 SC-4): every tenancy kernel
 * evaluation of the round that rejected exactly {@link QUIET_WINDOW_RACE_REJECT} is re-judged in memory by the same
 * pure kernel on a synthetic clean window (zero foreign mutations, epoch span = the worker's own mutations). A pure
 * eligibility gate, never a verdict: its kernel results are discarded (no KIS tap, no receipt), and only a round whose
 * every race evaluation would STILL reject on a quiet wire skips the replay (`ineligible`). `unprobed`: the race was
 * settled where no tenancy kernel input exists (an RBAC / self-grant host window check), so the replay runs as before.
 */
export function dryQuiesceEligibilityOf(
  kernel: BoundKernel,
  evaluations: readonly TappedTenancyEvaluation[],
): 'eligible' | 'ineligible' | 'unprobed' {
  let raced = 0
  for (const { input, verdict } of evaluations) {
    const proof = input.originQuiesceProof
    if (verdict.confirmed || verdict.rejectedBy !== QUIET_WINDOW_RACE_REJECT) continue
    if (proof?.kind !== 'broker_origin_quiesced') continue
    raced += 1
    const epochEnd = proof.epochStart + proof.ownMutatingExchanges
    const quiet = { ...proof, foreignMutationsInWindow: 0, epochEnd }
    if (kernel.evaluateTenancyCanary({ ...input, originQuiesceProof: quiet }).confirmed)
      return 'eligible'
  }
  return raced === 0 ? 'unprobed' : 'ineligible'
}
