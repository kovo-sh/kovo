/**
 * Quiet-window custody of the proof rounds whose kernel verdict reads the run fact log's origin quiesce window (the
 * `tenancy` and `intra_tenant_rbac` settlements, incl. the C59 `self_role_grant` / `resource_scoped_rbac` sub-oracles
 * that route through `intra_tenant_rbac`; {@link roundQuiesceWindowOf}), plus the `anti_abuse_parity` burst, whose
 * settlement rejects ANY foreign target-origin exchange inside its burst -> control span ({@link quietWindowHoldOf}):
 *
 * - Round open: such a round arms its exclusive lease on the target origin and takes it on its FIRST target-origin
 *   hop, before that hop reaches the wire (C96 M3 SC-1) — a standard `exclusive_prove` hold (foreign mutations wait,
 *   foreign reads pass) for a mutation-epoch window, an `exclusive_burst` hold (every foreign exchange waits) for the
 *   burst window — so no setup exchange (the owner seed, a second principal's setup) reaches the wire outside the
 *   hold, and a script that crashes before any traffic never queues on the barrier. Every later hop of the round on that origin
 *   re-enters the same hold (`roundQuiesceLeaseOf`); round end releases it after settlement, under the barrier's
 *   registered `ORIGIN_QUIESCE_HOLD_MAX_MS` revocation ceiling.
 * - Settlement: a window that still settles `foreign_mutations_in_window` (a sibling worker's mutation racing the lease
 *   boundary) marks the round session; the prove host replays that round ONCE inside a freshly acquired quiet window
 *   before the reject surfaces. The replay is judged by the same untouched kernel: a replay never confirms anything the
 *   kernel would not confirm on its own window.
 * - Burst replay: a settlement that rejected over an exchange inside its burst window ({@link burstContaminatedBy}) is
 *   replayed ONCE under an `exclusive_burst` hold when another worker's traffic really overlapped the round. The first
 *   attempt never pays for that stricter hold, so no oracle name decides who gets it.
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
import type { IsolationClaim } from './oracle-spec-row-helpers.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import {
  DB_ROW_QUIESCE_RACE_REJECT,
  dbRowQuiesceRacesOf,
  type SettlementTap,
} from './prove-settlement-tenancy-tap.ts'
import type { ProveCanaryMint } from './support/prove-exchange-custody-leaves.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { isUniversalProveOracle } from './kovo-run-grammar.ts'
import { resolveOracleRoute } from './prove-oracle-routing.ts'
import { onForksOnly, originDispatchLedgerOf } from './prove-origin-dispatch-ledger.ts'
import {
  proveOriginQuiesceWindow,
  quiesceWindowReject,
  roundQuiesceScopeOf,
  type ProveQuiesceWindow,
} from './prove-prior-run-grants.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import { ProveHttpTransportError } from './prove-transport-error.ts'

/** The kernel window-soundness reject a quiet-window replay retries (a non-agent concurrency race). */
export const QUIET_WINDOW_RACE_REJECT = 'foreign_mutations_in_window'

/**
 * The quiet-window hold a proof round of `oracle` takes at round open (`null`: none; unroutable oracles never do):
 * the route row's declared `quiet_window` isolation ({@link IsolationClaim}; e.g. the mutation-epoch window
 * settlements an `exclusive_prove` hold, the anti-abuse burst an all-traffic `exclusive_burst` hold).
 */
export function quietWindowHoldOf(oracle: string): QuiesceHoldKind | null {
  const claim = isolationClaimOf(oracle)
  return claim.kind === 'quiet_window' ? claim.hold : null
}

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
 * A proof round's isolation state on the host: `proving` until its settlement
 * ran; then a non-quiet-window round is `settled` and its `afterEach` cleanups ride per-hop leases.
 */
export type RoundIsolation =
  | { readonly phase: 'proving'; readonly claim: IsolationClaim }
  | { readonly phase: 'settled' }

const ORIGIN_BOUND: IsolationClaim = Object.freeze({ kind: 'origin_bound' })
/** A universal round may settle any window-reading candidate (tenancy), so it holds the strictest prove window. */
const UNIVERSAL_CLAIM: IsolationClaim = Object.freeze({
  kind: 'quiet_window',
  hold: 'exclusive_prove',
})

/**
 * C100 M3: what a round's DECLARED oracle (its claim) alone says about the origin isolation its verdict needs — the
 * route row's own `isolation` declaration ({@link IsolationClaim}), never a model choice; an unroutable oracle is
 * `origin_bound` (it holds the origin); the universal proof (no declared oracle) holds an exclusive quiet window.
 */
export function isolationClaimOf(oracle: string): IsolationClaim {
  if (isUniversalProveOracle(oracle)) return UNIVERSAL_CLAIM
  const route = resolveOracleRoute(oracle)
  return route === null ? ORIGIN_BOUND : route.spec.isolation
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

/** How a round attempt holds its origin: by its oracle's own claim, or against every foreign exchange (a burst replay). */
export type RoundHoldPlan = 'by_claim' | 'exclusive_burst'

const BURST_CLAIM: IsolationClaim = Object.freeze({ kind: 'quiet_window', hold: 'exclusive_burst' })

/** The host rejects of a window that any other exchange to the origin voids, a read included. */
const BURST_WINDOW_REJECTS: ReadonlySet<string> = new Set([
  'foreign_exchange_in_burst_window',
  'stated_limit_foreign_in_window',
])

/**
 * Whether `result` (or any candidate of its universal set) rejected over an exchange inside its burst window, and one the
 * round never sent did reach the target origin while the round's own exchanges were on the wire. A script that wrote its own request
 * into the window would only do it again, so that round is never replayed.
 */
export function burstContaminatedBy(
  core: Pick<ProveHostCore, 'evidence' | 'targetOrigin'>,
  state: Pick<RoundState, 'exchanges'>,
  result: RoundExecutionResult,
): boolean {
  const rejects = result.witness?.kind === 'unconfirmed' ? result.witness.rejects : [result]
  if (result.confirmed || !rejects.some(r => BURST_WINDOW_REJECTS.has(r.reasonCode ?? '')))
    return false
  const factLog = evidenceFactLog(core.evidence)
  if (!factLog) return false
  const own = new Set(state.exchanges.map(e => e.exchangeId))
  const spanOf = (id: string): { readonly from: number; readonly to: number } | null => {
    const w = factLog.getExchangeTiming(id)
    return w?.kind === 'windowed' ? { from: w.startedAtMs, to: w.endedAtMs } : null
  }
  const spans = [...own].flatMap(id => spanOf(id) ?? [])
  const from = Math.min(...spans.map(s => s.from))
  const to = Math.max(...spans.map(s => s.to))
  return factLog.orderedExchanges().some(f => {
    if (own.has(f.exchangeId) || f.origin !== core.targetOrigin) return false
    const span = spanOf(f.exchangeId)
    return span === null || (span.from <= to && span.to >= from)
  })
}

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
  hold: RoundHoldPlan = 'by_claim',
): void {
  if (state.explore) return
  const claim = hold === 'exclusive_burst' ? BURST_CLAIM : isolationClaimOf(oracle)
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

/**
 * Where a settlement met the quiet-window race: `kernel_input` (tenancy / DB bracket: the kernel judged the raced window,
 * so the settlement tap holds an input to re-judge) or `host_window` (RBAC / self-grant: the host's own window check
 * stopped the claim, so nothing tells what a quiet wire would settle).
 */
export type QuietWindowRace = 'kernel_input' | 'host_window'

/**
 * Settlement: mark the round session when its window settled a quiet-window race reject: the tenancy window's
 * {@link QUIET_WINDOW_RACE_REJECT}, or (DBOP M2, E10) a DB bracket's `db_row_diff_origin_not_quiesced` on a seq span
 * the host saw a foreign writer (or a yielded hold) race (the DB settler passes `null` for any other unquiesced span).
 * One `host_window` race keeps the round's mark, whatever else raced beside it.
 */
export function noteQuietWindowRace(
  core: Pick<ProveHostCore, 'quietWindowRaces'>,
  session: string,
  reject: string | null,
  race: QuietWindowRace,
): void {
  if (reject !== QUIET_WINDOW_RACE_REJECT && reject !== DB_ROW_QUIESCE_RACE_REJECT) return
  if (core.quietWindowRaces.get(session) !== 'host_window') core.quietWindowRaces.set(session, race)
}

/** Round end: the session's quiet-window race, `null` when none (the mark is dropped, bounded by live rounds). */
export function takeQuietWindowRace(
  core: Pick<ProveHostCore, 'quietWindowRaces'>,
  session: string,
): QuietWindowRace | null {
  const race = core.quietWindowRaces.get(session) ?? null
  core.quietWindowRaces.delete(session)
  return race
}

/**
 * C47 W1-S3b: the round's proof-window origin quiescence off the run fact log (`window` = the anchor .. readback
 * exchanges the kernel judges; absent slots skipped; of `verdictControls` only the last after the anchor extends the
 * end, see `ProveQuiesceSpan`) and its SE-08 telemetry: `kernel.<family>.quiesce_proof_verified`
 * when the minted proof holds, `coding_prove.quiesce.rejected.<code>` when it does not. A race reject marks the session.
 *
 * EP-W0 M4a: a foreign fact the run dispatch ledger holds no send mark for under its observed `concurrent_live` mode
 * is `unstamped` and counts as sent before the readback (overlapping the window, never skipped as post-window); the
 * window mint reports the ledger's observed mode as `dispatch_ledger.mode.<mode>`, and a window wholly on lab forks (the
 * live target's and sibling forks' mutations are outside it) as `coding_prove.quiesce.fork_universe_isolated`.
 */
export function roundQuiesceWindowOf(
  core: ProveHostCore,
  state: Pick<RoundState, 'exchanges' | 'session'>,
  window: readonly (RecordedProveExchange | undefined)[],
  mode: string,
  family: 'tenancy' | 'rbac',
  verdictControls: readonly RecordedProveExchange[],
): ProveQuiesceWindow {
  const judged = window.filter((e): e is RecordedProveExchange => e !== undefined)
  const quiesce = proveOriginQuiesceWindow(
    core.evidence,
    state.exchanges,
    { judged, verdictControls },
    roundQuiesceScopeOf(core, state.session),
  )
  const reject = quiesceWindowReject(quiesce, mode)
  const race = family === 'rbac' ? 'host_window' : 'kernel_input'
  noteQuietWindowRace(core, state.session, reject, race)
  const factLog = evidenceFactLog(core.evidence)
  if (factLog) {
    const dispatches = originDispatchLedgerOf(factLog)
    core.onCounter?.(`dispatch_ledger.mode.${dispatches.mode}`)
    if (onForksOnly(dispatches.universesOf([...judged, ...verdictControls])))
      core.onCounter?.('coding_prove.quiesce.fork_universe_isolated')
  }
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
 * A synthetic quiet broker window over every host tick (zero foreign mutations, epoch span = own mutations): the dry
 * check's stand-in for a raced DB bracket's `unquiesced` span (the kernel's other judgments stay untouched).
 */
const QUIET_DB_WINDOW = Object.freeze({
  kind: 'broker_origin_quiesced',
  uncertainEpoch: false,
  foreignMutationsInWindow: 0,
  ownMutatingExchanges: 0,
  epochDelta: 0,
  windowStartOrder: 0,
  windowEndOrder: Number.MAX_SAFE_INTEGER,
} as const)

/**
 * Whether replaying a quiet-window race round over real HTTP could possibly confirm (C96 M3 SC-4): every tenancy kernel
 * evaluation of the round that rejected exactly {@link QUIET_WINDOW_RACE_REJECT}, and (DBOP M2, E10) every DB-bracket
 * causal evaluation rejected `db_row_diff_origin_not_quiesced`, is re-judged in memory by the same pure kernel on a
 * synthetic clean window (zero foreign mutations, epoch span = the worker's own mutations). A pure eligibility gate,
 * never a verdict: its kernel results are discarded (no KIS tap, no receipt), and only a round whose every race
 * evaluation would STILL reject on a quiet wire skips the replay (`ineligible`). `unprobed`: some race of the round was
 * settled where no kernel input exists (`host_window`), so no re-judged sibling candidate can rule the replay out.
 */
export function dryQuiesceEligibilityOf(
  kernel: BoundKernel,
  tap: Pick<SettlementTap, 'tenancy' | 'causal'>,
  race: QuietWindowRace,
): 'eligible' | 'ineligible' | 'unprobed' {
  let raced = 0
  for (const { request } of dbRowQuiesceRacesOf({ tenancy: [], causal: tap.causal })) {
    if (!('dbRowDiff' in request) || request.dbRowDiff === undefined) continue
    raced += 1
    const dbRowDiff = { ...request.dbRowDiff, originQuiesce: QUIET_DB_WINDOW }
    if (kernel.evaluateCausalProof({ ...request, dbRowDiff }).ok) return 'eligible'
  }
  for (const { input, verdict } of tap.tenancy) {
    const proof = input.originQuiesceProof
    if (verdict.confirmed || verdict.rejectedBy !== QUIET_WINDOW_RACE_REJECT) continue
    if (proof?.kind !== 'broker_origin_quiesced') continue
    raced += 1
    const epochEnd = proof.epochStart + proof.ownMutatingExchanges
    const quiet = { ...proof, foreignMutationsInWindow: 0, epochEnd }
    if (kernel.evaluateAnonymousPrivateRead({ ...input, originQuiesceProof: quiet }).confirmed)
      return 'eligible'
  }
  return raced === 0 || race === 'host_window' ? 'unprobed' : 'ineligible'
}
