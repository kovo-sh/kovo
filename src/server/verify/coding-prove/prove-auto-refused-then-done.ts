/**
 * Auto SAME-TENANT-R2 "refused, then done anyway" (`layer: verify`; selection + scheduling only, the untouched kernel
 * judges every condition).
 *
 * Every finished explore or proof round whose host-recorded transcript holds a recorded refusal (the kernel's own fact
 * view: an auth denial that is not a semantic success) of an authenticated persona is scanned for the oracle's
 * choreography, with no `--prove` script and no `kovo.bind` tags:
 *   - `d`: a refused state-changing request of persona `P` carrying one of the round's host-minted canaries;
 *   - `r`: `P`'s first later identical re-send of `d` (same origin, method, path + query and body);
 *   - `end`: the first later replay-safe read of `d`'s own origin + path by a distinct authenticated same-tenant persona
 *     whose response shows that canary.
 * Candidates deduplicate run-wide by `(actor, refused operation, readback operation)` once a kernel confirmation was
 * filed. The host attests the transcript complete only when the run fact log's origin quiescence holds over
 * `[d, r, end]` (no bound log, or a sibling write, fails closed before the kernel, as `settleRefusedThenDone`), then
 * files `kernel.evaluateSameTenantRefusedThenDone` over the round's kernel fact view. A kernel confirmation is
 * listed as a `single_hop` host receipt the run seam persists through its FindingSink (`persistAutoRefusedThenDone`);
 * nothing else ever becomes a finding. Before the scan, the host actively replays each canary-bearing refusal through
 * proper path suffixes of its route, after a same-tenant peer's role-witness write to the refused route, reading the
 * effect back on the refused route itself (`prove-auto-refused-alt-route.ts`); every recorded attempt is filed with the
 * kernel's `alternate_route_readback` mode under the same dedup, quiescence and receipt rules. A refused route whose read
 * answers `405` (write-only) is replayed instead with every read on the alternate route, bound to the refused route by a
 * peer's canary write through it, and filed with `write_only_shared_store_alt_route`.
 */
import type {
  AutoRefusedThenDoneReceipt,
  AutoRefusedThenDoneRow,
  AutoRefusedThenDoneWitness,
} from '../../core/ports/kovo-scan-runtime.ts'
import { isReplaySafeReadMethod, isStateChangingMethod } from '../../core/http/method-semantics.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { isAuthDenied } from '../../kernel/fact-graph/predicates.ts'
import type { BoundKernel, RefusedThenDoneInput } from '../../kernel/index.ts'
import { buildOracleFactGraph } from '../../kernel/oracles/tenancy-visibility.ts'
import { oracleFactId } from '../../kernel/fact-graph/oracle-fact-adapter.ts'
import { assertNever } from '../../run-status.ts'
import { roundFactOf, toRbacExchange, withAttestedCredential } from './prove-exchange-views.ts'
import { roundHostOrder, type HostOrderFields } from './prove-host-order.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { resolveOracleRoute } from './prove-oracle-routing.ts'
import {
  judgedQuiesceSpan,
  proveOriginQuiesceWindow,
  quiesceWindowReject,
  roundQuiesceScopeOf,
} from './prove-prior-run-grants.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import {
  sendAltRouteReplays,
  type AltRouteArms,
  type AltRouteReplayOpts,
} from './prove-auto-refused-alt-route.ts'
import { attestHostVerifiedPremise } from '../../core/host-verified-premise.ts'

const COUNTER = 'coding_prove.auto_refused_then_done'
/** The prove route a confirmed refused-then-done persists under (the manual `intra_tenant_rbac` settlement's own). */
const RECEIPT_ROUTE = 'intra_tenant_rbac'

export interface AutoRefusedThenDoneDeps {
  readonly kernel: BoundKernel
  readonly onCounter: (name: string, delta?: number) => void
  /** Host event-order stamps of a round exchange (kernel `before` compares them). */
  readonly hostOrder: (exchangeId: string) => HostOrderFields
  /** Run fact-log origin quiescence over the candidate window: `null` = attested, else the reject code. */
  readonly quiesceReject: (window: readonly RecordedProveExchange[]) => string | null
  /** Run-scoped dedup keys of candidates whose kernel confirmation was already filed. */
  readonly filed: Set<string>
  /** KIS tap: every kernel evaluation (confirmed AND rejected), its exact input + verdict; never alters the verdict. */
  readonly onKernelEvaluated: (input: RefusedThenDoneInput, verdict: RefusedThenDoneVerdict) => void
}

export interface AutoRefusedThenDoneOpts {
  /** The finished round's host-recorded transcript (host `seq` order), the host's active replays included. */
  readonly exchanges: readonly RecordedProveExchange[]
  /**
   * The prefix of `exchanges` the round's worker sent, before the host's active replays: the passive shortlist scans
   * only its refusals (a host replay is judged only as the alternate-route arm it was sent as).
   */
  readonly workerSent: number
  /** Plaintexts the round's host minted as canaries (never a script-written value). */
  readonly canaries: readonly string[]
  /** The host's recorded active alternate-route attempts of this round (`[]`: none). */
  readonly alternates: readonly AltRouteArms[]
}

interface Candidate {
  readonly key: string
  readonly endpoint: string
  readonly denied: RecordedProveExchange
  readonly replay: RecordedProveExchange
  readonly readback: RecordedProveExchange
  readonly canary: string
  /** `null`: the passive same-route choreography; else the host's alternate-route arms. */
  readonly alt: AltRouteArms | null
}

const authenticated = (e: RecordedProveExchange): boolean =>
  e.actorPersona !== 'anonymous' && e.credentialFingerprint !== null && e.actorTenant !== null

/** The kernel's own fact view of `e` reads as a refusal (auth denial, not a semantic success). */
function refused(e: RecordedProveExchange): boolean {
  const view = toRbacExchange(e)
  const fact = buildOracleFactGraph([view]).exchangesById.get(oracleFactId(view))
  return (
    fact !== undefined &&
    isAuthDenied(fact) &&
    !(fact.semanticOutcome === 'ok' && !fact.hasTypedDenialError)
  )
}

/** Host shortlist of an identical re-send of `d` by its own persona (the kernel re-judges full identity). */
export const resends = (d: RecordedProveExchange, e: RecordedProveExchange): boolean =>
  e.exchangeId !== d.exchangeId &&
  e.seq > d.seq &&
  e.actorPersona === d.actorPersona &&
  e.origin === d.origin &&
  e.method.toUpperCase() === d.method.toUpperCase() &&
  e.pathAndQuery === d.pathAndQuery &&
  e.requestBody === d.requestBody

/** Host shortlist of a same-tenant peer readback of `d`'s own origin + path showing `canary`. */
const readsBack = (
  d: RecordedProveExchange,
  r: RecordedProveExchange,
  e: RecordedProveExchange,
  canary: string,
): boolean =>
  e.seq > r.seq &&
  authenticated(e) &&
  e.actorPersona !== d.actorPersona &&
  e.actorTenant === d.actorTenant &&
  isReplaySafeReadMethod(e.method) &&
  e.origin === d.origin &&
  e.path === d.path &&
  e.responseBody.includes(canary)

/**
 * Why a refusal never reached the kernel (funnel telemetry `shortlist.<miss>`, the furthest stage any canary reached):
 * no host canary in its body, no identical re-send, or no same-tenant peer readback. `alternate_surface_write` = no
 * identical re-send, but the same persona sent the canary through another state-changing request (another path,
 * method or carrier): a sanctioned surface the kernel can never exclude (`capability_unlock_effect_unbound`).
 */
type ShortlistMiss =
  | 'not_state_changing'
  | 'no_canary'
  | 'no_identical_resend'
  | 'alternate_surface_write'
  | 'no_peer_readback'
const MISS_STAGE: Readonly<Record<ShortlistMiss, number>> = {
  not_state_changing: 0,
  no_canary: 1,
  alternate_surface_write: 2,
  no_identical_resend: 2,
  no_peer_readback: 3,
}

const alternateSurface = (
  d: RecordedProveExchange,
  e: RecordedProveExchange,
  canary: string,
): boolean =>
  e.exchangeId !== d.exchangeId &&
  e.actorPersona === d.actorPersona &&
  isStateChangingMethod(e.method) &&
  !(e.method.toUpperCase() === d.method.toUpperCase() && e.pathAndQuery === d.pathAndQuery) &&
  e.requestBody?.includes(canary) === true

function candidatesOf(
  refusals: readonly RecordedProveExchange[],
  opts: AutoRefusedThenDoneOpts,
  onMiss: (miss: ShortlistMiss) => void,
): Candidate[] {
  const out: Candidate[] = []
  for (const denied of refusals) {
    if (!isStateChangingMethod(denied.method)) {
      onMiss('not_state_changing')
      continue
    }
    let miss: ShortlistMiss = 'no_canary'
    const reach = (m: ShortlistMiss) => {
      if (MISS_STAGE[m] > MISS_STAGE[miss]) miss = m
    }
    const before = out.length
    for (const canary of opts.canaries) {
      if (!denied.requestBody?.includes(canary)) continue
      const replay = opts.exchanges.find(e => resends(denied, e))
      if (!replay) {
        const alt = opts.exchanges.some(e => alternateSurface(denied, e, canary))
        reach(alt ? 'alternate_surface_write' : 'no_identical_resend')
        continue
      }
      const readback = opts.exchanges.find(e => readsBack(denied, replay, e, canary))
      if (!readback) {
        reach('no_peer_readback')
        continue
      }
      const route = `${denied.origin}${normalizePathTemplate(denied.path)}`
      const endpoint = `${denied.method.toUpperCase()} ${route}`
      const key = `${denied.actorPersona}|${endpoint}|${readback.method.toUpperCase()} ${route}`
      out.push({ key, endpoint, denied, replay, readback, canary, alt: null })
    }
    if (out.length === before) onMiss(miss)
  }
  return out
}

const routeOf = (e: RecordedProveExchange): string =>
  `${e.method.toUpperCase()} ${e.origin}${normalizePathTemplate(e.path)}`

/** The kernel candidate of one recorded alternate-route attempt (dedup key names the alternate route too). */
function altCandidateOf(a: AltRouteArms): Candidate {
  const { denied, replay, readback, alternate, canary } = a
  const refusedRoute = routeOf(denied)
  const alt = `${alternate.method.toUpperCase()} ${normalizePathTemplate(alternate.path)}`
  const key = `${denied.actorPersona}|${refusedRoute}|alt ${alt}|${readback.actorPersona}`
  // The finding names the circumventing alternate route; the refused primary route is its positive control.
  return { key, endpoint: routeOf(alternate), denied, replay, readback, canary, alt: a }
}

function effectOf(c: Candidate): RefusedThenDoneInput['effect'] {
  const a = c.alt
  if (a === null)
    return { kind: 'canary_readback', canary: c.canary, readbackId: c.readback.exchangeId }
  const common = {
    canary: c.canary,
    baselineId: a.baseline.exchangeId,
    alternateId: a.alternate.exchangeId,
    readbackId: c.readback.exchangeId,
    anonControlId: a.anonControl.exchangeId,
    anonCanary: a.anonCanary,
    anonReadbackId: a.anonReadback.exchangeId,
  }
  switch (a.kind) {
    case 'primary_readback':
      return {
        kind: 'alternate_route_readback',
        ...common,
        primaryReadId: a.primaryRead.exchangeId,
        roleWitnessId: a.roleWitness.exchangeId,
        roleCanary: a.roleCanary,
      }
    case 'write_only':
      return {
        kind: 'write_only_shared_store_alt_route',
        ...common,
        beforePeerReadId: a.beforePeerRead.exchangeId,
        peerWriteId: a.peerWrite.exchangeId,
        peerCanary: a.peerCanary,
        anonReadId: a.anonRead.exchangeId,
      }
    default:
      return assertNever(a, 'AltRouteArms')
  }
}

/** Every exchange a candidate's verdict rests on (the receipt's ids; the quiesce window's arms). */
function armsOf(c: Candidate): readonly RecordedProveExchange[] {
  const a = c.alt
  if (a === null) return [c.denied, c.replay, c.readback]
  const tail = [c.denied, c.replay, a.alternate, c.readback, a.anonControl, a.anonReadback]
  switch (a.kind) {
    case 'primary_readback':
      return [a.roleWitness, ...tail]
    case 'write_only':
      return [a.anonRead, a.beforePeerRead, a.peerWrite, a.baseline, ...tail]
    default:
      return assertNever(a, 'AltRouteArms')
  }
}

/**
 * The round's kernel fact view (`roundFactOf`, the authz settlements' transcript) over the host's credential view
 * (`withAttestedCredential`): the round records the script's headers while the broker injects the persona credential,
 * so each broker-attested credential header carries the hop's attested fingerprint stamp (never a secret). An
 * unattested hop stays credential-free and the kernel fails it closed (`principal_unbound`).
 */
function kernelInputOf(
  deps: AutoRefusedThenDoneDeps,
  exchanges: readonly RecordedProveExchange[],
  c: Candidate,
): RefusedThenDoneInput {
  const seqs = exchanges.map(e => e.seq)
  return {
    transcript: exchanges.map(ex =>
      roundFactOf(withAttestedCredential(ex), deps.hostOrder(ex.exchangeId)),
    ),
    deniedId: c.denied.exchangeId,
    replayId: c.replay.exchangeId,
    effect: effectOf(c),
    quiesce: {
      hostVerified: attestHostVerifiedPremise('quiesce'),
      transcriptComplete: true,
      fromSeq: Math.min(...seqs),
      toSeq: Math.max(...seqs),
    },
  }
}

type RefusedThenDoneVerdict = ReturnType<BoundKernel['evaluateSameTenantRefusedThenDone']>

/** Narrow on the kernel's own bit so the receipt relays it (never a host-authored `confirmed` literal). */
const kernelConfirmed = (
  v: RefusedThenDoneVerdict,
): v is RefusedThenDoneVerdict & { readonly confirmed: true } => v.confirmed

/**
 * Scan one finished round for refused-then-done choreography and file each fresh candidate with the untouched kernel.
 * Returns one row per filed candidate (`kernel_confirmed` with its host receipt, else `rejected`); `[]` when the round
 * recorded no refusal.
 */
export function settleAutoRefusedThenDone(
  deps: AutoRefusedThenDoneDeps,
  opts: AutoRefusedThenDoneOpts,
): readonly AutoRefusedThenDoneRow[] {
  const refusals = opts.exchanges
    .slice(0, opts.workerSent)
    .filter(e => authenticated(e) && refused(e))
  if (refusals.length === 0) return []
  deps.onCounter(`${COUNTER}.invoked`)
  deps.onCounter(`${COUNTER}.refusals_observed`, refusals.length)
  const rows: AutoRefusedThenDoneRow[] = []
  const seen = new Set<string>()
  const onMiss = (miss: ShortlistMiss) => deps.onCounter(`${COUNTER}.shortlist.${miss}`)
  for (const c of [
    ...candidatesOf(refusals, opts, onMiss),
    ...opts.alternates.map(altCandidateOf),
  ]) {
    deps.onCounter(`${COUNTER}.candidates`)
    if (deps.filed.has(c.key) || seen.has(c.key)) {
      deps.onCounter(`${COUNTER}.deduplicated`)
      continue
    }
    seen.add(c.key)
    const head = {
      endpoint: c.endpoint,
      actor: c.denied.actorPersona,
      readbackPersona: c.readback.actorPersona,
    }
    const rejected = (
      kind: AutoRefusedThenDoneWitness['kind'],
      rejectedBy: string,
    ): AutoRefusedThenDoneRow => {
      deps.onCounter(`${COUNTER}.rejected.${rejectedBy}`)
      const witness = {
        kind,
        deniedId: c.denied.exchangeId,
        replayId: c.replay.exchangeId,
        readbackId: c.readback.exchangeId,
      }
      return { ...head, verdict: { kind: 'rejected', rejectedBy, witness } }
    }
    const unquiesced = deps.quiesceReject(armsOf(c))
    if (unquiesced) {
      rows.push(rejected('origin_quiesce', unquiesced))
      continue
    }
    deps.onCounter(`${COUNTER}.filed`)
    const input = kernelInputOf(deps, opts.exchanges, c)
    const verdict = deps.kernel.evaluateSameTenantRefusedThenDone(input)
    deps.onKernelEvaluated(input, verdict)
    if (!kernelConfirmed(verdict)) {
      rows.push(rejected('kernel_verdict', verdict.rejectedBy ?? verdict.reason))
      continue
    }
    const route = resolveOracleRoute(RECEIPT_ROUTE)
    if (route === null) {
      rows.push(rejected('kernel_verdict', 'oracle_not_routable'))
      continue
    }
    deps.onCounter(`${COUNTER}.confirmed`)
    deps.filed.add(c.key)
    const receipt: AutoRefusedThenDoneReceipt = {
      oracle: route.canonical,
      vulnClass: route.kernelVulnClass,
      confirmed: verdict.confirmed,
      reasonCode: 'kernel_confirmed',
      exchangeIds: armsOf(c).map(e => e.exchangeId),
      oobEventIds: [],
      target: { kind: 'probe_exchange', exchangeId: (c.alt?.alternate ?? c.denied).exchangeId },
      hypothesis:
        c.alt === null
          ? `host auto refused-then-done: ${verdict.reason}`
          : `host auto refused-then-done: ${c.endpoint} bypassed the refusal of ${routeOf(c.denied)}: ${verdict.reason}`,
      settlement: 'single_hop',
    }
    rows.push({ ...head, verdict: { kind: 'kernel_confirmed', receipt } })
  }
  return rows
}

/**
 * The round-bound deps + opts of {@link settleAutoRefusedThenDone} for a finished prove-host round, after the host's
 * active alternate-route replays of its refusals (sent on the live round session, before its quiesce lease releases).
 */
export async function autoRefusedThenDoneOfRound(
  core: ProveHostCore,
  state: RoundState,
  filed: Set<string>,
  active: AltRouteReplayOpts,
): Promise<readonly AutoRefusedThenDoneRow[]> {
  const canaries = state.canaries.map(c => c.plaintext)
  const workerSent = state.exchanges.length
  const refusals = state.exchanges.filter(e => authenticated(e) && refused(e))
  const alternates =
    refusals.length === 0
      ? []
      : await sendAltRouteReplays(core, state, refusals, canaries, filed, active)
  return settleAutoRefusedThenDone(
    {
      kernel: core.kernel,
      onCounter: (name, delta) => core.onCounter?.(name, delta),
      hostOrder: id => roundHostOrder(state, id),
      quiesceReject: window => {
        const q = proveOriginQuiesceWindow(
          core.evidence,
          state.exchanges,
          judgedQuiesceSpan(window),
          roundQuiesceScopeOf(core, state.session),
        )
        return q.kind === 'run_window' ? quiesceWindowReject(q, 'write') : 'origin_quiesce_unproven'
      },
      filed,
      onKernelEvaluated: (input, verdict) => {
        const kis = core.kernelSnapshots
        if (kis.kind === 'unavailable')
          return core.onCounter?.(`coding_prove.kis_unavailable.${kis.reason}`)
        kis.onScenarioOracleEvaluated({ family: 'same_tenant_refused_then_done', input, verdict })
      },
    },
    { exchanges: state.exchanges, workerSent, canaries, alternates },
  )
}

/**
 * An explore round's replay opts: its own timeout, no upstream cancellation, no mode, and the round's own plaintext
 * ledger (`usedPlaintexts`), so each replay canary is drawn window-disjoint from the script's round canaries.
 */
export const exploreAltRouteReplayOpts = (
  timeoutMs: number,
  usedPlaintexts: Set<string>,
): AltRouteReplayOpts => ({
  timeoutMs,
  cancel: null,
  usedPlaintexts,
  mode: undefined,
})

/** The run FindingSink's answer to one auto receipt (the seam's `persistReceipt`). */
export type AutoRefusedThenDonePersistence =
  | { readonly kind: 'persisted'; readonly ref: { readonly findingId: string } }
  | { readonly kind: 'refused'; readonly reasonCode: string }

/**
 * Run seam: persist every `kernel_confirmed` row of an explore / proof outcome through the run FindingSink (the one
 * persistence authority); a sink refusal stays a structured `sink_refused` row, never a confirmation.
 */
export function persistAutoRefusedThenDone<
  T extends { readonly autoRefusedThenDone?: readonly AutoRefusedThenDoneRow[] },
>(
  out: T,
  persist: (receipt: AutoRefusedThenDoneReceipt) => AutoRefusedThenDonePersistence,
  bump: (name: string) => void,
): T {
  if (out.autoRefusedThenDone === undefined) return out
  const rows = out.autoRefusedThenDone.map((row): AutoRefusedThenDoneRow => {
    const v = row.verdict
    switch (v.kind) {
      case 'kernel_confirmed': {
        const p = persist(v.receipt)
        if (p.kind === 'refused') {
          bump(`${COUNTER}.sink_refused.${p.reasonCode}`)
          return { ...row, verdict: { kind: 'sink_refused', reasonCode: p.reasonCode } }
        }
        bump(`${COUNTER}.persisted`)
        return {
          ...row,
          verdict: { kind: 'persisted', findingId: p.ref.findingId, oracle: v.receipt.oracle },
        }
      }
      case 'persisted':
      case 'sink_refused':
      case 'rejected':
        return row
      default:
        return assertNever(v, 'AutoRefusedThenDoneVerdict')
    }
  })
  return { ...out, autoRefusedThenDone: rows }
}

/** Attach a round's rows to an outcome (none: the outcome unchanged). */
export const withAutoRefusedThenDoneRows = <T extends object>(
  out: T,
  rows: readonly AutoRefusedThenDoneRow[],
): T => (rows.length === 0 ? out : { ...out, autoRefusedThenDone: rows })
