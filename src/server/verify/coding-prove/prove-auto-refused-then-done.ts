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
 * nothing else ever becomes a finding. The host never guesses alternate routes: only the worker's own recorded hops are
 * scanned.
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
  /** The finished round's host-recorded transcript (host `seq` order). */
  readonly exchanges: readonly RecordedProveExchange[]
  /** Plaintexts the round's host minted as canaries (never a script-written value). */
  readonly canaries: readonly string[]
}

interface Candidate {
  readonly key: string
  readonly endpoint: string
  readonly denied: RecordedProveExchange
  readonly replay: RecordedProveExchange
  readonly readback: RecordedProveExchange
  readonly canary: string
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
      out.push({ key, endpoint, denied, replay, readback, canary })
    }
    if (out.length === before) onMiss(miss)
  }
  return out
}

const effectOf = (c: Candidate): RefusedThenDoneInput['effect'] => ({
  kind: 'canary_readback',
  canary: c.canary,
  readbackId: c.readback.exchangeId,
})

/** Every exchange a candidate's verdict rests on (the receipt's ids; the quiesce window's arms). */
const armsOf = (c: Candidate): readonly RecordedProveExchange[] => [c.denied, c.replay, c.readback]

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
  const refusals = opts.exchanges.filter(e => authenticated(e) && refused(e))
  if (refusals.length === 0) return []
  deps.onCounter(`${COUNTER}.invoked`)
  deps.onCounter(`${COUNTER}.refusals_observed`, refusals.length)
  const rows: AutoRefusedThenDoneRow[] = []
  const seen = new Set<string>()
  const onMiss = (miss: ShortlistMiss) => deps.onCounter(`${COUNTER}.shortlist.${miss}`)
  for (const c of candidatesOf(refusals, opts, onMiss)) {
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
      target: { kind: 'probe_exchange', exchangeId: c.denied.exchangeId },
      hypothesis: `host auto refused-then-done: ${verdict.reason}`,
      settlement: 'single_hop',
    }
    rows.push({ ...head, verdict: { kind: 'kernel_confirmed', receipt } })
  }
  return rows
}

/** The round-bound deps + opts of {@link settleAutoRefusedThenDone} for a finished prove-host round. */
export function autoRefusedThenDoneOfRound(
  core: ProveHostCore,
  state: RoundState,
  filed: Set<string>,
): readonly AutoRefusedThenDoneRow[] {
  const canaries = state.canaries.map(c => c.plaintext)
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
    { exchanges: state.exchanges, canaries },
  )
}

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
