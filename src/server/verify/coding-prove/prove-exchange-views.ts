/**
 * Kernel exchange views of a `CodingProveHost` recorded round exchange (`layer: verify`): the pure field projections
 * each settlement oracle consumes (tenancy canary, intra-tenant RBAC, protocol-state arm custody, and the shared
 * compute-expr / query-differential view), plus the causal receipt view of a round's role bindings
 * ({@link causalRoleReceipts}).
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import type { IntraTenantRbacExchange, TenancyCanaryExchange } from '../../kernel/index.ts'
import type { OracleExchangeLike } from '../../kernel/fact-graph/oracle-fact-adapter.ts'
import type { ProtocolReadArm } from '../../kernel/oracles/protocol-state.ts'
import { exchangeAuthHeaderPredicate } from '../../kernel/support/request-credentials.ts'
import type { HostUniverseStamp } from '../../kernel/support/shared-authz-bedrock.ts'
import type { OutcomeExchange } from '../../kernel/support/typed-outcome.ts'
import type { OracleModeSpec } from './oracle-spec-compile.ts'
import {
  causalSlotRefusalMessage,
  resolveCausalSlot,
  type CausalSlotRefusal,
} from './prove-causal-slot-resolver.ts'
import { afterPreRound, roundHostOrder, type HostOrderFields } from './prove-host-order.ts'
import { roleTagsWithSynonyms } from './prove-oracle-routing.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import {
  credentialStamp,
  roundCredentialStampOf,
  type RoundCredentialCustody,
} from './prove-round-credential-custody.ts'

/** Ordered query pairs of a URL (or its search params) with every repeated key kept: the lossless wire view. */
export function queryPairsOf(url: URL | URLSearchParams): readonly (readonly [string, string])[] {
  const params = url instanceof URL ? url.searchParams : url
  return Object.freeze([...params].map(([k, v]) => Object.freeze([k, v] as const)))
}

/** Ordered query pairs of a recorded `pathAndQuery` (fragment dropped; repeated keys kept). */
export function queryPairsOfPathAndQuery(
  pathAndQuery: string,
): readonly (readonly [string, string])[] {
  const beforeFragment = pathAndQuery.split('#', 1)[0] ?? ''
  const at = beforeFragment.indexOf('?')
  return queryPairsOf(new URLSearchParams(at < 0 ? '' : beforeFragment.slice(at + 1)))
}

/**
 * Legacy single-value projection of {@link queryPairsOf} (a repeated key keeps its LAST value) for the kernel's
 * `query` record field; `pathAndQuery` keeps the ordered pairs losslessly beside it, and {@link kernelPathOf} hands
 * them to the kernel whenever the record cannot carry every pair. Built by own-property definition (never `out[k] =`
 * assignment), so a key that decodes to a prototype-setter name (`__proto__`) is an own data property instead of a
 * silently dropped setter call.
 */
export function queryRecordOf(url: URL): Readonly<Record<string, string>> {
  return Object.fromEntries(queryPairsOf(url))
}

/** True iff `query` holds every wire pair as its own property with the same value and no key repeats. */
function queryRecordIsLossless(
  pairs: readonly (readonly [string, string])[],
  query: Readonly<Record<string, string>>,
): boolean {
  const keys = new Set(pairs.map(([k]) => k))
  return (
    keys.size === pairs.length && pairs.every(([k, v]) => Object.hasOwn(query, k) && query[k] === v)
  )
}

/** The wire request body as sent (repeated JSON keys intact); host-encoded structure only when no wire bytes exist. */
export const wireRequestBodyOf = (
  ex: Pick<RecordedRoundExchange, 'requestBody' | 'requestJson'>,
): unknown => ex.requestBody ?? ex.requestJson

/**
 * H0b: the kernel `path` of a recorded exchange. Whenever the single-value `query` record cannot carry every wire pair
 * (a repeated key, or a pair the record lacks or holds with another value, such as a prototype-named key a plain
 * object dropped), the path carries the ordered raw wire query (`pathAndQuery`, every occurrence kept) beside it: the
 * kernel's duplicate-key veto (`hasQueryConflict`) and its raw-query / request-reflection readers see every value,
 * while every pathname reader already splits at `?`. Otherwise the path stays the bare pathname.
 */
function kernelPathOf(ex: Pick<RecordedRoundExchange, 'path' | 'pathAndQuery' | 'query'>): string {
  const pairs = queryPairsOfPathAndQuery(ex.pathAndQuery)
  return queryRecordIsLossless(pairs, ex.query) ? ex.path : ex.pathAndQuery
}

/**
 * Which recording of a hop's headers and bodies a kernel view reads: the round's recorded (secret-masked) exchange, or
 * its run fact's raw wire. A fact without a raw body plane reads that one plane off the recorded exchange.
 */
export type KernelBodySource =
  | { readonly kind: 'recorded_masked' }
  | { readonly kind: 'fact_raw'; readonly fact: Readonly<HostExchangeFact> }

/** The masked recording, for views that never hydrate from the fact log. */
const RECORDED_MASKED: KernelBodySource = Object.freeze({ kind: 'recorded_masked' })

/** The body source of a hop looked up in the run fact log: raw wire when recorded there, else the masked recording. */
export const kernelBodySourceOf = (
  fact: Readonly<HostExchangeFact> | undefined,
): KernelBodySource => (fact === undefined ? RECORDED_MASKED : { kind: 'fact_raw', fact })

/** The response header a recording transport stamps its own exchange id on. */
const EXCHANGE_ID_HEADER = 'x-kovo-exchange-id'
/**
 * The response headers the target sent: the recorded ones without the host's own id stamp. That stamp differs on every
 * hop, so a kernel that compares two replies would read it as target data that varies per request.
 */
function targetResponseHeadersOf(
  ex: RecordedRoundExchange,
): RecordedRoundExchange['responseHeaders'] {
  const { [EXCHANGE_ID_HEADER]: stamp, ...sent } = ex.responseHeaders
  return stamp === ex.exchangeId ? sent : ex.responseHeaders
}

/** The header and body planes of `ex` read off `source`. */
function wirePlanesOf(ex: RecordedRoundExchange, source: KernelBodySource) {
  switch (source.kind) {
    case 'recorded_masked':
      return {
        requestHeaders: ex.requestHeaders,
        requestBody: ex.requestBody,
        responseHeaders: targetResponseHeadersOf(ex),
        responseBody: ex.responseBody,
      }
    case 'fact_raw':
      return {
        requestHeaders: { ...source.fact.requestHeaders },
        requestBody: source.fact.rawRequestBody ?? ex.requestBody,
        responseHeaders: { ...source.fact.responseHeaders },
        responseBody: source.fact.rawResponseBody ?? ex.responseBody,
      }
    default:
      return assertNever(source, 'kernel body source')
  }
}

/** The one wire core every kernel exchange view of a recorded hop spreads; each view adds only its own fields. */
export const kernelWireCoreOf = (ex: RecordedRoundExchange, source: KernelBodySource) => ({
  exchangeId: ex.exchangeId,
  seq: ex.seq,
  origin: ex.origin,
  method: ex.method,
  status: ex.status,
  ...wirePlanesOf(ex, source),
})

/**
 * The host axes a hop's order stamps ride. Stamps of two axes never compare, so a view names its axis instead of
 * passing bare `{ sentOrder, doneOrder }` numbers:
 *  - `round_tick`: the round's own event counter;
 *  - `shifted_witness`: a round stamp shifted past the pre-round ledger witnesses (`afterPreRound`);
 *  - `host_ns`: a span on the process host order clock (the sensor records' axis);
 *  - `run_axis`: the tenancy view's run-wide fact-log stamps (`roundRunAxisStamps`), which also re-seat `seq`.
 */
export type KernelOrderAxis =
  | RoundOrderAxis
  | { readonly kind: 'run_axis'; readonly stamps: RunAxisStamps }

/** The axes a single-round view may ride: the run-wide axis is a compile error there. */
export type RoundOrderAxis =
  | { readonly kind: 'round_tick'; readonly state: RoundState }
  | { readonly kind: 'shifted_witness'; readonly order: HostOrderFields; readonly shift: number }
  | { readonly kind: 'host_ns'; readonly span: HostOrderFields }

type RunAxisOrder = Partial<Pick<TenancyCanaryExchange, 'seq' | 'factLogSeq'> & HostOrderFields>
/** The run-wide stamps also state the hop's universe, so the tenancy view can never drop it. */
type RunAxisStamps = RunAxisOrder & HostUniverseStamp

/** The kernel order fields of one hop on its axis (an undispatched hop stays unstamped on every axis). */
export function kernelOrderOf(axis: RoundOrderAxis, exchangeId: string): HostOrderFields
export function kernelOrderOf(
  axis: Extract<KernelOrderAxis, { kind: 'run_axis' }>,
  exchangeId: string,
): RunAxisStamps
export function kernelOrderOf(axis: KernelOrderAxis, exchangeId: string): RunAxisOrder
export function kernelOrderOf(axis: KernelOrderAxis, exchangeId: string): RunAxisOrder {
  switch (axis.kind) {
    case 'round_tick':
      return roundHostOrder(axis.state, exchangeId)
    case 'shifted_witness':
      return afterPreRound(axis.order, axis.shift)
    case 'host_ns':
      return axis.span
    case 'run_axis':
      return axis.stamps
    default:
      return assertNever(axis, 'kernel order axis')
  }
}

/**
 * C60-S5B wire custody of one `protocol-state` arm: the lossless wire request body as sent (the kernel's sealed view
 * reads it over the folded `requestJson` record, so a repeated JSON key stays visible) plus this round's host
 * `[sentOrder, doneOrder]` event stamps (unstamped when the round's host never dispatched the exchange).
 */
export const protocolArmWireOf = (
  state: RoundState,
  ex: Pick<RecordedRoundExchange, 'exchangeId' | 'requestBody'>,
): Pick<ProtocolReadArm, 'requestBody' | 'sentOrder' | 'doneOrder'> => ({
  ...(ex.requestBody !== undefined ? { requestBody: ex.requestBody } : {}),
  ...roundHostOrder(state, ex.exchangeId),
})

/**
 * The kernels read credential identity off the request header plane (`credentialHeaderEntries`, the fact builder's
 * `hasAuthHeaders`), but the round records the script's headers: the transport injects the persona credential. Project
 * the broker attestation onto that plane: each broker-attested host-added header the kernel's own credential predicate
 * accepts (forwarding vocabulary, or an attested custody name such as the collapsed persona-vault label; never a
 * shaping, routing or anti-forgery header) carries `value` (never a secret). An unattested or credential-free hop
 * (no attested fingerprint: anonymous, or an authenticated persona label whose wire gained no credential header) stays
 * credential-free, so the kernels fail closed.
 */
function stampAttestedCredential(ex: RecordedRoundExchange, value: string): RecordedRoundExchange {
  const attested = ex.wireRequest?.hostAddedHeaders ?? []
  const isCredential = exchangeAuthHeaderPredicate({ attestedAuthHeaders: attested })
  const missing = attested.filter(n => isCredential(n) && !Object.hasOwn(ex.requestHeaders, n))
  if (!ex.credentialFingerprint || missing.length === 0) return ex
  const stamped = Object.fromEntries(missing.map(n => [n, value]))
  return { ...ex, requestHeaders: { ...ex.requestHeaders, ...stamped } }
}

/** Authz (C59) view: the stamp is the hop's attested credential fingerprint (equal fingerprints = the same credential). */
export const withAttestedCredential = (ex: RecordedRoundExchange): RecordedRoundExchange =>
  stampAttestedCredential(ex, credentialStamp('authz', ex.credentialFingerprint ?? ''))

/**
 * The response headers minus the run transport's stamp of this hop's id (a header holding any other value stays). The
 * stamp is no target header: it differs on every hop, so the absent-object differential would read each reply as varying.
 */
const withoutHostExchangeId = (ex: RecordedRoundExchange): Readonly<Record<string, string>> =>
  Object.fromEntries(
    Object.entries(ex.responseHeaders).filter(
      ([name, value]) => name !== 'x-kovo-exchange-id' || value !== ex.exchangeId,
    ),
  )

/**
 * Tenancy kernel view: the credential plane carries the hop's host-attested credential custody
 * ({@link RoundCredentialCustody}, read off its immutable run fact by the caller), and `attestedAuthHeaders` names the
 * custody headers the broker attested, so the fact builder's `hasAuthHeaders` holds iff the wire really carried a
 * credential header on that hop. The stamp is never a persona label (two labels backed by one credential are one
 * principal; a rotated credential is a new one) and never the whole-jar per-hop fingerprint while a vault binding
 * exists (a jar that churns on every response would refute every same-principal write readback through
 * `requestPlaneParityGap`). An `unattested` hop stays credential-free.
 */
export function toTenancyExchange(
  raw: RecordedRoundExchange,
  custody: RoundCredentialCustody,
): TenancyCanaryExchange {
  const stamp = roundCredentialStampOf(custody)
  const ex = stamp === null ? raw : stampAttestedCredential(raw, stamp)
  return {
    ...toRbacExchange(ex),
    ...(ex.binaryCustody ? { responseBinary: ex.binaryCustody } : {}),
    ...(ex.wireRequest ? { attestedAuthHeaders: ex.wireRequest.hostAddedHeaders } : {}),
    ...(raw.jarLineage ? { jarLineage: raw.jarLineage } : {}), // DJ-RCP S3: broker-attested hops only
  }
}

/**
 * Intra-tenant RBAC view: the recorded wire core plus the decoded query / body, the host actor stamps and the hop's
 * absent-object controls (the tenancy view spreads this one, so both kernels read them).
 */
export function toRbacExchange(
  ex: RecordedRoundExchange,
): IntraTenantRbacExchange & Pick<OracleExchangeLike, 'absentAnonControls'> {
  return {
    ...kernelWireCoreOf(ex, RECORDED_MASKED),
    responseHeaders: withoutHostExchangeId(ex),
    path: kernelPathOf(ex),
    query: ex.query,
    requestBody: wireRequestBodyOf(ex),
    responseJson: ex.responseJson,
    actorPersona: ex.actorPersona,
    actorTenant: ex.actorTenant,
    actorRole: ex.actorRole,
    credentialFingerprint: ex.credentialFingerprint,
    ...(ex.absentAnonControls ? { absentAnonControls: ex.absentAnonControls } : {}),
  }
}

/** One brokered `compute_expr` round exchange (raw wire fields; the outcome is always re-folded). */
export interface ComputeExprExchange extends OutcomeExchange {
  readonly exchangeId: string
  readonly seq: number
  readonly method: string
  readonly pathAndQuery: string
}

/**
 * The one outcome-oracle view (`compute_expr` / `query_differential`): raw wire fields plus the recorded origin, so the
 * kernel's C-BIND-2D origin/operation binding sees each arm's real origin (a round may span several allowed origins).
 */
export function toOutcomeOracleExchange(ex: RecordedRoundExchange): ComputeExprExchange {
  return {
    ...kernelWireCoreOf(ex, RECORDED_MASKED),
    pathAndQuery: ex.pathAndQuery,
    requestJson: ex.requestJson,
    responseJson: ex.responseJson,
  }
}

/** The wire facts the causal receipt view reads: the role binding plus the resolver's host order, method and jar. */
type RoleBoundExchange = Pick<RecordedRoundExchange, 'seq' | 'method' | 'actorPersona' | 'roleTag'>

/**
 * The causal receipt of each role of a round, or the first role whose bindings do not resolve to one receipt. A role
 * binds the exchanges tagged with it, else (in synonym order) the first registry synonym that tags any; those bindings,
 * in host commit order, resolve through the tag-free causal slot resolver (`prove-causal-slot-resolver.ts`): one jar,
 * its one state-changing request as its last request, else its one request. A second write, a second jar, a request
 * after the write or two reads bound to one role refuse instead of citing a guess (never "the first tagged wins").
 */
export type CausalRoleReceipts<E extends RoleBoundExchange> =
  | { readonly kind: 'resolved'; readonly receiptOf: (role: string) => E | undefined }
  | { readonly kind: 'refused'; readonly role: string; readonly refusal: CausalSlotRefusal }

/** Resolve every role in `roles` (see {@link CausalRoleReceipts}); an unbound role's receipt is `undefined`. */
export function causalRoleReceipts<E extends RoleBoundExchange>(
  exchanges: readonly E[],
  modes: readonly OracleModeSpec[],
  roles: readonly string[],
): CausalRoleReceipts<E> {
  const receipts = new Map<string, E>()
  for (const role of roles) {
    const tags = roleTagsWithSynonyms(modes, role)
    const bound = tags
      .map(tag => exchanges.filter(e => e.roleTag === tag))
      .find(hits => hits.length > 0)
    if (bound === undefined) continue
    const resolved = resolveCausalSlot([...bound].sort((a, b) => a.seq - b.seq))
    if (resolved.kind === 'refused') return { kind: 'refused', role, refusal: resolved.refusal }
    receipts.set(role, resolved.exchange)
  }
  return { kind: 'resolved', receiptOf: role => receipts.get(role) }
}

/** The host choreography gap of a refused role binding, named before the kernel runs (no typed arm sub-gap). */
export const causalRoleReceiptGap = (
  r: Extract<CausalRoleReceipts<RoleBoundExchange>, { kind: 'refused' }>,
) => ({
  gap: causalSlotRefusalMessage(`slot ${r.role}`, r.refusal),
  reasonCode: 'missing_protocol_state_custody' as const,
  subGap: null,
})
