/**
 * Wire-level publicness: a bare unauthenticated exchange that already succeeds on the probed operation proves the surface is
 * public, so the probe crossed no boundary. Reads recorded exchanges only (no replay, no budget).
 */
import { TRACE_CORRELATION_REQUEST_HEADERS, type HeaderBag } from '../../core/http/header-read.ts'
import { isUnauthenticatedPersonaId } from '../../core/ports/kernel-host-ports.ts'
import { isPrincipalCredentialHeader } from '../../core/http/credential-headers.ts'
import { stepRequestBody } from '../../core/receipts/recorded-request-body.ts'
import { isNonTransportRequestHeader } from '../../core/http/rfc-transport-headers.ts'
import { decodeRawWireJson } from '../evidence-view/wire-completeness.ts'
import { isHttp2xx, isHttpAuthDenied } from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import type { ImpactStep, ActorIdentity } from '../ir/oracle-invariants-types.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { asJson, repeatsJsonKey } from './json-leaves.ts'
import { type HostOrderArm, hostSpanOf, strictlyBeforeByHostOrder } from './host-order.ts'
import { isSyntheticProbeSentinelHeader } from './request-credentials.ts'
import { canonicalizeReflectionText } from '../fact-graph/text-codecs.ts'
import { collectJsonLeavesBounded } from './bounded-json-walk.ts'
import { flattenJson } from './origin-and-body-primitives.ts'
import { protocolOperationsAgree } from './protocol-operation-agree.ts'
import {
  type NormalizedRequestCarrier,
  normalizeRequestCarrier,
  hasTraversalOrSeparatorDifferential,
} from './wire-carrier-primitives.ts'
import type { OracleSpec } from '../../oracle-spec.ts'
import {
  MAX_JSON_PARSE_CHARS,
  decodeProtocolRequest,
  type ProtocolRequestInput,
  type ProtocolResponseInput,
  type DecodedOperation,
  type DecodedResponse,
  decodeProtocolResponse,
  isProtocolReadOperation,
  isSemanticDenial,
  isSemanticSuccess,
  protocolOperationsOverlapForPublicVeto,
  wsCallsRefusedToAnon,
} from '../../protocol/operation-ir.ts'

/** C84-W2: wire success via the authoritative fold; a fractional status reads in its integer band (numeric-range parity). */
export function isSuccessStatus(status: number | null | undefined): boolean {
  return typeof status === 'number' && isHttp2xx(Math.floor(status))
}

/**
 * C60-1FILE-PUBLICNESS: one request body as the wire carried it (`stepRequestBody`: raw text first, a pre-parsed record
 * only when it re-serializes losslessly), read by the view's own decoder (`decodeRawWireJson`). `repeated`: the raw
 * text repeats a JSON key (BH67: the record's last-wins fold hides a first-wins server's reading); `lost`: a record that
 * may have lost wire identity (an integer past 2^53), a body at the registered ceiling, or JSON text past the codec's
 * parse bound. Neither has a single reading.
 */
type WireRequestBody =
  | { readonly kind: 'none' }
  | { readonly kind: 'json'; readonly text: string; readonly value: unknown }
  | { readonly kind: 'text' | 'repeated'; readonly text: string }
  | { readonly kind: 'lost' }
const NO_BODY: WireRequestBody = Object.freeze({ kind: 'none' })
const LOST_BODY: WireRequestBody = Object.freeze({ kind: 'lost' })

export function wireRequestBody(c: ProbeValueCarrier): WireRequestBody {
  const text = stepRequestBody({ step: c })
  if (text === null) return LOST_BODY
  const trimmed = text.trim()
  if (trimmed === '') return NO_BODY
  // R3-05: JSON text past the codec's parse bound decodes as the `#oversized_body` REST operation (no GraphQL/RPC op,
  // never a read), so a padded anonymous witness would stop overlapping the probe: no single codec reading (lost).
  if (trimmed.length > MAX_JSON_PARSE_CHARS && (trimmed[0] === '{' || trimmed[0] === '['))
    return LOST_BODY
  if (repeatsJsonKey(text)) return { kind: 'repeated', text }
  const wireBytes = new TextEncoder().encode(text).length
  const decoded = decodeRawWireJson({
    kind: 'raw_wire',
    text,
    wireBytes,
    declaredBytes: null,
    captureTruncated: false,
  })
  if (decoded.ok) return { kind: 'json', text, value: decoded.value }
  return decoded.reason === 'json_malformed' ? { kind: 'text', text } : LOST_BODY
}

export const hasSingleReading = (b: WireRequestBody): boolean =>
  b.kind !== 'repeated' && b.kind !== 'lost'
export const wireText = (b: WireRequestBody): string | undefined =>
  'text' in b ? b.text : undefined

/**
 * R3-05: a step's body as the codec reads it. A JSON object body whose codec operation over the wire text differs from
 * its operation over the one JSON reading (a content type that relabels the JSON envelope) has no single operation
 * reading, so it is `lost`: a witness keeps its same-route veto and a probe stays publicness-unproven.
 */
function stepWireBody(step: ImpactStep): WireRequestBody {
  const b = wireRequestBody(step)
  if (b.kind !== 'json' || typeof b.value !== 'object' || b.value === null) return b
  const req = {
    origin: step.origin,
    method: step.method,
    path: step.pathAndQuery ?? step.route ?? '/',
    headers: step.requestHeaders ?? undefined,
  }
  // Two readings of one step's own body (no partner selection): one operation, or none provable.
  const readings = new Set(
    [b.text, b.value].map(body => {
      const d = decodeProtocolRequest({ ...req, body })
      return `${d.isReadOperation ? 'read' : 'write'}\u0000${d.operationKey}`
    }),
  )
  return readings.size === 1 ? b : LOST_BODY
}
const bodyLost = (step: ImpactStep): boolean => stepWireBody(step).kind === 'lost'

/** C60: a probe body with no single wire reading names no provable operation, so its publicness is unproven. */
export function unreadProbeReason(probe: ImpactStep): string | null {
  const b = stepWireBody(probe)
  if (hasSingleReading(b)) return null
  const why =
    b.kind === 'lost'
      ? 'a record that may have lost wire identity, an oversized body or a relabeled envelope'
      : 'a repeated JSON key'
  return `the probe request body has no single wire reading (${why}), so the probed operation's publicness is unproven (fail-closed)`
}

/** The codec reads the wire text (a repeated key: the codec's own fold, as before); a lost body decodes bodiless. */
function toStepReqInput(step: ImpactStep): ProtocolRequestInput {
  return {
    origin: step.origin,
    method: step.method,
    path: step.pathAndQuery ?? step.route ?? '/',
    headers: step.requestHeaders ?? undefined,
    body: wireText(stepWireBody(step)),
  }
}

function toStepResInput(step: ImpactStep): ProtocolResponseInput {
  return {
    status: step.status ?? 0,
    headers: step.responseHeaders ?? undefined,
    body: typeof step.body === 'string' ? step.body : undefined,
    json: step.json,
  }
}

export function decodeStepRequest(step: ImpactStep): DecodedOperation {
  return decodeProtocolRequest(toStepReqInput(step))
}

export function decodeStepResponse(step: ImpactStep, dReq?: DecodedOperation): DecodedResponse {
  return decodeProtocolResponse(dReq ?? decodeStepRequest(step), toStepResInput(step))
}

/** C60: a lost body's operation is unknown, so it reads as a read (veto side: a witness; credit side: never a write). */
export function isStepReadOp(step: ImpactStep, dReq?: DecodedOperation): boolean {
  return bodyLost(step) || isProtocolReadOperation(dReq ?? decodeStepRequest(step))
}

/**
 * VETO polarity: the publicness gates read the probe and its witnesses through this, so a REST answer counts unless it is a
 * denial. A failure body that shows no record still counts: skipping it would skip the anonymous-witness check.
 */
export function isStepSemanticSuccess(step: ImpactStep, dReq?: DecodedOperation): boolean {
  if (!isSuccessStatus(step.status)) return false
  const req = dReq ?? decodeStepRequest(step)
  const res = decodeStepResponse(step, req)
  return req.transport === 'rest' ? !isSemanticDenial(res) : isSemanticSuccess(res)
}

/**
 * R3-05: a multi-item reply (a batch, a socket window) that reads as a failure still served what it carried, so data beside
 * the failure keeps the public veto on every transport whose codec reports it.
 */
export function isAnonPublicCandidateSuccess(step: ImpactStep, dReq?: DecodedOperation): boolean {
  if (!isSuccessStatus(step.status)) return false
  const req = dReq ?? decodeStepRequest(step)
  const res = decodeStepResponse(step, req)
  if (req.transport === 'rest') return !isSemanticDenial(res)
  switch (req.transport) {
    case 'graphql':
    case 'trpc':
    case 'jsonrpc':
    case 'ws':
      return isSemanticSuccess(res) || res.hasSubstantiveData
    case 'socketio':
    case 'next-action':
      return isSemanticSuccess(res)
  }
}

function normRoute(step: Pick<ImpactStep, 'route' | 'pathAndQuery'>): string {
  const raw = step.route ?? step.pathAndQuery ?? ''
  // @syntactic-regex: rfc RFC 3986 §3.3 trailing slash
  return raw.split('?')[0]!.split('#')[0]!.replace(/\/+$/, '').toLowerCase()
}

function sameRouteSteps(a: ImpactStep, b: ImpactStep): boolean {
  const ar = normRoute(a)
  const br = normRoute(b)
  return ar !== '' && ar === br
}

/**
 * Logical operation parity: multiplexed protocols scope owner-reference comparisons strictly to `operationKey`. C60: a
 * lost body on `a` (a witness; `deniedControlSteps` drops unread controls first) names an unknown operation on its route.
 */
export function sameOperationSteps(
  a: ImpactStep,
  b: ImpactStep,
  aReq?: DecodedOperation,
  bReq?: DecodedOperation,
): boolean {
  const da = aReq ?? decodeStepRequest(a)
  const db = bReq ?? decodeStepRequest(b)
  if (!bodyLost(a) && (da.transport !== 'rest' || db.transport !== 'rest')) {
    return da.transport === db.transport && da.operationKey === db.operationKey
  }
  return sameRouteSteps(a, b)
}

/** B4: anonymous public-route overlap (batches split, fragments resolved, root fields vs probe data fields). */
export function anonOverlapsProbeOperation(
  anonStep: ImpactStep,
  probe: ImpactStep,
  anonReq?: DecodedOperation,
  probeReq?: DecodedOperation,
): boolean {
  const da = anonReq ?? decodeStepRequest(anonStep)
  const db = probeReq ?? decodeStepRequest(probe)
  // C60: a lost witness body names an unknown operation on its route, so a same-route witness keeps its veto.
  if (!bodyLost(anonStep) && (da.transport !== 'rest' || db.transport !== 'rest')) {
    return protocolOperationsOverlapForPublicVeto(
      toStepReqInput(anonStep),
      toStepResInput(anonStep),
      toStepReqInput(probe),
      toStepResInput(probe),
    )
  }
  return sameRouteSteps(anonStep, probe)
}

export function payloadKey(step: ImpactStep): string | null {
  if (step.json !== undefined && step.json !== null && typeof step.json === 'object') {
    const flat = flattenJson(step.json)
    if (flat.size === 0) return null
    return `json:${[...flat.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([k, v]) => `${k}=${v}`)
      .join('\u0000')}`
  }
  if (typeof step.body === 'string' && step.body.trim().length > 0)
    return `body:${step.body.trim()}`
  return null
}

function hasPayload(step: ImpactStep): boolean {
  if (step.json !== undefined && step.json !== null) return true
  return typeof step.body === 'string' && step.body.trim().length > 0
}

export function isAnonymousActor(actor: ActorIdentity): boolean {
  const handle = (actor.handle ?? '').trim().toLowerCase()
  const unnamed = isUnauthenticatedPersonaId(handle) || handle === 'none' || handle === 'public'
  return unnamed && (actor.tenant ?? null) === null
}

const hasAmbientAuth = (step: ImpactStep): boolean =>
  ['cookie', 'bearer', 'header'].includes(step.actor.auth)

/** Request elements compared by the value-based credential-free check (`ImpactStep`, `ControlLegitimacyExchange`). */
export interface ProbeValueCarrier {
  readonly origin?: string | null
  readonly requestHeaders?: NonNullable<HeaderBag> | null
  readonly pathAndQuery?: string | null
  readonly requestJson?: unknown
  readonly requestBody?: string | null
  readonly responseHeaders?: NonNullable<HeaderBag> | null
  /** Host clock window (ms). */
  readonly startedAt?: number
  readonly endedAt?: number
  /** Host event-order stamps. */
  readonly sentOrder?: number
  readonly doneOrder?: number
}

type HostStamps = Pick<ProbeValueCarrier, 'startedAt' | 'endedAt' | 'sentOrder' | 'doneOrder'>
/** The host stamps of a sealed fact. One with malformed event-order stamps keeps none: its clock must not stand in. */
export const hostStampsOf = ({ hostOrder, hostOrderStamp, hostMs }: FactExchange): HostStamps =>
  hostOrderStamp === 'malformed'
    ? {}
    : {
        ...(hostMs && { startedAt: hostMs.startedAtMs, endedAt: hostMs.endedAtMs }),
        ...(hostOrder && { sentOrder: hostOrder.sent, doneOrder: hostOrder.done }),
      }

/** Sent request values: non-transport header `name=value`, query pair, top-level JSON body field (or whole body). */
function sentValues(c: ProbeValueCarrier): Set<string> {
  const out = new Set<string>()
  for (const [k, v] of Object.entries(c.requestHeaders ?? {})) {
    const name = k.trim().toLowerCase()
    if (isNonTransportRequestHeader(name)) out.add(`h\u0000${name}\u0000${v.trim()}`)
  }
  const pq = c.pathAndQuery ?? ''
  const qi = pq.indexOf('?')
  if (qi >= 0) {
    const query = pq.slice(qi + 1).split('#')[0]!
    const { searchParams } = new URL(
      `http://query.invalid/?${query.startsWith('?') ? query.slice(1) : query}#`,
    )
    for (const [k, v] of searchParams) out.add(`q\u0000${k}\u0000${v}`)
  }
  const b = wireRequestBody(c)
  if (b.kind === 'json') {
    const j = b.value
    if (j !== null && typeof j === 'object' && !Array.isArray(j)) {
      for (const [k, v] of Object.entries(j)) out.add(`f\u0000${k}\u0000${JSON.stringify(v)}`)
    } else out.add(`b\u0000${JSON.stringify(j)}`)
  } else if (b.kind === 'text') out.add(`r\u0000${b.text}`)
  else if (!hasSingleReading(b)) out.add(UNREAD_SENT_BODY)
  return out
}

/** C60: the body of a carrier with no single wire reading: it may have sent any body element (never a value itself). */
const UNREAD_SENT_BODY = 'u\u0000'
const isSentBodyValue = (v: string): boolean => v[1] === '\u0000' && 'fbr'.includes(v[0] ?? '-')

/** Element key of a `sentValues` entry: `kind + name` (`h`/`q`/`f`), or the whole-body kind slot (`b`/`r`). */
const sentValueKey = (v: string): string => {
  const kind = v.slice(0, v.indexOf('\u0000'))
  return kind === 'b' || kind === 'r' ? 'body' : v.slice(0, v.indexOf('\u0000', kind.length + 1))
}

/**
 * Probe-differential values (`VALUE-BASED-CREDENTIAL-FREE`): request values the probe sent whose element (header name,
 * query key, top-level body field) NO denied control sent at all. A key a denied control also sent with another value
 * is a value swap (an object selector such as `?id=y` vs the probe's `?id=x`), never a differential bypass value.
 * Empty without a denied control.
 */
export function probeDifferentialValues(
  probe: ProbeValueCarrier,
  deniedControls: readonly ProbeValueCarrier[],
): ReadonlySet<string> {
  if (deniedControls.length === 0) return new Set()
  const controlKeys = new Set<string>()
  let controlBodyUnread = false
  for (const c of deniedControls)
    for (const v of sentValues(c)) {
      if (v === UNREAD_SENT_BODY) controlBodyUnread = true
      else controlKeys.add(sentValueKey(v))
    }
  // C60: an unread denied-control body may carry every body element, so no body value separates the probe from it.
  return new Set(
    [...sentValues(probe)].filter(
      v =>
        v !== UNREAD_SENT_BODY &&
        !controlKeys.has(sentValueKey(v)) &&
        !(controlBodyUnread && isSentBodyValue(v)),
    ),
  )
}

/**
 * The one value-based credential-free rule: an exchange that re-carries any probe-differential value (a value that
 * separated the 2xx probe from its denied controls) is never a credential-free / public witness; its 2xx may be the
 * probe's own bypass value working. A request carrying none of them is judged on its credentials as before.
 */
export function recarriesProbeDifferentialValue(
  entry: ProbeValueCarrier,
  differential: ReadonlySet<string>,
): boolean {
  if (differential.size === 0) return false
  for (const v of sentValues(entry)) if (differential.has(v)) return true
  return false
}

/** Proxy headers a request can forge to claim a network origin or a rewritten target; none is a credential carrier. */
// @syntactic-regex: rfc RFC 7239 `Forwarded` and its de-facto single-address and URL-rewrite siblings
export const ALLOWED_ANON_BYPASS_HEADERS: ReadonlySet<string> = new Set([
  'x-forwarded-for',
  'x-real-ip',
  'x-client-ip',
  'true-client-ip',
  'cf-connecting-ip',
  'forwarded',
  'x-original-url',
  'x-rewrite-url',
])
export const URL_REWRITE_BYPASS_HEADERS: ReadonlySet<string> = new Set([
  'x-original-url',
  'x-rewrite-url',
])

/** Response headers of a rate limiter or WAF: the refusal is about traffic, not about who may call. */
export function isThrottledOrWafAnswer(headers: ProbeValueCarrier['responseHeaders']): boolean {
  return Object.entries(headers ?? {}).some(([k, v]) => {
    const name = k.trim().toLowerCase()
    const value = String(v ?? '')
      .trim()
      .toLowerCase()
    switch (name) {
      case 'retry-after':
      case 'cf-mitigated':
      case 'x-waf-action':
      case 'x-amzn-waf-action':
        return value !== ''
      case 'x-ratelimit-remaining':
      case 'ratelimit-remaining':
        return value === '0'
      default:
        return false
    }
  })
}

const isDecimalUpTo = (s: string, max: number): boolean =>
  s !== '' && String(Number(s)) === s && Number.isInteger(Number(s)) && +s >= 0 && +s <= max
const isIpv4Literal = (s: string): boolean => {
  const octets = s.split('.')
  return octets.length === 4 && octets.every(o => isDecimalUpTo(o, 255))
}
const isIpv6Literal = (s: string): boolean =>
  s.includes(':') &&
  [...s.toLowerCase()].every(c => '0123456789abcdef:.'.includes(c)) &&
  URL.canParse(`http://[${s}]/`)
const unquoted = (s: string): string =>
  s.length >= 2 && s.startsWith('"') && s.endsWith('"') ? s.slice(1, -1) : s

/** One IPv4 / IPv6 literal, with optional quotes, IPv6 brackets and port. Names and obfuscated nodes are none. */
function isAddressNode(raw: string): boolean {
  const node = unquoted(raw.trim())
  if (isIpv4Literal(node) || isIpv6Literal(node)) return true
  const colon = node.lastIndexOf(':')
  const hasPort = colon > 0 && isDecimalUpTo(node.slice(colon + 1), 65_535)
  const host = hasPort ? node.slice(0, colon) : node
  return host.startsWith('[') && host.endsWith(']')
    ? isIpv6Literal(host.slice(1, -1))
    : hasPort && isIpv4Literal(host)
}

/**
 * One RFC 7239 `forwarded-element`: a `for` address, plus at most one each of `by` (an address), `proto` (`http` /
 * `https`) and `host` (an address, `localhost` or the request's own host). Any other text could hold a secret.
 */
function isForwardedElement(element: string, ownHost: string | null): boolean {
  const seen = new Set<string>()
  for (const pair of element.split(';')) {
    const eq = pair.indexOf('=')
    const name = pair.slice(0, Math.max(eq, 0)).trim().toLowerCase()
    const value = unquoted(pair.slice(eq + 1).trim()).toLowerCase()
    if (seen.has(name)) return false
    seen.add(name)
    if (name === 'for' || name === 'by') {
      if (!isAddressNode(value)) return false
    } else if (name === 'proto') {
      if (value !== 'http' && value !== 'https') return false
    } else if (name === 'host') {
      if (value !== 'localhost' && value !== ownHost && !isAddressNode(value)) return false
    } else return false
  }
  return seen.has('for')
}

/** `value` of the listed address header `name` holds network addresses and nothing else, so it can carry no secret. */
export function isNetworkOriginHeader(
  name: string,
  value: string,
  origin: string | null | undefined,
): boolean {
  if (!ALLOWED_ANON_BYPASS_HEADERS.has(name) || URL_REWRITE_BYPASS_HEADERS.has(name)) return false
  if (name !== 'forwarded') return value.split(',').every(isAddressNode)
  const ownHost = origin && URL.canParse(origin) ? new URL(origin).host : null
  return value.split(',').every(e => isForwardedElement(e, ownHost))
}

const isJsonObject = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)
/** Whole host-minted synthetic invalid credential value (broker auth-probe / API-key-probe nonce, kernel synth namespace). */
const HOST_MINTED_INVALID_CREDENTIAL =
  // @syntactic-regex: canary `kovo-synth-invalid-` host-minted synthetic credential grammar
  /^(?:Bearer[ \t]+)?kovo-(?:invalid-auth-probe|invalid-api-key-probe|synth-invalid)-[0-9a-f]{8,64}$/i
/** Whole empty-signature JWT (`header.payload.`), optionally `Bearer`-prefixed: carries no signature to verify. */
// @syntactic-regex: rfc RFC 7519 §6 unsecured JWT compact serialization
const UNSIGNED_JWT = /^(?:Bearer[ \t]+)?([A-Za-z0-9_-]+)\.[A-Za-z0-9_-]+\.$/i

/**
 * A credential value no target can have issued, so its acceptance is the bypass itself: the exact fixed synthetic
 * sentinel, a whole host-minted synthetic invalid credential, or an unsigned JWT whose header segment decodes to a JSON
 * object naming a string `alg` (the broker's only admitted caller-minted bearer shapes). Anything else, including
 * redacted or opaque values, is indistinguishable from a valid issued credential.
 */
export function isUnissuableCredentialValue(name: string, value: string): boolean {
  if (isSyntheticProbeSentinelHeader(name, value) || HOST_MINTED_INVALID_CREDENTIAL.test(value))
    return true
  const header = UNSIGNED_JWT.exec(value)?.[1]
  if (!header) return false
  // An undecodable header is no provable unsigned JWT: the value stays a credential (fail closed). A repeated key does
  // not matter: the signature is empty under every reading.
  const decoded = asJson(Buffer.from(header, 'base64url').toString('utf8'))
  return isJsonObject(decoded) && typeof decoded.alg === 'string'
}

/** Headers that differ on every send whatever the caller asks for. */
const PER_SEND_HEADERS: ReadonlySet<string> = new Set([
  ...TRACE_CORRELATION_REQUEST_HEADERS,
  'x-kovo-trace-id',
  'x-kovo-verify-nonce',
  'date',
])
const filledHeaders = (c: ProbeValueCarrier): (readonly [name: string, value: string])[] =>
  Object.entries(c.requestHeaders ?? {})
    .map(([k, v]) => [k.trim().toLowerCase(), v.trim()] as const)
    .filter(([k, v]) => v !== '' && !PER_SEND_HEADERS.has(k))

/** The request minus its non-transport headers, as one comparable text; `null` when its body has no single reading. */
function strippedRequest(c: ProbeValueCarrier): string | null {
  const body = wireRequestBody(c)
  if (!hasSingleReading(body) || !c.pathAndQuery) return null
  const transport = filledHeaders(c).filter(([k]) => !isNonTransportRequestHeader(k))
  const lines = transport.map(h => h.join(': ')).sort()
  return JSON.stringify([c.pathAndQuery, wireText(body) ?? '', lines])
}

/** `a` was answered before `b` was sent, on the event order once either hop has it, else on the host clock. */
function answeredBefore(a: ProbeValueCarrier, b: ProbeValueCarrier): boolean {
  const orders = [a, b].map(c => hostSpanOf(c.sentOrder, c.doneOrder))
  const spans = orders.every(s => s === 'unstamped')
    ? [a, b].map(c => hostSpanOf(c.startedAt, c.endedAt))
    : orders
  const [x, y] = spans.map((span): HostOrderArm => ({ span }))
  const bothStamped = () => spans.every(s => typeof s === 'object')
  return strictlyBeforeByHostOrder(x!, y!, bothStamped)
}

/**
 * The denials of `candidates` sent after `witness` was answered. Such a denial lifts a veto, so the host stamps of both
 * must show it (`answeredBefore`) and the place in `window` must agree; the place alone never does. A denial seen only
 * before the witness may be from a time the route was still closed; one that overlaps it, that has no host stamps, or
 * that the window does not hold, counts for nothing.
 */
export function denialsAfterWitness<T extends ProbeValueCarrier>(
  window: readonly T[],
  witness: T,
  candidates: readonly T[],
): readonly T[] {
  const at = window.indexOf(witness)
  const after = new Set(at < 0 ? [] : window.slice(at + 1))
  return candidates.filter(c => after.has(c) && answeredBefore(witness, c))
}

/**
 * The anonymous `2xx` `witness` got in through the probe's own bypass header, sent with another value, so it does not
 * show the route public. All must hold:
 * - a bare anonymous denial (no filled non-transport header, no throttle or WAF answer) is otherwise the same request
 *   as the witness;
 * - every non-transport header the witness adds is one that separates the probe from its denied controls;
 * - every such value is an address or same-target rewrite in a listed proxy header. Any other header keeps the
 *   witness's veto: its value may be a secret, and one that opens for a made-up value may only have to be present.
 * `bareCandidates` are anonymous `401/403` exchanges the caller has bound to the probe's operation and placed after the
 * witness (`denialsAfterWitness`).
 */
export function witnessUsesProbeBypassHeader(
  witness: ProbeValueCarrier,
  probe: ProbeValueCarrier,
  differential: ReadonlySet<string>,
  bareCandidates: readonly ProbeValueCarrier[],
): boolean {
  const nonTransport = (c: ProbeValueCarrier) =>
    filledHeaders(c).filter(([k]) => isNonTransportRequestHeader(k))
  const separating = new Set(
    nonTransport(probe).flatMap(([k, v]) => (differential.has(`h\u0000${k}\u0000${v}`) ? [k] : [])),
  )
  const added = nonTransport(witness)
  const target = witness.pathAndQuery ?? ''
  const claimsOriginOrTarget = (k: string, v: string): boolean =>
    isNetworkOriginHeader(k, v, witness.origin) ||
    (URL_REWRITE_BYPASS_HEADERS.has(k) && (v === target || v === target.split('?')[0]))
  if (
    added.length === 0 ||
    !added.every(([k, v]) => separating.has(k) && claimsOriginOrTarget(k, v))
  )
    return false
  const stripped = strippedRequest(witness)
  return (
    stripped !== null &&
    bareCandidates.some(
      c =>
        nonTransport(c).length === 0 &&
        !isThrottledOrWafAnswer(c.responseHeaders) &&
        strippedRequest(c) === stripped,
    )
  )
}

/**
 * Auth-denied (`401/403`) control steps: the baseline for the probe's differential values. Empty unless >= 1 denied
 * control is bound to the probe's own decoded operation (a denial elsewhere separates nothing on this surface). Bound via
 * the evidence-binding `operation` delegate plus the decoded operation key and origin (this file cannot import
 * `bindEvidence`: import cycle). Otherwise unscoped on purpose: an extra denied control only shrinks the differential.
 * `bareCandidates`: the bound ones an anonymous caller sent.
 */
function deniedControlSteps(
  steps: readonly ImpactStep[],
  probe: ImpactStep,
): { readonly denied: readonly ImpactStep[]; readonly bareCandidates: readonly ImpactStep[] } {
  const denied = steps.filter(s => s !== probe && s.arm === 'control' && isHttpAuthDenied(s.status))
  const pReq = decodeStepRequest(probe)
  const bound = (s: ImpactStep): boolean => {
    const sReq = decodeStepRequest(s)
    return (
      hasSingleReading(wireRequestBody(s)) && // C60: an unread control body names no provable operation
      sameOperationSteps(s, probe, sReq, pReq) &&
      protocolOperationsAgree(sReq, pReq) &&
      sReq.operationKey === pReq.operationKey &&
      sReq.key.origin === pReq.key.origin
    )
  }
  const boundDenials = denied.filter(bound)
  return {
    denied: boundDenials.length > 0 ? denied : [],
    bareCandidates: boundDenials.filter(s => isAnonymousActor(s.actor) && !hasAmbientAuth(s)),
  }
}

const NO_ATTESTED_HEADERS: ReadonlySet<string> = new Set()
const NO_DENIED_CONTROLS = { denied: [], bareCandidates: [] } as const
const SIGNED_OR_BYPASS_QUERY_RE =
  /[?&](?:sig|signature|hmac|mac|token|jwt|auth|access_token|id_token|api_key|apikey|x-amz-signature|x-goog-signature|bypass|impersonate|as_user)=/i

type HeaderCopies = readonly (readonly [name: string, value: string])[]
/** Every recorded header copy, name folded. */
const headerCopies = (step: ImpactStep): HeaderCopies =>
  Object.entries(step.requestHeaders ?? {}).map(([k, v]) => [k.trim().toLowerCase(), v.trim()])
/** The value a repeated name resolves to: its last recorded copy. */
const lastCopy = (copies: HeaderCopies, name: string): string | undefined =>
  copies.findLast(([k]) => k === name)?.[1]

/**
 * Not a bare anonymous witness (`AUTH-BYPASS-STRUCTURAL-NON-TRANSPORT`, no bypass-name wordlist): it carries a principal
 * credential (canonical custody vocabulary), or replays a non-empty non-transport header byte-identical to the probe's
 * (its 2xx may be the probe's own credential / bypass artifact working, not public access).
 */
function stepCarriesAuthOrSignatureArtifact(
  step: ImpactStep,
  probe: ImpactStep,
  differential: ReadonlySet<string>,
): boolean {
  if (!isAnonymousActor(step.actor)) return true
  if (recarriesProbeDifferentialValue(step, differential)) return true
  if (hasAmbientAuth(step)) return true
  const probeHeaders = headerCopies(probe)
  const stepHeaders = headerCopies(step)
  for (const [k] of stepHeaders) {
    const v = lastCopy(stepHeaders, k)
    if (!v) continue
    if (isPrincipalCredentialHeader(k, NO_ATTESTED_HEADERS)) return true
    if (isNonTransportRequestHeader(k) && lastCopy(probeHeaders, k) === v) return true
  }
  if (step.pathAndQuery && SIGNED_OR_BYPASS_QUERY_RE.test(step.pathAndQuery)) return true
  return false
}

/** signed_url_mint request carrier over the wire text; `null` (no differential, the veto stands) for an unread body. */
function signedUrlCarrier(step: ImpactStep): NormalizedRequestCarrier | null {
  const b = wireRequestBody(step)
  if (!hasSingleReading(b)) return null
  return normalizeRequestCarrier({
    pathAndQuery: step.pathAndQuery ?? step.route ?? null,
    requestBody: wireText(b) ?? null,
    requestHeaders: step.requestHeaders ?? null,
  })
}

/** A text read raw and canonicalized, lower-cased; `null` when an escape in it has no exact reading. */
function textReadings(text: string): readonly string[] | null {
  const canonical = canonicalizeReflectionText(text)
  return canonical.malformed ? null : [text.toLowerCase(), canonical.text.toLowerCase()]
}

/** The strings and numbers a JSON value holds (a flag or a blank names no data); `null` when it was not read in full. */
function dataValues(value: unknown): readonly string[] | null {
  const leaves = collectJsonLeavesBounded(value)
  if (leaves.kind === 'exhausted') return null
  const out: string[] = []
  for (const { value: leaf } of leaves.value) {
    if (typeof leaf === 'boolean' || String(leaf).trim() === '') continue
    const readings = textReadings(String(leaf))
    if (readings === null) return null
    out.push(...readings)
  }
  return out
}

/** The values a successful credentialed exchange beside the probe shows; `null` when its body is cut or has no single reading. */
function shownValues(step: ImpactStep): readonly string[] | null {
  if (carriesBrokerCutMark(step.responseHeaders)) return null
  const text = typeof step.body === 'string' ? step.body : ''
  let value: unknown = step.json ?? null
  if (text.trim() !== '') {
    const wireBytes = new TextEncoder().encode(text).length
    const decoded = decodeRawWireJson({
      ...{ kind: 'raw_wire', text, wireBytes },
      ...{ declaredBytes: null, captureTruncated: false },
    })
    if (!decoded.ok) return null
    value = decoded.value
  }
  return dataValues(value)
}

/** The request headers whose value names one of `tenants` (a header may select the tenant a call reads); order aside. */
function tenantHeaders(step: ImpactStep, tenants: readonly string[]): string {
  const naming = Object.entries(step.requestHeaders ?? {}).flatMap(([name, value]) => {
    const readings = textReadings(value)
    const names = readings === null || tenants.some(t => readings.some(r => r.includes(t)))
    return names ? [JSON.stringify([name.trim().toLowerCase(), value])] : []
  })
  return naming.sort().join()
}

/**
 * recall-886374b60c: a tenancy claim rests only on socket calls the anonymous caller of the same conversation was refused,
 * so what that caller was served beside them is no sighting of the claimed data. The claimed data is the probe's own
 * tenant and whatever the chain's other successful exchanges (its readback) show. One refused call's reply must name the
 * tenant and show readback data; nothing the anonymous caller was sent, nor any other frame of the probe's window, may
 * name a persona's tenant or a readback value. Anything without one exact reading keeps the veto.
 */
function claimRestsOnRefusedCalls(
  spec: OracleSpec,
  steps: readonly ImpactStep[],
  anon: ImpactStep,
  probe: ImpactStep,
): boolean {
  const tenant = probe.actor.tenant?.trim().toLowerCase()
  if (spec.id !== 'v8:dual_tenant_abac' || !tenant || bodyLost(anon) || bodyLost(probe))
    return false
  const split = wsCallsRefusedToAnon(
    toStepReqInput(anon),
    toStepResInput(anon),
    toStepReqInput(probe),
    toStepResInput(probe),
  )
  if (split === null) return false
  const shown: string[] = []
  for (const s of steps) {
    if (s.id === probe.id || isAnonymousActor(s.actor) || !isStepSemanticSuccess(s)) continue
    // A denied control may hold the same conversation, served its public sibling call: that shows no claimed data.
    if (s.arm === 'control' && !isStepReadOp(s)) continue
    const values = shownValues(s)
    if (values === null) return false
    shown.push(...values)
  }
  const tenants = steps
    .flatMap(s => [s.actor.tenant, ...(s.actor.tenants ?? [])])
    .flatMap(t => (t?.trim() ? [t.trim().toLowerCase()] : []))
  if (tenantHeaders(anon, tenants) !== tenantHeaders(probe, tenants)) return false
  const data = shown.filter(v => !tenants.includes(v))
  const isClaimed = (frame: unknown): boolean => {
    const values = dataValues(frame) ?? []
    return values.some(v => v.includes(tenant)) && values.some(v => data.includes(v))
  }
  const mayNameClaim = (frame: unknown): boolean => {
    // The whole JSON text: a member name or an empty record names the claim too. JSON escapes may hide a value there.
    const text = textReadings(JSON.stringify(frame) ?? '')
    const values = dataValues(frame)
    if (text === null || values === null) return true
    return [...tenants, ...shown].some(n => [...text, ...values].some(t => t.includes(n)))
  }
  return split.refused.some(isClaimed) && !split.others.some(mayNameClaim)
}

export interface WirePublicness {
  readonly public: boolean
  readonly reason: string
  readonly referenceId?: string
}

function hasAnonymousSameRoutePublicAccess(
  spec: OracleSpec,
  steps: readonly ImpactStep[],
  probe: ImpactStep,
): WirePublicness {
  const probeRoute = normRoute(probe)
  const probeReq = decodeStepRequest(probe)
  if (!probeRoute || !isStepSemanticSuccess(probe, probeReq)) return { public: false, reason: '' }
  const probeOpLabel = probeReq.transport !== 'rest' ? probeReq.operationKey : probeRoute
  const probeKey = payloadKey(probe),
    probeIsRead = isStepReadOp(probe, probeReq)
  const isUnauthBypassSurface =
    spec.id === 'impact:signed_url_mint' ||
    spec.id === 'auth_bypass' ||
    spec.id === 'v8:cryptographic_scope_replay'
  const isV8OrSignedOrDisclosure =
    spec.kind === 'v8_family' || isUnauthBypassSurface || spec.id === 'impact:disclosure'
  if (!isV8OrSignedOrDisclosure) return { public: false, reason: '' }

  const probeCarrier = spec.id === 'impact:signed_url_mint' ? signedUrlCarrier(probe) : null

  // Credential-free probes on unauth-bypass surfaces only: an authenticated probe's 2xx is not a bypass value working for
  // anonymous callers, and on other specs a re-carried object selector is not a bypass value (R3-05 review 2).
  const { denied, bareCandidates } =
    isUnauthBypassSurface && isAnonymousActor(probe.actor)
      ? deniedControlSteps(steps, probe)
      : NO_DENIED_CONTROLS
  const differential = probeDifferentialValues(probe, denied)
  for (const step of steps) {
    if (step === probe || step.id === probe.id) continue
    const stepReq = decodeStepRequest(step)
    if (!isAnonPublicCandidateSuccess(step, stepReq)) continue
    if (!anonOverlapsProbeOperation(step, probe, stepReq, probeReq)) continue
    if (claimRestsOnRefusedCalls(spec, steps, step, probe)) continue
    if (stepCarriesAuthOrSignatureArtifact(step, probe, differential)) continue
    if (!hasPayload(step)) continue
    const sameVerb = step.method.toUpperCase() === probe.method.toUpperCase()
    if (
      spec.id === 'auth_bypass' &&
      sameVerb &&
      witnessUsesProbeBypassHeader(
        step,
        probe,
        differential,
        denialsAfterWitness(steps, step, bareCandidates),
      )
    )
      continue
    const stepIsRead = bodyLost(step) ? probeIsRead : isStepReadOp(step, stepReq) // C60: a lost body keeps the veto
    if (!sameVerb && !stepIsRead) continue
    // SE-53-09: a bare anonymous read dismisses only a read probe (a GET 200 never vetoes a mutating probe on
    // its own); cross-verb reads still dismiss on an identical payload via `bodyMatches`. R3-05: a mutating
    // v8 probe is dismissed by a bare anonymous same-verb mutation 2xx (the write surface itself is public).
    const publicAccess = probeIsRead
      ? stepIsRead
      : !stepIsRead && sameVerb && spec.kind === 'v8_family'
    // signed_url_mint: an anonymous baseline mint is benign only under a probe traversal/separator differential (B2c).
    if (spec.id === 'impact:signed_url_mint' && probeCarrier) {
      const stepCarrier = signedUrlCarrier(step)
      if (
        stepCarrier &&
        hasTraversalOrSeparatorDifferential(stepCarrier, probeCarrier, 'single_param')
      )
        continue
    }
    const anonKey = payloadKey(step)
    const bodyMatches = Boolean(probeKey && anonKey && probeKey === anonKey)
    // B2c: on unauth-bypass surfaces a same-verb anonymous 2xx payload proves public access even if minted tokens differ.
    if (publicAccess || bodyMatches || (isUnauthBypassSurface && sameVerb)) {
      return {
        public: true,
        referenceId: step.id,
        reason: `${spec.id} dismissed (publicness): bare unauthenticated ${step.method.toUpperCase()} exchange ${step.id} succeeded with ${step.status} on ${probeOpLabel}, proving the surface is publicly accessible.`,
      }
    }
  }
  return { public: false, reason: '' }
}

/**
 * The recorded-wire publicness verdict: an unread probe is public (fail closed), and so is a surface a bare
 * unauthenticated exchange already reached. The owner-reference comparison (`proof-kernel/publicness.ts`) runs before it for
 * specs whose probe is authenticated.
 */
export function assessRecordedWirePublicness(
  spec: OracleSpec,
  steps: readonly ImpactStep[],
  probe: ImpactStep,
): WirePublicness {
  const unread = unreadProbeReason(probe)
  if (unread) return { public: true, reason: `${spec.id} dismissed (publicness): ${unread}.` }
  return hasAnonymousSameRoutePublicAccess(spec, steps, probe)
}
