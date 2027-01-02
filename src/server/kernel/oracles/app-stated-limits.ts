/**
 * APP-STATED-LIMITS: pure R3-05 kernel core for the app-stated-limits differential (`denied -> varied-input allowed ->
 * re-denied`). Sync, zero I/O, zero LLM, no header / parameter / route / role vocabulary, fail-closed over one host-
 * recorded transcript ordered ONLY by the sealed `FactCustodyView` (host send / done spans; a straddle is never `before`).
 * For ONE target operation and ONE sealed `HostPersonaBinding` (never a persona switch), confirms when ALL of:
 *  1. order: `baselineDenied` < `variedAllowed` < `recheckDenied` (each completes before the next is sent; an auth leg's
 *     `entitledControl` completes before `baselineDenied`), and no other transcript exchange (any actor) may lie inside;
 *  2. the app states the limit: `baselineDenied` is denied, either a throttle (`429` carrying a delta-seconds
 *     `Retry-After`) or an auth denial (`401` / `403` / typed structured denial) of a safe-method read (RFC 9110 §9.2.1).
 *     `recheckDenied` is the byte-identical request answered with the SAME status. A throttle also needs monotone host
 *     send instants with the whole sandwich inside the app's own stated window minus one second of rounding slack. An
 *     auth denial needs an `entitledControl`: ANOTHER sealed principal's same request (operation, origin, path + query,
 *     body, non-credential headers) answered with a substantive success, so the denial is principal-based, never a
 *     request-context check (fetch metadata, anti-forgery header, origin / referer gate);
 *  3. `variedAllowed` is that request plus >= 1 added or changed request header and nothing else (same decoded
 *     operation, origin, path + query, body; no header removed) and is a substantive, untruncated `2xx` success whose
 *     body is not the denial body; on an auth leg its sealed response body is byte-identical to `entitledControl`'s
 *     (the lift disclosed the entitled resource, never a fallback scope, a catch-all shell or the caller's own data);
 *  4. value independence: every varied value is a distinct host-minted random canary (>= 12 chars) first sent on
 *     `variedAllowed` (no other request carries it) that no response before or of that arm names: the lift follows a
 *     client-chosen header, never an entitlement-carrying or server-issued value (a scope selector, a shared secret);
 *  5. the varied input is not a credential: all three arms carry identical wire credential atoms (run-scoped broker
 *     HMACs) under one `persona` `HostPersonaBinding` and tenant, and no varied header is a principal-credential carrier
 *     (kernel credential floor + attested names);
 *  6. the varied input can lift a limit only in a broken app: on a throttle leg it is never an idempotency key (a server
 *     may answer a duplicate submission before it counts the request), and a varied client-address proxy header needs the
 *     host-attested `egressIp`. From a private or loopback socket the host looks like the app's own reverse proxy, so
 *     there only a rotation left of three fixed public `X-Forwarded-For` hops counts ({@link readProxyHeaders}).
 * Known gap (throttle leg): no follow arm shows that the varied value, not chance, lifted the limit. Several workers that
 * each count in memory, or a sliding window that frees one slot, can answer `429 -> 200 -> 429` in a safe app too.
 * Every arm binds the baseline's operation and origin through `bindEvidence`, and its principal through broker custody.
 */
import { isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import { buildEvidenceFactGraph } from '../fact-graph/builder.ts'
import { isAuthDenied, isSubstantiveSuccess } from '../fact-graph/predicates.ts'
import type { FactExchange, MintedCanaryInput, RawFactExchangeInput } from '../fact-graph/types.ts'
import { canonicalizeIp, isPrivateOrLocalIp } from '../support/client-ip.ts'
import {
  bindEvidence,
  evidenceBindingRejectSuffix,
  operationRequirement,
  type EvidenceBindingRequirement,
} from '../support/evidence-binding.ts'
import {
  ALLOWED_ANON_BYPASS_HEADERS,
  URL_REWRITE_BYPASS_HEADERS,
} from '../support/non-public-wire-stage.ts'
import { foldRequestHeaders } from '../support/object-address-planes.ts'
import {
  exchangeAuthHeaderPredicate,
  isVolatileTransportHeader,
  repeatsHeaderName,
} from '../support/request-credentials.ts'
import { namesIdempotency } from '../support/request-idempotency-keys.ts'
import { sealFactCustodyView, type FactCustodyView } from '../support/shared-authz-bedrock.ts'
import { REDACTED_PLACEHOLDER_RE } from '../support/signed-url-parse.ts'
import { sameWireBody, wireBodyIdentity } from '../support/wire-body-identity.ts'
import { foldStatus } from '../support/typed-outcome.ts'

/** Type-only: the reject codes `leads/reject-codes/app-stated-limits.ts` must classify (it fails `tsc` on a gap). */
export type AppStatedLimitsRejectCode =
  | 'operation_unobserved'
  | 'stated_limit_activity_in_window'
  | 'stated_limit_arm_missing'
  | 'stated_limit_baseline_not_denied'
  | 'stated_limit_credential_swap'
  | 'stated_limit_credential_unbound'
  | 'stated_limit_entitled_control_denied'
  | 'stated_limit_entitled_control_missing'
  | 'stated_limit_entitled_control_same_principal'
  | 'stated_limit_header_removed'
  | 'stated_limit_malformed_input'
  | 'stated_limit_no_variation'
  | 'stated_limit_out_of_host_order'
  | 'stated_limit_recheck_not_denied'
  | 'stated_limit_request_mismatch'
  | 'stated_limit_unsafe_method_denial'
  | 'stated_limit_varied_echoes_denial'
  | 'stated_limit_varied_not_allowed'
  | 'stated_limit_varied_not_entitled_content'
  | 'stated_limit_varied_unreadable'
  | 'stated_limit_varied_value_server_named'
  | 'stated_limit_varied_value_unminted'
  | 'stated_limit_window_elapsed'
  | 'stated_limit_window_unproven'

/** RFC 9110 §10.2.3 header naming the app's own stated throttle window. */
const RETRY_AFTER_HEADER = 'retry-after'
/** One second of `Retry-After` rounding slack (any floor / nearest / ceil rounding stays inside it). */
const RETRY_AFTER_SLACK_MS = 1000
/** Shortest host-minted fresh value: below it a value could recur by chance in an unrelated response. */
const MIN_FRESH_VALUE_CHARS = 12
/** Fixed public hops a private-peer proof keeps at the right of every chain (as in `xff-ratelimit-bypass.ts`). */
const FIXED_TRAILING_HOPS = 3
const XFF_HEADER = 'x-forwarded-for'

export interface AppStatedLimitsInput {
  /** Host-recorded round transcript (raw wire, host persona stamps, broker wire-auth custody, host send / done order). */
  readonly transcript: readonly RawFactExchangeInput[]
  readonly baselineDeniedId: string
  readonly variedAllowedId: string
  readonly recheckDeniedId: string
  /** Auth leg only: another principal's same request, answered with a success, before `baselineDeniedId`. */
  readonly entitledControlId: string | null
  /** Host mints of the round (`mintExchangeId` = the arm that first sent the value; every varied value is one). */
  readonly mintedCanaries: readonly MintedCanaryInput[]
  /** Broker-observed local socket address every arm left from (`null` = unattested, or the arms differ). */
  readonly egressIp: string | null
}
export interface AppStatedLimitsVerdict {
  readonly confirmed: boolean
  readonly oracleId: 'app_stated_limits'
  readonly operationKey: string | null
  /** The app's stated limit the varied input lifted (`null` on rejection). */
  readonly limit: AppStatedLimit | null
  /** The varied request header names (lowercase), `[]` on rejection. */
  readonly variedHeaders: readonly string[]
  readonly rejectedBy: string | null
  readonly reason: string
}

/** `throttle`: a `429` with a stated window; `auth`: a safe-method `401` / `403` / typed structured denial. */
export type AppStatedLimit = 'throttle' | 'auth'
type Fx = FactExchange
type V = FactCustodyView
const ORACLE_ID = 'app_stated_limits'
const reject = (
  rejectedBy: AppStatedLimitsRejectCode,
  reason: string = rejectedBy,
): AppStatedLimitsVerdict =>
  Object.freeze({
    confirmed: false,
    oracleId: ORACLE_ID,
    operationKey: null,
    limit: null,
    variedHeaders: Object.freeze([]),
    rejectedBy,
    reason,
  })

/**
 * `null` when `b` binds `a`'s decoded operation and origin (`bindEvidence` over the sealed requests); the principal is
 * bound by broker custody ({@link custodyKey}), never by the scrubbed header plane.
 */
function bindingGap(v: V, a: Fx, b: Fx, plane: boolean): string | null {
  const [ra, rb] = [v.recordedRequest(a), v.recordedRequest(b)]
  if (ra === null || rb === null) return 'operation_unobserved'
  const required: EvidenceBindingRequirement[] = [
    operationRequirement(ra, rb),
    { dimension: 'origin', claim: a.origin, citation: b.origin },
  ]
  if (plane) required.push({ dimension: 'requestPlane', claim: a, citation: b })
  const bound = bindEvidence(required)
  return bound.bound ? null : evidenceBindingRejectSuffix(bound)
}
/** Both sealed request bodies are absent, or both bind one wire value (`wireBodyIdentity`; never a pre-parsed body). */
const sameBody = (v: V, a: Fx, b: Fx): boolean =>
  sameWireBody(wireBodyIdentity(v.requestPayload(a)), wireBodyIdentity(v.requestPayload(b)))
/** Lowercase non-volatile request headers (`null` on a repeated folded name: fail closed, never last-wins). */
function headerMap(f: Fx): ReadonlyMap<string, string> | null {
  const folded = foldRequestHeaders(f.requestHeaders)
  if (folded.kind === 'duplicate_key' || repeatsHeaderName(f)) return null
  return new Map(
    [...folded.entries]
      .filter(([k]) => k !== '' && !isVolatileTransportHeader(k))
      .map(([k, val]) => [k, val.trim()] as const),
  )
}
/** Sealed broker custody key of one arm (`null` = unprojected custody or no persona binding). */
function custodyKey(f: Fx): string | null {
  const c = f.wireAuthCustody
  if (c === null || c.hostPersonaBinding.kind !== 'persona' || f.canonicalActor === null)
    return null
  const atom = (a: { carrier: string; name: string; valueHmac: string }) =>
    `${a.carrier}\u0000${a.name}\u0000${a.valueHmac}`
  return JSON.stringify([
    f.canonicalActor,
    f.tenant,
    c.hostPersonaBinding.personaHandle,
    [...c.hostPersonaBinding.atomHmacs].sort(),
    c.wireCredentialAtoms.map(atom).sort(),
  ])
}
/** The app's stated throttle window in ms (`null` = absent, repeated, non-delta-seconds or under the slack). */
function retryAfterMs(f: Fx): number | null {
  const vals = Object.entries(f.responseHeaders)
    .filter(([k]) => k.trim().toLowerCase() === RETRY_AFTER_HEADER)
    .map(([, val]) => val.trim())
  if (vals.length !== 1) return null
  const secs = Number(vals[0])
  if (!Number.isSafeInteger(secs) || String(secs) !== vals[0]) return null
  const ms = secs * 1000
  return ms > RETRY_AFTER_SLACK_MS ? ms : null
}
/** Denial class of an arm: `throttle` (429), `auth` (401 / 403 / typed denial), else `null`. */
function denialOf(f: Fx): AppStatedLimit | null {
  if (f.isSubstantive) return null
  if (foldStatus(f.status).kind === 'throttled') return 'throttle'
  return isAuthDenied(f) ? 'auth' : null
}
/** Every response text and header value an arm's response carried (`null` = cut / pre-parsed only). */
function responseSurface(v: V, f: Fx): string | null {
  const text = v.responseText(f)
  if (text === null) return null
  return [text, ...Object.values(f.responseHeaders)].join('\n').toLowerCase()
}

/** The varied header names of `b` over `a`, or a reject code. */
function variedHeaders(a: Fx, b: Fx): readonly string[] | AppStatedLimitsRejectCode {
  const [ha, hb] = [headerMap(a), headerMap(b)]
  if (ha === null || hb === null) return 'stated_limit_request_mismatch'
  if ([...ha.keys()].some(k => !hb.has(k))) return 'stated_limit_header_removed'
  const varied = [...hb].filter(([k, val]) => ha.get(k) !== val)
  if (varied.length === 0 || varied.some(([, val]) => val === ''))
    return 'stated_limit_no_variation'
  const [isAuthA, isAuthB] = [exchangeAuthHeaderPredicate(a), exchangeAuthHeaderPredicate(b)]
  const credential = varied.some(
    ([k, val]) => isAuthA(k) || isAuthB(k) || REDACTED_PLACEHOLDER_RE.test(val),
  )
  return credential ? 'stated_limit_credential_swap' : varied.map(([k]) => k).sort()
}
/** A header that claims the client's network address (the kernel's one proxy-header table, less its URL rewrites). */
const claimsClientAddress = (name: string): boolean =>
  ALLOWED_ANON_BYPASS_HEADERS.has(name) && !URL_REWRITE_BYPASS_HEADERS.has(name)
/** An all-address `X-Forwarded-For` chain split at its last three hops, as sent (`null` unless each is plainly public). */
function splitAtPublicTail(chain: string): { readonly left: string; readonly tail: string } | null {
  const raw = chain.split(',')
  const ips = raw.map(canonicalizeIp)
  if (raw.length < FIXED_TRAILING_HOPS || ips.some(ip => ip === null)) return null
  const isPublic = (hop: string): boolean => {
    const ip = canonicalizeIp(hop)
    // An IPv4-mapped IPv6 spelling folds to IPv4, but a standard library may still call it private.
    return ip !== null && !isPrivateOrLocalIp(ip) && ip.includes(':') === hop.includes(':')
  }
  const tail = raw.slice(-FIXED_TRAILING_HOPS)
  const left = raw.slice(0, -FIXED_TRAILING_HOPS).join(',').trim()
  return tail.every(isPublic) ? { left, tail: tail.join(',') } : null
}
/** `rotated`: the `X-Forwarded-For` text that varied left of the fixed hops (`null` = every varied value is whole). */
type ProxyHeaderReading =
  | { readonly kind: 'admissible'; readonly rotated: string | null }
  | { readonly kind: 'rejected'; readonly verdict: AppStatedLimitsVerdict }
/**
 * Could a varied client-address header come from a proxy the app rightly trusts? A public socket is no trusted peer. From
 * a private or loopback one, an app that trusts private peers (or its nearest 1..3 hops) correctly reads the address we
 * wrote, so every arm must end in the same three public hops and only the text left of them may vary. A single-address
 * header has no such tail, and `Forwarded` is not read: both fail closed.
 */
function readProxyHeaders(
  egress: string | null,
  varied: readonly string[],
  bare: readonly Fx[],
  lifted: Fx,
): ProxyHeaderReading {
  const claims = varied.filter(claimsClientAddress)
  if (claims.length === 0) return { kind: 'admissible', rotated: null }
  const egressIp = canonicalizeIp(egress)
  if (egressIp === null) {
    const why = `No single host-attested egress address, so varying ${claims.join(', ')} proves nothing.`
    return { kind: 'rejected', verdict: reject('stated_limit_malformed_input', why) }
  }
  if (!isPrivateOrLocalIp(egressIp)) return { kind: 'admissible', rotated: null }
  const chainOf = (f: Fx) => splitAtPublicTail(headerMap(f)?.get(XFF_HEADER) ?? '')
  const spoof = chainOf(lifted)
  if (
    claims.every(name => name === XFF_HEADER) &&
    spoof !== null &&
    spoof.left !== '' &&
    bare.every(f => chainOf(f)?.tail === spoof.tail)
  )
    return { kind: 'admissible', rotated: spoof.left }
  const why =
    `The host connects from ${egressIp}, which the app may trust as its own proxy, so varying ${claims.join(', ')} ` +
    'proves nothing here. For a rate limit use the xff_ratelimit_bypass oracle with three fixed public trailing hops.'
  return { kind: 'rejected', verdict: reject('stated_limit_request_mismatch', why) }
}
/** `null` when `f` is a substantive, readable success that is not `denied`'s body, else the failing reject code. */
function allowedGap(v: V, f: Fx, denied: Fx): AppStatedLimitsRejectCode | null {
  if (!isSubstantiveSuccess(f)) return 'stated_limit_varied_not_allowed'
  const text = v.responseText(f)
  if (text === null || text === '') return 'stated_limit_varied_unreadable'
  return text === v.responseText(denied) ? 'stated_limit_varied_echoes_denial' : null
}
/** `null` when `b` is `a`'s request (operation, origin, path + query, body; header plane when `plane`). */
function requestGap(v: V, a: Fx, b: Fx, plane: boolean): AppStatedLimitsRejectCode | null {
  return sameBody(v, a, b) &&
    a.pathAndQuery === b.pathAndQuery &&
    bindingGap(v, a, b, plane) === null
    ? null
    : 'stated_limit_request_mismatch'
}
/** `true` when a response completed before `arm` was sent (or `arm`'s own) names one of `values` or is unreadable. */
function serverNamed(v: V, exchanges: readonly Fx[], arm: Fx, values: readonly string[]): boolean {
  const lower = values.map(val => val.toLowerCase())
  return exchanges.some(x => {
    if (x !== arm && !v.before(x, arm)) return false
    const surface = responseSurface(v, x)
    return surface === null || lower.some(val => surface.includes(val))
  })
}
/** Every transcript entry is an object and every mint a string-valued record (none ever throws in the graph builder). */
function wellFormed(input: AppStatedLimitsInput): boolean {
  const isObj = (x: unknown) => typeof x === 'object' && x !== null
  const optText = (x: unknown) => x === null || x === undefined || typeof x === 'string'
  const isMint = (c: MintedCanaryInput) =>
    isObj(c) &&
    typeof c.value === 'string' &&
    [c.tenant, c.persona, c.mintExchangeId, c.objectId].every(optText)
  return (
    isObj(input) &&
    Array.isArray(input.transcript) &&
    input.transcript.every(isObj) &&
    Array.isArray(input.mintedCanaries) &&
    input.mintedCanaries.every(isMint)
  )
}

export function evaluateAppStatedLimits(input: AppStatedLimitsInput): AppStatedLimitsVerdict {
  if (!wellFormed(input)) return reject('stated_limit_malformed_input')
  const g = buildEvidenceFactGraph({
    exchanges: input.transcript,
    mintedCanaries: input.mintedCanaries,
  })
  const v = sealFactCustodyView(g.exchanges)
  if (v === null || !g.integrity.ok) return reject('stated_limit_malformed_input')
  const byId = (id: string): Fx | undefined => g.exchanges.find(x => x.exchangeId === id)
  const [d1, a2, d3] = [input.baselineDeniedId, input.variedAllowedId, input.recheckDeniedId].map(
    byId,
  )
  const e = input.entitledControlId === null ? null : byId(input.entitledControlId)
  if (!d1 || !a2 || !d3 || e === undefined) return reject('stated_limit_arm_missing')
  const arms = e === null ? [d1, a2, d3] : [e, d1, a2, d3]
  if (new Set(arms).size !== arms.length) return reject('stated_limit_arm_missing')
  // 1. strict host causal order, nothing else inside the sandwich.
  if (arms.slice(1).some((x, i) => !v.before(arms[i]!, x)))
    return reject('stated_limit_out_of_host_order')
  if (g.exchanges.some(x => !arms.includes(x) && v.mayLieIn(x, arms[0]!, d3, arms.slice(1, -1))))
    return reject('stated_limit_activity_in_window')
  // 5. one sealed persona binding and identical wire credential atoms on every limited arm.
  const custody = [d1, a2, d3].map(custodyKey)
  if (custody.some(c => c === null)) return reject('stated_limit_credential_unbound')
  if (custody.some(c => c !== custody[0])) return reject('stated_limit_credential_swap')
  // 2. the app's own stated limit, still active on the byte-identical recheck.
  const denial = denialOf(d1)
  if (denial === null) return reject('stated_limit_baseline_not_denied')
  if (denialOf(d3) !== denial || d3.status !== d1.status)
    return reject('stated_limit_recheck_not_denied')
  const recheckGap = requestGap(v, d1, d3, true)
  if (recheckGap !== null) return reject(recheckGap)
  if (denial === 'auth') {
    if (!isBodilessReadMethod(d1.method)) return reject('stated_limit_unsafe_method_denial')
    if (e === null) return reject('stated_limit_entitled_control_missing')
    const ek = custodyKey(e)
    if (ek === null || ek === custody[0] || e.canonicalActor === d1.canonicalActor)
      return reject('stated_limit_entitled_control_same_principal')
    const entitledGap = requestGap(v, d1, e, true)
    if (entitledGap !== null) return reject(entitledGap)
    if (allowedGap(v, e, d1) !== null) return reject('stated_limit_entitled_control_denied')
  } else {
    const window = retryAfterMs(d1)
    const t = [d1, a2, d3].map(x => x.timestampMs)
    if (window === null || t.some((ms, i) => ms === null || (i > 0 && ms < t[i - 1]!)))
      return reject('stated_limit_window_unproven')
    if (t[2]! - t[0]! >= window - RETRY_AFTER_SLACK_MS) return reject('stated_limit_window_elapsed')
  }
  // 3. the varied arm: the same request plus varied headers only, a substantive untruncated success.
  const varied = variedHeaders(d1, a2)
  if (typeof varied === 'string') return reject(varied)
  // 6. never an idempotency key on a throttle, nor an address the app may rightly take from its own proxy.
  if (denial === 'throttle' && varied.some(namesIdempotency))
    return reject(
      'stated_limit_no_variation',
      'An idempotency key names a duplicate submission; it is no rate-limit bypass header.',
    )
  const proxy = readProxyHeaders(input.egressIp, varied, [d1, d3], a2)
  if (proxy.kind === 'rejected') return proxy.verdict
  const variedGap = requestGap(v, d1, a2, false)
  if (variedGap !== null) return reject(variedGap)
  const allowed = allowedGap(v, a2, d1)
  if (allowed !== null) return reject(allowed)
  // 4. value independence: every varied value is a distinct host mint first sent on the varied arm, never named back.
  // A chain that keeps its fixed hops varies only left of them, so that text is its varied value.
  const values = varied.map(k =>
    k === XFF_HEADER && proxy.rotated !== null ? proxy.rotated : headerMap(a2)!.get(k)!,
  )
  const fresh = (val: string) =>
    val.length >= MIN_FRESH_VALUE_CHARS &&
    g.mintedCanaries.some(c => c.value === val && c.mintExchangeId === a2.exchangeId) &&
    ![...g.reflectedCanaries.values()].some(hits => hits.includes(val))
  if (new Set(values).size !== values.length || !values.every(fresh))
    return reject('stated_limit_varied_value_unminted')
  if (serverNamed(v, g.exchanges, a2, values))
    return reject('stated_limit_varied_value_server_named')
  // 3b. auth leg: the lift disclosed the entitled control's exact response (never a fallback scope or own data).
  if (e !== null && v.responseText(a2) !== v.responseText(e))
    return reject('stated_limit_varied_not_entitled_content')
  return Object.freeze({
    confirmed: true,
    oracleId: ORACLE_ID,
    operationKey: d1.operationKey,
    limit: denial,
    variedHeaders: Object.freeze([...varied]),
    rejectedBy: null,
    reason: `${denial} limit on ${d1.operationKey} lifted by fresh value(s) of header(s) ${varied.join(', ')}`,
  })
}
