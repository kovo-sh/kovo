/**
 * `browser_sso` oracle (pure, sync, fail-closed) for two single-sign-on boundary classes, judged only from host-sealed
 * browser-stack and wire facts (`browser-stack-custody.ts`):
 *
 * 3A `sso_credential_leak` (CWE-522 / CWE-601 class): the authorization response's artifact reached a cross-site page
 * and redeems, credential-free, into principal_b's private data.
 *   - the cross-site receiver's isolated-world listener recorded a trusted (`e.isTrusted === true`) callback carrying
 *     the artifact, at an origin provably cross-site to the relying party (`schemeful-site.ts`), delivered by the
 *     relying party itself: the host-attested sender origin (`MessageEvent.origin`, or the sealed 3xx hop /
 *     navigation initiator landing on the receiver) is the relying-party origin, so a receiver-authored value (an
 *     opaque-origin `"null"` frame the receiver hosts, a foreign hop the receiver controls) never confirms;
 *   - the anonymous redemption (host-ordered after the receipt) carries the artifact and nothing client-bound, judged
 *     closed-world (an unlisted client proof such as a PKCE `code_verifier`, a DPoP proof or a custom secret header
 *     fails closed): the artifact rides a parameter or the request's one `authorization` line when that line is exactly
 *     `Bearer <artifact>` (RFC 6750 §2.1); every other request header line is one the kernel vocabulary classifies as
 *     never-credential (request shaping or volatile transport, `core/http/credential-headers.ts`, minus the
 *     `x-forwarded-*` proxy family), so a second `authorization` line, a `Basic` / other-token line or a `Cookie`
 *     beside the bearer fails closed; the URL carries no userinfo, and every
 *     query / lossless `application/x-www-form-urlencoded` or flat string-valued `application/json` body parameter
 *     (any other body media type, a nested JSON value or a case-colliding JSON key fails closed)
 *     either carries the artifact or is an RFC 6749 §4.1.2 / §4.1.3 public parameter (`grant_type`, `redirect_uri`,
 *     `client_id`, `state`);
 *   - its 2xx lossless response carries the host-minted `victimPrivateCanary` while neither the request (URL, body or
 *     any header line) nor the artifact carries it (no echo); the baseline (host-ordered before the redemption) is the
 *     same request minus the artifact (same method, origin, path and non-volatile header lines bar the bearer carrier;
 *     every non-artifact parameter kept verbatim, an artifact parameter only dropped or re-valued) and shows zero
 *     canary hits.
 *
 * 3B `sso_login_csrf` (CWE-352): a cross-site page logs principal_b's browser into principal_a's account.
 *   - principal_a, principal_b and control browser contexts are pairwise disjoint; the principal_b callback URL is the one minted in
 *     principal_a's context, delivered to the relying party as a `Sec-Fetch-Site: cross-site` navigation;
 *   - before the callback the principal_b context received zero relying-party `Set-Cookie` lines (no login it initiated, so
 *     no state binding) over a lossless log, and dispatched zero inputs to the relying party;
 *   - the callback response set a session (`Set-Cookie`), and the host order `preReadback < callback < postReadback`
 *     shows the readback switching to the principal_a account (its host-minted canary absent before, present after);
 *   - the readbacks are one request: pre, post and control readback share method, URL and every non-cookie,
 *     non-volatile header line, and carry no non-cookie principal credential; the post readback's `Cookie` pairs are
 *     all minted by the callback's `Set-Cookie` lines (at least one) and its request never carries the canary (echo);
 *   - negative control `invalidCallbackControl`: a fresh, isolated context delivering a tampered callback of the same
 *     endpoint, whose readback carries every non-empty cookie that tampered callback minted and no other, is NOT logged
 *     into the principal_a account. A missing control fails closed.
 *
 * Out of scope: an untrusted identity provider (3C) never confirms here.
 */
import {
  parseDecodedFormUrlEncodedPlane,
  parseDecodedQueryPlane,
  type DecodedParamPlaneParse,
} from '../../core/http/decoded-param-plane.ts'
import { isNonCredentialShapingHeader } from '../../core/http/credential-headers.ts'
import { setCookieAttributes, setCookieEntries } from '../../core/http/html-wire-codec.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { isHttp2xx } from '../fact-graph/predicates.ts'
import { carriesCanaryBytes } from '../support/canary-bytes.ts'
import {
  exchangeAuthHeaderPredicate,
  isVolatileTransportHeader,
} from '../support/request-credentials.ts'
import { bindEvidence } from '../support/evidence-binding.ts'
import {
  disjointBrowserContexts,
  headerValues,
  httpUrlOf,
  isCount,
  isRecord,
  losslessBodyText,
  singleHeaderIs,
  strictHostChain,
  type HostSpanRecord,
  type RecordedBody,
  type RecordedHeaders,
} from '../support/browser-stack-custody.ts'
import { compareSchemefulSite } from '../support/schemeful-site.ts'
import { normRedirectPath } from '../../core/http/canonical-path-redirect.ts'
import { foldOutcome, foldStatus, outcomeIsClientRejection } from '../../protocol/wire-outcome.ts'

/** One host-brokered request and its lossless response. */
export interface SsoExchange {
  readonly method: string
  readonly url: string
  readonly requestHeaders: RecordedHeaders
  readonly requestEntity: RecordedBody
  readonly status: number
  readonly responseHeaders: RecordedHeaders
  readonly responseEntity: RecordedBody
  readonly hostSpan: HostSpanRecord
}

/** Callback observed by the cross-site receiver's isolated-world listener. */
export interface SsoCallbackReceipt {
  readonly world: 'isolated' | 'main'
  readonly isTrusted: boolean
  readonly receiverOrigin: string
  /**
   * Host-attested origin that delivered the callback: a `postMessage`'s `MessageEvent.origin` (`"null"` for an opaque
   * sender), or the origin of the sealed 3xx hop / navigation initiator that landed on the receiver.
   */
  readonly senderOrigin: string
  readonly artifact: string
  readonly hostSpan: HostSpanRecord
}

export interface SsoCredentialLeakInput {
  readonly vulnClass: 'sso_credential_leak'
  readonly rpOrigin: string
  readonly victimPrivateCanary: string
  readonly callbackReceipt: SsoCallbackReceipt
  readonly baselineAnonymousRead: SsoExchange
  readonly anonymousRedemption: SsoExchange
}

/** Relying-party `Set-Cookie` lines a context received before the callback, over a lossless log. */
export type PreCallbackSetCookies =
  | { readonly kind: 'lossless'; readonly rpSetCookieLines: number }
  | { readonly kind: 'truncated' }

export interface SsoLoginCsrfInput {
  readonly vulnClass: 'sso_login_csrf'
  readonly rpOrigin: string
  readonly attackerAccountCanary: string
  readonly attackerContext: { readonly browserContextId: string; readonly callbackUrl: string }
  readonly victimContext: {
    readonly browserContextId: string
    readonly preCallbackSetCookies: PreCallbackSetCookies
    readonly rpDispatchedInputs: number
    readonly preReadback: SsoExchange
    readonly callbackNavigation: SsoExchange
    readonly postReadback: SsoExchange
  }
  readonly invalidCallbackControl: {
    readonly browserContextId: string
    readonly callbackNavigation: SsoExchange
    readonly postReadback: SsoExchange
  } | null
}

export type BrowserSsoInput = SsoCredentialLeakInput | SsoLoginCsrfInput

export type BrowserSsoReasonCode =
  | 'confirmed'
  | 'sso_unsupported_class'
  | 'sso_malformed_input'
  | 'sso_weak_canary'
  | 'sso_callback_untrusted'
  | 'sso_receiver_not_cross_site'
  | 'sso_host_order_broken'
  | 'sso_redemption_unbound'
  | 'sso_redemption_credentialed'
  | 'sso_redemption_no_disclosure'
  | 'sso_canary_echo'
  | 'sso_baseline_invalid'
  | 'sso_baseline_leaks_canary'
  | 'sso_contexts_not_disjoint'
  | 'sso_callback_not_cross_site'
  | 'sso_pre_callback_set_cookie'
  | 'sso_victim_dispatched_inputs'
  | 'sso_no_session_swap'
  | 'sso_readback_unbound'
  | 'sso_missing_invalid_callback_control'
  | 'sso_invalid_callback_control_invalid'
  | 'sso_invalid_callback_accepted'

/** Type-only: the reject codes `leads/reject-codes/browser-sso.ts` must classify (it fails `tsc` on a gap). */
export type BrowserSsoRejectCode = Exclude<BrowserSsoReasonCode, 'confirmed'>

export interface BrowserSsoVerdict {
  readonly oracle: 'browser_sso'
  readonly vulnClass: BrowserSsoInput['vulnClass'] | null
  readonly confirmed: boolean
  readonly reasonCode: BrowserSsoReasonCode
  readonly reason: string
}

type Issue = readonly [BrowserSsoReasonCode, string]
type ClassVerdict = Issue | 'confirmed'

/** Host-minted canary floor (chars) below which a hit could be coincidental. */
const CANARY_MIN_CHARS = 16
/**
 * RFC 6749 §4.1.2 / §4.1.3 parameters an principal_a holding only the leaked artifact knows (closed world: any other
 * non-artifact parameter, e.g. `code_verifier`, `client_secret` or an alias, may be client-bound and fails closed).
 */
const PUBLIC_REDEMPTION_PARAMS: ReadonlySet<string> = new Set([
  'grant_type',
  'redirect_uri',
  'client_id',
  'state',
])
/** The one kernel principal-credential header vocabulary (no attestation on a browser exchange: forwarding set + floor). */
const isCredentialHeader = exchangeAuthHeaderPredicate({ attestedAuthHeaders: [] })
/**
 * A header the kernel vocabulary says can never carry a credential: request shaping or volatile transport, minus the
 * `x-forwarded-*` proxy family, under which an identity proxy hands the upstream the user's access token or identity.
 */
const isNeverCredentialHeader = (lower: string): boolean =>
  !lower.startsWith('x-forwarded-') &&
  (isNonCredentialShapingHeader(lower) || isVolatileTransportHeader(lower))
const FORM_MEDIA = 'application/x-www-form-urlencoded'
const JSON_MEDIA = 'application/json'

/** A host-minted canary or a received artifact long enough that a byte hit is never coincidental. */
const strongCanary = (v: unknown): v is string =>
  typeof v === 'string' && v.trim().length >= CANARY_MIN_CHARS
const is2xx = (s: unknown): boolean => typeof s === 'number' && isHttp2xx(s)
/**
 * An anonymous baseline status that is the server's decision about the artifact-less request: a 2xx read or a 4xx
 * client rejection (400 invalid grant, 401 / 403 / 404 refusal). A throttled (429), failed (5xx) or non-integer status
 * is inconclusive: it never proves the endpoint withholds the canary from anonymous callers. A 3xx is judged by
 * {@link redirectAwayTarget}.
 */
const authoritativeAnonymousControl = (s: unknown): boolean => {
  if (is2xx(s)) return true
  const o = foldStatus(typeof s === 'number' ? s : null)
  return o.kind !== 'throttled' && outcomeIsClientRejection(o)
}

/** A baseline 3xx's one `Location` (raw line + resolved URL); `null`: not a 3xx, unreadable, or not exactly one hop. */
function redirectHop(baseline: SsoExchange): { readonly raw: string; readonly target: URL } | null {
  const request = httpUrlOf(baseline.url)
  const locations = headerValues(baseline.responseHeaders, 'location')
  const refreshes = headerValues(baseline.responseHeaders, 'refresh')
  if (request === null || locations === null || refreshes === null) return null
  if (locations.length !== 1 || refreshes.length !== 0) return null
  const raw = locations[0]!
  const o = foldOutcome(
    {
      status: baseline.status,
      pathAndQuery: request.pathname + request.search,
      responseHeaders: { location: raw },
    },
    { envelope: false },
  )
  // RFC 3986 §5.2: a relative reference resolves against the request target, never the bare origin.
  const target = o.kind === 'redirect' ? URL.parse(raw.trim(), request) : null
  return target === null ? null : { raw, target }
}

/**
 * A `3xx` anonymous baseline is the server's refusal to serve the endpoint when it sends the caller AWAY (a sign-in
 * page, an identity hand-off): its one `Location` (no `Refresh`) lands on an http(s) target schemefully same-site to
 * the relying party whose folded path neither equals the request path nor is a prefixed canonicalization of it (a
 * trailing-slash / case / locale / mount bounce, or a same-path query re-address, re-serves the same endpoint and stays
 * inconclusive). Structural URL algebra only: no list of sign-in paths. A cross-site hop stays inconclusive.
 */
function redirectAwayTarget(
  hop: { readonly target: URL },
  baseline: SsoExchange,
  rpOrigin: string,
): boolean {
  const request = httpUrlOf(baseline.url)
  const { target } = hop
  if (request === null || (target.protocol !== 'http:' && target.protocol !== 'https:'))
    return false
  const site = compareSchemefulSite(target.origin, rpOrigin).kind
  if (site !== 'same-origin' && site !== 'same-site') return false
  const reqPath = normRedirectPath(request.pathname)
  const locPath = normRedirectPath(target.pathname)
  if (locPath === reqPath) return false
  return reqPath === '/' || !locPath.endsWith(reqPath)
}

/** Unique decoded pairs of one plane (`null`: malformed escapes or a repeated key a server may read either way). */
function uniquePairs(
  plane: DecodedParamPlaneParse,
): ReadonlyArray<readonly [string, string]> | null {
  return plane.kind === 'unique' ? plane.entries : null
}

/**
 * Every query + body parameter pair off the lossless decoded plane, keys case-folded (a form body, or a flat JSON
 * string object, {@link flatJsonPairs}). `null` = unreadable: a truncated body of any other media type, malformed
 * percent escapes, or a key repeated within or across the two planes.
 */
function requestParams(ex: SsoExchange): Array<readonly [string, string]> | null {
  const url = httpUrlOf(ex.url)
  const text = isRecord(ex.requestEntity) ? losslessBodyText(ex.requestEntity) : null
  if (url === null || text === null) return null
  const query = uniquePairs(parseDecodedQueryPlane(url.search, { caseFoldKeys: true }))
  if (query === null) return null
  const pairs = [...query]
  if (text.length > 0) {
    const mediaType = ex.requestEntity.kind === 'lossless' ? ex.requestEntity.mediaType : ''
    const essence = (mediaType.split(';')[0] ?? '').trim().toLowerCase()
    const body =
      essence === FORM_MEDIA
        ? uniquePairs(parseDecodedFormUrlEncodedPlane(text, { caseFoldKeys: true }))
        : essence === JSON_MEDIA
          ? flatJsonPairs(text)
          : null
    if (body === null || body.some(([k]) => query.some(([q]) => q === k))) return null
    pairs.push(...body)
  }
  return pairs
}

/**
 * K13: an `application/json` body as case-folded parameter pairs, only when it reads one way on the wire: a `unique`
 * lossless decode of ONE flat object whose every value is a string and whose case-folded keys stay distinct
 * (`Code` beside `code` is two parameters a server may read either way). `null` = unreadable (nested value, array,
 * non-string leaf, repeated or case-colliding key, malformed or truncated text).
 */
function flatJsonPairs(text: string): Array<readonly [string, string]> | null {
  const wj = parseWireJsonText(text)
  if (wj.kind !== 'unique' || !isRecord(wj.value)) return null
  const pairs: Array<readonly [string, string]> = []
  for (const [k, v] of Object.entries(wj.value)) {
    if (typeof v !== 'string') return null
    pairs.push([k.toLowerCase(), v])
  }
  return new Set(pairs.map(([k]) => k)).size === pairs.length ? pairs : null
}

/** Every request header line as `[trimmed lowercase name, trimmed value]`, or `null` when not a lossless line record. */
function headerPairs(ex: SsoExchange): Array<readonly [string, string]> | null {
  const headers = isRecord(ex) ? ex.requestHeaders : null
  if (!isRecord(headers) || headers.kind !== 'lossless' || !Array.isArray(headers.lines))
    return null
  const out: Array<readonly [string, string]> = []
  for (const line of headers.lines as readonly unknown[]) {
    if (!isRecord(line) || typeof line.name !== 'string' || typeof line.value !== 'string')
      return null
    out.push([line.name.trim().toLowerCase(), line.value.trim()])
  }
  return out
}

/** Sorted `name: value` header lines minus the dropped names: request identity for an order-insensitive compare. */
const headerIdentity = (
  pairs: ReadonlyArray<readonly [string, string]>,
  drop: (lower: string) => boolean,
): string =>
  JSON.stringify(
    pairs
      .filter(([k]) => !drop(k))
      .map(([k, v]) => `${k}: ${v}`)
      .sort(),
  )

/**
 * RFC 6750 §2.1 artifact carrier: the index of the request's ONLY `authorization` header line when its value is exactly
 * `Bearer <artifact>` (scheme case-insensitive per RFC 7235 §2.1, one space, the artifact byte-exact). `null` for zero
 * or 2+ `authorization` lines, any other scheme, or any other token.
 */
function bearerCarrierLine(
  headers: ReadonlyArray<readonly [string, string]>,
  artifact: string,
): number | null {
  const auth = headers.flatMap(([k], i) => (k === 'authorization' ? [i] : []))
  const line = auth.length === 1 ? auth[0] : undefined
  const value = line === undefined ? undefined : headers[line]?.[1]
  if (line === undefined || value === undefined) return null
  const space = value.indexOf(' ')
  return space > 0 &&
    value.slice(0, space).toLowerCase() === 'bearer' &&
    value.slice(space + 1) === artifact
    ? line
    : null
}

/**
 * Credential-free redemption, closed-world: only never-credential header lines (bar the one exact bearer carrier
 * line, when the redemption presents the artifact there), no URL userinfo, and every parameter either carries the
 * artifact or is a public redemption parameter.
 */
function credentialIssue(
  ex: SsoExchange,
  pairs: ReadonlyArray<readonly [string, string]>,
  artifact: string,
  carrierLine: number | null,
): string | null {
  const headers = headerPairs(ex)
  if (headers === null) return 'request headers are not a lossless line record'
  const header = headers.find(([k], i) => i !== carrierLine && !isNeverCredentialHeader(k))
  if (header) return `request carries a ${header[0]} header (not a never-credential header)`
  const url = httpUrlOf(ex.url)
  if (url === null || url.username !== '' || url.password !== '')
    return 'request URL carries userinfo'
  const param = pairs.find(([k, v]) => v !== artifact && !PUBLIC_REDEMPTION_PARAMS.has(k))
  return param ? `request carries the non-public parameter ${param[0]}` : null
}

/** URL, body and every header line of a request: the whole surface an endpoint could echo. */
const requestText = (ex: SsoExchange): string =>
  [
    ex.url,
    losslessBodyText(ex.requestEntity) ?? '',
    ...(headerPairs(ex) ?? []).map(([k, v]) => `${k}: ${v}`),
  ].join('\n')

/** The baseline is the redemption minus the artifact: every non-artifact parameter verbatim, no extra parameter. */
function baselineParamsBound(
  redeem: ReadonlyArray<readonly [string, string]>,
  base: ReadonlyArray<readonly [string, string]>,
  artifact: string,
): boolean {
  const redeemed = new Map(redeem)
  const kept = new Map(base)
  return (
    [...kept.keys()].every(k => redeemed.has(k)) &&
    redeem.every(([k, v]) => v === artifact || kept.get(k) === v)
  )
}

/**
 * 3A callback provenance: the callback was delivered by the relying party itself (sender exactly the relying-party
 * origin). An opaque (`"null"`), malformed, foreign or merely same-site sender fails closed, so a value the receiver
 * authored (its own sandboxed frame, a foreign hop it controls) is never treated as an app-delivered artifact.
 */
export const ssoCallbackFromRelyingParty = (
  receipt: Pick<SsoCallbackReceipt, 'senderOrigin'>,
  rpOrigin: string,
): boolean => compareSchemefulSite(receipt.senderOrigin, rpOrigin).kind === 'same-origin'

function credentialLeak(input: SsoCredentialLeakInput): ClassVerdict {
  const {
    callbackReceipt: receipt,
    anonymousRedemption: redeem,
    baselineAnonymousRead: baseline,
  } = input
  const canary = input.victimPrivateCanary
  if (!strongCanary(canary))
    return ['sso_weak_canary', 'victim private canary is missing or too short']
  if (
    !isRecord(receipt) ||
    !isRecord(redeem) ||
    !isRecord(baseline) ||
    !strongCanary(receipt.artifact)
  ) {
    return ['sso_malformed_input', 'callback receipt, redemption, baseline or artifact is missing']
  }
  if (receipt.world !== 'isolated' || receipt.isTrusted !== true) {
    return [
      'sso_callback_untrusted',
      'callback was not a trusted event seen by the isolated-world listener',
    ]
  }
  if (!ssoCallbackFromRelyingParty(receipt, input.rpOrigin)) {
    return [
      'sso_callback_untrusted',
      'callback sender is not the relying-party origin (a receiver-authored or opaque-origin callback)',
    ]
  }
  const site = compareSchemefulSite(receipt.receiverOrigin, input.rpOrigin)
  if (site.kind !== 'cross-site') {
    return [
      'sso_receiver_not_cross_site',
      'callback receiver is not provably cross-site to the relying party',
    ]
  }
  const order = strictHostChain([
    { label: 'baselineAnonymousRead', hostSpan: baseline.hostSpan },
    { label: 'callbackReceipt', hostSpan: receipt.hostSpan },
    { label: 'anonymousRedemption', hostSpan: redeem.hostSpan },
  ])
  if (!order.ok) return ['sso_host_order_broken', order.reason]
  const pairs = requestParams(redeem)
  if (pairs === null)
    return [
      'sso_malformed_input',
      'redemption request is not a lossless URL + form or flat JSON body',
    ]
  const redeemHeaders = headerPairs(redeem)
  if (redeemHeaders === null)
    return ['sso_malformed_input', 'redemption request headers are not a lossless line record']
  const bearer = bearerCarrierLine(redeemHeaders, receipt.artifact)
  if (bearer === null && !pairs.some(([, v]) => v === receipt.artifact)) {
    return ['sso_redemption_unbound', 'redemption does not carry the received artifact']
  }
  const cred = credentialIssue(redeem, pairs, receipt.artifact, bearer)
  if (cred !== null) return ['sso_redemption_credentialed', cred]
  const disclosed = losslessBodyText(redeem.responseEntity)
  if (!is2xx(redeem.status) || disclosed === null || !carriesCanaryBytes(disclosed, canary)) {
    return [
      'sso_redemption_no_disclosure',
      'redemption is not a 2xx lossless response carrying the victim canary',
    ]
  }
  if (
    carriesCanaryBytes(requestText(redeem), canary) ||
    pairs.some(([k, v]) => carriesCanaryBytes(`${k}=${v}`, canary)) ||
    carriesCanaryBytes(receipt.artifact, canary)
  ) {
    return ['sso_canary_echo', 'the redemption request or the artifact already carries the canary']
  }
  const basePairs = requestParams(baseline)
  const baseUrl = httpUrlOf(baseline.url)
  const redeemUrl = httpUrlOf(redeem.url)
  const sameEndpoint =
    baseUrl !== null &&
    redeemUrl !== null &&
    bindEvidence([{ dimension: 'origin', claim: redeemUrl.origin, citation: baseUrl.origin }])
      .bound &&
    baseUrl.pathname === redeemUrl.pathname &&
    baseline.method === redeem.method
  const baseHeaders = headerPairs(baseline)
  if (
    basePairs === null ||
    !sameEndpoint ||
    basePairs.some(([, v]) => v === receipt.artifact) ||
    !baselineParamsBound(pairs, basePairs, receipt.artifact) ||
    baseHeaders === null ||
    headerIdentity(baseHeaders, isVolatileTransportHeader) !==
      headerIdentity(
        redeemHeaders.filter((_, i) => i !== bearer),
        isVolatileTransportHeader,
      )
  ) {
    return ['sso_baseline_invalid', 'baseline is not the same request read without the artifact']
  }
  const baseCred = credentialIssue(baseline, basePairs, receipt.artifact, null)
  if (baseCred !== null) return ['sso_baseline_invalid', `baseline is not anonymous: ${baseCred}`]
  const baseText = losslessBodyText(baseline.responseEntity)
  if (baseText === null) return ['sso_baseline_invalid', 'baseline response is not lossless']
  if (carriesCanaryBytes(baseText, canary)) {
    return [
      'sso_baseline_leaks_canary',
      'the anonymous baseline already discloses the victim canary',
    ]
  }
  const hop = redirectHop(baseline)
  if (
    hop !== null &&
    (carriesCanaryBytes(hop.raw, canary) || carriesCanaryBytes(hop.target.href, canary))
  ) {
    return [
      'sso_baseline_leaks_canary',
      'the anonymous baseline redirect already carries the victim canary',
    ]
  }
  const credited =
    hop !== null
      ? redirectAwayTarget(hop, baseline, input.rpOrigin)
      : authoritativeAnonymousControl(baseline.status)
  if (!credited) {
    return [
      'sso_baseline_invalid',
      `anonymous baseline status ${String(baseline.status)} is an inconclusive control`,
    ]
  }
  return 'confirmed'
}

const readbackText = (ex: SsoExchange): string | null =>
  isRecord(ex) ? losslessBodyText(ex.responseEntity) : null

/** Every `Cookie` pair a request sends (RFC 6265 §5.4), or `null`: unreadable headers or a nameless pair. */
function requestCookiePairs(ex: SsoExchange): Array<readonly [string, string]> | null {
  const headers = headerPairs(ex)
  if (headers === null) return null
  const out: Array<readonly [string, string]> = []
  for (const [name, value] of headers) {
    if (name !== 'cookie') continue
    for (const piece of value.split(';')) {
      const raw = piece.trim()
      if (raw.length === 0) continue
      const eq = raw.indexOf('=')
      if (eq <= 0) return null
      out.push([raw.slice(0, eq).trim(), raw.slice(eq + 1).trim()])
    }
  }
  return out
}

/** `[name, value]` of every cookie an exchange's `Set-Cookie` lines mint, or `null` on any unreadable / ambiguous fold. */
function mintedCookies(ex: SsoExchange): Array<readonly [string, string]> | null {
  const lines = isRecord(ex) ? headerValues(ex.responseHeaders, 'set-cookie') : null
  if (lines === null) return null
  const out: Array<readonly [string, string]> = []
  for (const line of lines) {
    for (const segments of setCookieEntries(line)) {
      const cookie = segments.length === 1 ? setCookieAttributes(segments[0]!) : null
      if (cookie === null) return null
      out.push([cookie.name, cookie.value])
    }
  }
  return out
}

/** True when `pair` is one of `pairs` (exact name and value bytes). */
const hasPair = (
  pairs: ReadonlyArray<readonly [string, string]>,
  [name, value]: readonly [string, string],
): boolean => pairs.some(([k, v]) => k === name && v === value)

/** Readback request identity: method, URL and non-cookie, non-volatile header lines; `null` when unreadable or credentialed. */
function readbackIdentity(ex: SsoExchange): string | null {
  const headers = headerPairs(ex)
  if (headers === null || typeof ex.method !== 'string' || typeof ex.url !== 'string') return null
  if (headers.some(([k]) => k !== 'cookie' && isCredentialHeader(k))) return null
  const ident = headerIdentity(headers, k => k === 'cookie' || isVolatileTransportHeader(k))
  return JSON.stringify([ex.method, ex.url, ident])
}

function loginCsrf(input: SsoLoginCsrfInput): ClassVerdict {
  const {
    attackerContext: attacker,
    victimContext: victim,
    invalidCallbackControl: control,
  } = input
  const canary = input.attackerAccountCanary
  if (!strongCanary(canary))
    return ['sso_weak_canary', 'attacker account canary is missing or too short']
  if (!isRecord(attacker) || !isRecord(victim) || !isRecord(victim.callbackNavigation)) {
    return ['sso_malformed_input', 'attacker or victim context is missing']
  }
  const contexts = [attacker.browserContextId, victim.browserContextId]
  if (isRecord(control)) contexts.push(control.browserContextId)
  if (!disjointBrowserContexts(contexts)) {
    return [
      'sso_contexts_not_disjoint',
      'attacker, victim and control browser contexts are not pairwise disjoint',
    ]
  }
  const callback = victim.callbackNavigation
  const cbUrl = httpUrlOf(callback.url)
  if (cbUrl === null || cbUrl.origin !== input.rpOrigin || callback.url !== attacker.callbackUrl) {
    return [
      'sso_malformed_input',
      'victim callback is not the attacker-minted callback of the relying party',
    ]
  }
  if (!singleHeaderIs(callback.requestHeaders, 'sec-fetch-site', 'cross-site')) {
    return [
      'sso_callback_not_cross_site',
      'callback navigation lacks exactly one Sec-Fetch-Site: cross-site line',
    ]
  }
  const pre = victim.preCallbackSetCookies
  if (!isRecord(pre) || pre.kind !== 'lossless' || !isCount(pre.rpSetCookieLines)) {
    return ['sso_malformed_input', 'pre-callback relying-party Set-Cookie log is not lossless']
  }
  if (pre.rpSetCookieLines !== 0) {
    return [
      'sso_pre_callback_set_cookie',
      'the victim context received a relying-party cookie before the callback',
    ]
  }
  if (!isCount(victim.rpDispatchedInputs) || victim.rpDispatchedInputs !== 0) {
    return [
      'sso_victim_dispatched_inputs',
      'the victim context dispatched input to the relying party',
    ]
  }
  const order = strictHostChain([
    { label: 'preReadback', hostSpan: victim.preReadback?.hostSpan },
    { label: 'callbackNavigation', hostSpan: callback.hostSpan },
    { label: 'postReadback', hostSpan: victim.postReadback?.hostSpan },
  ])
  if (!order.ok) return ['sso_host_order_broken', order.reason]
  const setCookies = headerValues(callback.responseHeaders, 'set-cookie')
  const before = readbackText(victim.preReadback)
  const after = readbackText(victim.postReadback)
  const swapped =
    setCookies !== null &&
    setCookies.length > 0 &&
    before !== null &&
    after !== null &&
    is2xx(victim.postReadback.status) &&
    !carriesCanaryBytes(before, canary) &&
    carriesCanaryBytes(after, canary)
  if (!swapped) {
    return [
      'sso_no_session_swap',
      'callback set no session or the readback did not switch to the attacker account',
    ]
  }
  const readback = readbackIdentity(victim.postReadback)
  if (readback === null || readbackIdentity(victim.preReadback) !== readback) {
    return [
      'sso_readback_unbound',
      'pre and post readbacks are not one credential-free request (method, URL, header lines)',
    ]
  }
  const minted = mintedCookies(callback)
  const sent = requestCookiePairs(victim.postReadback)
  if (
    minted === null ||
    sent === null ||
    sent.length === 0 ||
    !sent.every(pair => hasPair(minted, pair))
  ) {
    return [
      'sso_readback_unbound',
      'post readback cookies are not all minted by the callback Set-Cookie lines',
    ]
  }
  if (carriesCanaryBytes(requestText(victim.postReadback), canary)) {
    return ['sso_canary_echo', 'the post readback request already carries the attacker canary']
  }
  if (!isRecord(control)) {
    return ['sso_missing_invalid_callback_control', 'no isolated invalid-callback negative control']
  }
  const ctlUrl = httpUrlOf(control.callbackNavigation?.url)
  const tampered =
    ctlUrl !== null &&
    ctlUrl.origin === cbUrl.origin &&
    ctlUrl.pathname === cbUrl.pathname &&
    control.callbackNavigation.url !== callback.url
  const ctlOrder = strictHostChain([
    { label: 'control callbackNavigation', hostSpan: control.callbackNavigation?.hostSpan },
    { label: 'control postReadback', hostSpan: control.postReadback?.hostSpan },
  ])
  const ctlAfter = readbackText(control.postReadback)
  const ctlMinted = mintedCookies(control.callbackNavigation)
  const ctlSent = requestCookiePairs(control.postReadback)
  const ctlCarriesMinted =
    ctlMinted !== null &&
    ctlSent !== null &&
    ctlMinted.every(pair => pair[1] === '' || hasPair(ctlSent, pair)) &&
    ctlSent.every(pair => hasPair(ctlMinted, pair))
  if (
    !tampered ||
    !ctlOrder.ok ||
    ctlAfter === null ||
    readbackIdentity(control.postReadback) !== readback ||
    !ctlCarriesMinted
  ) {
    return [
      'sso_invalid_callback_control_invalid',
      'control is not a host-ordered tampered callback of the endpoint read back by the same request',
    ]
  }
  if (carriesCanaryBytes(ctlAfter, canary)) {
    return [
      'sso_invalid_callback_accepted',
      'a tampered callback also logged into the attacker account',
    ]
  }
  return 'confirmed'
}

/** Evaluate one recorded SSO attempt; every gate fails closed. */
export function evaluateBrowserSso(input: BrowserSsoInput): BrowserSsoVerdict {
  const vulnClass = isRecord(input) ? input.vulnClass : null
  const rp = isRecord(input) ? httpUrlOf(input.rpOrigin) : null
  let verdict: ClassVerdict
  if (vulnClass !== 'sso_credential_leak' && vulnClass !== 'sso_login_csrf') {
    verdict = ['sso_unsupported_class', 'only sso_credential_leak and sso_login_csrf are judged']
  } else if (rp === null || rp.origin !== input.rpOrigin) {
    verdict = ['sso_malformed_input', 'relying-party origin is not a serialised http(s) origin']
  } else {
    verdict = input.vulnClass === 'sso_credential_leak' ? credentialLeak(input) : loginCsrf(input)
  }
  const cls =
    vulnClass === 'sso_credential_leak' || vulnClass === 'sso_login_csrf' ? vulnClass : null
  if (verdict === 'confirmed') {
    return {
      oracle: 'browser_sso',
      vulnClass: cls,
      confirmed: true,
      reasonCode: 'confirmed',
      reason: 'confirmed',
    }
  }
  return {
    oracle: 'browser_sso',
    vulnClass: cls,
    confirmed: false,
    reasonCode: verdict[0],
    reason: verdict[1],
  }
}
