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
 *   - the anonymous redemption (host-ordered after the receipt, never on a provably other site) carries the artifact and nothing client-bound, judged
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
 *     canary hits;
 *   - `derived_credential` (`derivedDisclosureIssue`): the redemption may instead mint a session cookie or bearer token
 *     whose anonymous follow-up read discloses the canary, against the same read behind the artifact-free baseline.
 *
 * 3B `sso_login_csrf` (CWE-352): a cross-site page logs principal_b's browser into principal_a's account.
 *   - principal_a, principal_b and control browser contexts are pairwise disjoint; the principal_b callback URL is the one minted in
 *     principal_a's context, delivered to the relying party as a `Sec-Fetch-Site: cross-site` navigation;
 *   - every relying-party cookie the principal_b context held before the callback was presented by `preReadback`, which
 *     still read no principal_a canary: over a lossless log no `Set-Cookie` line landed between that readback and the
 *     callback, and the callback presents no other cookie (no login it initiated, so no state binding); the context
 *     dispatched zero inputs to the relying party;
 *   - the callback response set a session (`Set-Cookie`), and the host order `preReadback < callback < postReadback`
 *     shows the readback switching to the principal_a account (its host-minted canary absent before, present after);
 *   - the readbacks are one request: pre, post and control readback share method, URL and every non-cookie,
 *     non-volatile header line, and carry no non-cookie principal credential; the post readback's `Cookie` pairs are
 *     each minted by the callback's `Set-Cookie` lines (at least one, freshly) or already presented by the pre readback,
 *     and its request never carries the canary (echo);
 *   - negative control `invalidCallbackControl`: a fresh, isolated context delivering a tampered callback of the same
 *     endpoint, whose readback carries every non-empty cookie that tampered callback minted and no other (bar cookies its
 *     own pre readback tested under the same rule), is NOT logged
 *     into the principal_a account. A missing control fails closed.
 *
 * Out of scope: an untrusted identity provider (3C) never confirms here.
 */
import {
  parseDecodedFormUrlEncodedPlane,
  parseDecodedQueryPlane,
  type DecodedParamPlaneParse,
} from '../../core/http/decoded-param-plane.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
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
import { anonymousControlOf, is2xx } from '../support/redirect-away-target.ts'
import { compareSchemefulSite } from '../support/schemeful-site.ts'
import { isNonCredentialShapingHeader } from '../../core/http/credential-headers.ts'
import { setCookieAttributes, setCookieEntries } from '../../core/http/html-wire-codec.ts'
import { foldStatus } from '../../protocol/wire-outcome.ts'
import { collectJsonLeavesBounded } from '../support/bounded-json-walk.ts'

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

/** One `name=value` cookie pair, exactly as sent or minted. */
export type CookiePair = readonly [string, string]

/** Host-minted canary floor (chars) below which a hit could be coincidental. */
const CANARY_MIN_CHARS = 16
/** A host-minted canary or a received artifact long enough that a byte hit is never coincidental. */
const strongCanary = (v: unknown): v is string =>
  typeof v === 'string' && v.trim().length >= CANARY_MIN_CHARS
/**
 * A header the kernel vocabulary says can never carry a credential: request shaping or volatile transport, minus the
 * `x-forwarded-*` proxy family, under which an identity proxy hands the upstream the user's access token or identity.
 */
const isNeverCredentialHeader = (lower: string): boolean =>
  !lower.startsWith('x-forwarded-') &&
  (isNonCredentialShapingHeader(lower) || isVolatileTransportHeader(lower))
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

/** URL, body and every header line of a request: the whole surface an endpoint could echo. */
const requestText = (ex: SsoExchange): string =>
  [
    ex.url,
    losslessBodyText(ex.requestEntity) ?? '',
    ...(headerPairs(ex) ?? []).map(([k, v]) => `${k}: ${v}`),
  ].join('\n')

/** Every `Cookie` pair a request sends (RFC 6265 §5.4), or `null`: unreadable headers or a nameless pair. */
export function requestCookiePairs(ex: SsoExchange): Array<readonly [string, string]> | null {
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

/** How the redeemed artifact disclosed the private data: in the redemption's own answer, or one derived read later. */
export type RedemptionDisclosure =
  | { readonly kind: 'direct' }
  | {
      readonly kind: 'derived_credential'
      /** The anonymous read presenting only the credential the redemption minted. */
      readonly followUpRead: SsoExchange
      /** The identical read behind the artifact-free baseline redemption. */
      readonly baselineRead: SsoExchange
    }
type DerivedDisclosure = Extract<RedemptionDisclosure, { readonly kind: 'derived_credential' }>

type DerivedDisclosureIssue = readonly [
  (
    | 'sso_malformed_input'
    | 'sso_redemption_credentialed'
    | 'sso_redemption_unbound'
    | 'sso_redemption_no_disclosure'
    | 'sso_canary_echo'
    | 'sso_baseline_invalid'
    | 'sso_baseline_leaks_canary'
  ),
  string,
]

/** One string leaf of a JSON answer long enough to name one credential. */
interface DerivedBearer {
  /** Where the answer carries it (JSON leaf address). */
  readonly leaf: string
  readonly token: string
}

/** Every such leaf of a uniquely decoded JSON answer (`[]`: none, or an answer with more than one reading). */
function derivedBearersOf(body: RecordedBody): readonly DerivedBearer[] {
  const text = losslessBodyText(body)
  const wire = text === null ? null : parseWireJsonText(text)
  if (wire === null || wire.kind !== 'unique') return []
  const leaves = collectJsonLeavesBounded(wire.value)
  if (leaves.kind !== 'ok') return []
  return leaves.value.flatMap(({ path, value }) =>
    strongCanary(value) ? [{ leaf: path, token: value }] : [],
  )
}

type FollowUpCredential =
  /** `bearer`: the JSON leaf the one `Authorization` line presents (`null`: cookies only). */
  | { readonly kind: 'derived'; readonly bearer: DerivedBearer | null }
  | { readonly kind: 'foreign'; readonly why: string }
  | { readonly kind: 'none' }

/** The credentials of `read`, admitted only as cookies `minted` holds or a bearer `tokens` holds. */
function credentialOf(
  read: SsoExchange,
  minted: readonly CookiePair[],
  bearers: readonly DerivedBearer[],
): FollowUpCredential {
  const headers = headerPairs(read)
  const cookies = requestCookiePairs(read)
  if (headers === null || cookies === null)
    return { kind: 'foreign', why: 'request headers are not a lossless line record' }
  const stray = cookies.find(pair => !hasPair(minted, pair))
  if (stray) return { kind: 'foreign', why: `cookie ${stray[0]} was not minted by its redemption` }
  const bearer = bearers.find(b => bearerCarrierLine(headers, b.token) !== null) ?? null
  const line = bearer === null ? null : bearerCarrierLine(headers, bearer.token)
  const other = headers.find(
    ([k], i) => i !== line && k !== 'cookie' && !isNeverCredentialHeader(k),
  )
  if (other) return { kind: 'foreign', why: `request carries a foreign ${other[0]} header` }
  const url = httpUrlOf(read.url)
  if (url === null || url.username !== '' || url.password !== '')
    return { kind: 'foreign', why: 'request URL is unreadable or carries userinfo' }
  return bearer !== null || cookies.some(([, value]) => value !== '')
    ? { kind: 'derived', bearer }
    : { kind: 'none' }
}

/** A read minus its credential lines: method, URL, entity and non-volatile header lines (`null`: unreadable). */
function readIdentity(read: SsoExchange): string | null {
  const headers = headerPairs(read)
  const text = losslessBodyText(read.requestEntity)
  if (headers === null || text === null || read.requestEntity.kind !== 'lossless') return null
  const drop = (k: string): boolean =>
    k === 'cookie' || k === 'authorization' || isVolatileTransportHeader(k)
  const { mediaType } = read.requestEntity
  return JSON.stringify([read.method, read.url, mediaType, text, headerIdentity(headers, drop)])
}

/**
 * The `derived_credential` arm (`null` = every link binds).
 *
 * A callback endpoint that redeems the leaked artifact usually answers `302` + `Set-Cookie`, or `{ "access_token": … }`,
 * and serves the private data one request later. The arm credits that later read only when every link is host-recorded:
 *   - `redeem` (already bound to the artifact, credential-free) is a `2xx` / `3xx` and minted the credential
 *     `followUpRead` presents: `Cookie` pairs byte-equal to its `Set-Cookie` pairs, or the one `Authorization: Bearer`
 *     line equal to a string leaf of its uniquely decoded JSON body, at least the canary floor long;
 *   - `followUpRead` carries nothing else client-bound (closed-world header vocabulary, no userinfo, public parameters
 *     only) and its `2xx` lossless answer carries the private canary, which its request never does;
 *   - `baselineRead` is the same request behind the artifact-free baseline redemption: it presents every cookie (and any
 *     same-field token) that redemption minted and no other credential, and the server withholds the canary from it. An
 *     app that serves the data to any fresh session therefore never confirms;
 *   - strict host order `baselineRedeem < baselineRead < receipt < redeem < followUpRead` (checked by the caller).
 *
 * `publicParams` is the caller's closed-world parameter gate over
 * the follow-up read (`null` = every parameter is public). The caller has already bound `redeem` to the artifact and
 * `baselineRedeem` to `redeem`, and ordered all five witnesses.
 */
function derivedDisclosureIssue(
  arm: DerivedDisclosure,
  [redeem, baselineRedeem]: readonly [SsoExchange, SsoExchange],
  canary: string,
  rpOrigin: string,
  publicParams: (read: SsoExchange) => string | null,
): DerivedDisclosureIssue | null {
  const { followUpRead: read, baselineRead: control } = arm
  const answered = foldStatus(typeof redeem.status === 'number' ? redeem.status : null).kind
  if (answered !== 'ok' && answered !== 'redirect')
    return [
      'sso_redemption_no_disclosure',
      'redemption is not a 2xx or 3xx that minted a credential',
    ]
  if (httpUrlOf(read.url)?.origin !== rpOrigin)
    return ['sso_redemption_unbound', 'the follow-up read is not on the relying-party origin']
  const minted = mintedCookies(redeem)
  if (minted === null)
    return ['sso_malformed_input', 'the redemption Set-Cookie lines are not a lossless record']
  const cred = credentialOf(read, minted, derivedBearersOf(redeem.responseEntity))
  if (cred.kind === 'foreign') return ['sso_redemption_credentialed', `follow-up read: ${cred.why}`]
  if (cred.kind === 'none')
    return [
      'sso_redemption_unbound',
      'the follow-up read presents no cookie or JSON bearer token the redemption minted',
    ]
  const param = publicParams(read)
  if (param !== null) return ['sso_redemption_credentialed', `follow-up read: ${param}`]
  const disclosed = losslessBodyText(read.responseEntity)
  if (!is2xx(read.status) || disclosed === null || !carriesCanaryBytes(disclosed, canary))
    return [
      'sso_redemption_no_disclosure',
      'the follow-up read is not a 2xx lossless response carrying the victim canary',
    ]
  if (carriesCanaryBytes(requestText(read), canary))
    return ['sso_canary_echo', 'the follow-up read request already carries the canary']
  const identity = readIdentity(read)
  if (identity === null || readIdentity(control) !== identity)
    return [
      'sso_baseline_invalid',
      'the baseline read is not the follow-up read minus the derived credential',
    ]
  const baseMinted = mintedCookies(baselineRedeem)
  // A token the artifact-free redemption also hands out under the same JSON field (a guest token) is the baseline's own.
  const baseBearers = derivedBearersOf(baselineRedeem.responseEntity).filter(
    b => b.leaf === cred.bearer?.leaf,
  )
  const base = baseMinted === null ? null : credentialOf(control, baseMinted, baseBearers)
  const sent = requestCookiePairs(control)
  if (
    baseMinted === null ||
    base === null ||
    base.kind === 'foreign' ||
    sent === null ||
    (baseBearers.length > 0 && (base.kind !== 'derived' || base.bearer === null)) ||
    !baseMinted.every(pair => pair[1] === '' || hasPair(sent, pair))
  )
    return [
      'sso_baseline_invalid',
      'the baseline read does not present exactly the credentials the artifact-free redemption minted',
    ]
  const withheld = anonymousControlOf(control, canary, rpOrigin)
  switch (withheld) {
    case 'withheld':
      return null
    case 'leaks':
      return ['sso_baseline_leaks_canary', 'the baseline read already discloses the victim canary']
    case 'unreadable':
      return ['sso_baseline_invalid', 'the baseline read response is not lossless']
    case 'inconclusive':
      return [
        'sso_baseline_invalid',
        `baseline read status ${String(control.status)} is an inconclusive control`,
      ]
  }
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
  /** Where the private data was disclosed (an input recorded before the two-hop arm existed carries none: `direct`). */
  readonly disclosure: RedemptionDisclosure
}

/**
 * The relying-party cookies a context held before the callback, over a lossless log. A cookie is harmless only when
 * `preReadback` already presented it and still read no caller-account canary, so the log must hold no `Set-Cookie` line
 * that landed after that readback was sent: such a cookie was never tested.
 */
export type PreCallbackCookieCustody =
  | {
      readonly kind: 'lossless'
      /** Every `Cookie` pair `preReadback` presented (the kernel re-reads them off the readback itself). */
      readonly preReadbackTestedPairs: readonly CookiePair[]
      /** Relying-party `Set-Cookie` lines received between `preReadback` and the callback, the readback's own excluded. */
      readonly betweenPreAndCallbackSetCookieLines: number
    }
  | { readonly kind: 'truncated' }

/** What the control context held before its tampered callback: nothing it read back, or cookies a readback tested. */
export type ControlPreCallback =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'tested'
      readonly preReadback: SsoExchange
      readonly preCallbackSetCookies: PreCallbackCookieCustody
    }

export interface SsoLoginCsrfInput {
  readonly vulnClass: 'sso_login_csrf'
  readonly rpOrigin: string
  readonly attackerAccountCanary: string
  readonly attackerContext: { readonly browserContextId: string; readonly callbackUrl: string }
  readonly victimContext: {
    readonly browserContextId: string
    readonly preCallbackSetCookies: PreCallbackCookieCustody
    readonly rpDispatchedInputs: number
    readonly preReadback: SsoExchange
    readonly callbackNavigation: SsoExchange
    readonly postReadback: SsoExchange
  }
  readonly invalidCallbackControl: {
    readonly browserContextId: string
    readonly preCallback: ControlPreCallback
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
  | 'sso_readback_body_unread'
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
const FORM_MEDIA = 'application/x-www-form-urlencoded'
const JSON_MEDIA = 'application/json'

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
  const disclosure: RedemptionDisclosure = input.disclosure ?? { kind: 'direct' }
  const derived = disclosure.kind === 'derived_credential' ? disclosure : null
  if (disclosure.kind !== 'direct' && derived === null)
    return ['sso_malformed_input', 'unknown redemption disclosure kind']
  if (derived && !(isRecord(derived.followUpRead) && isRecord(derived.baselineRead)))
    return ['sso_malformed_input', 'the follow-up read or its baseline read is missing']
  const order = strictHostChain([
    { label: 'baselineAnonymousRead', hostSpan: baseline.hostSpan },
    ...(derived ? [{ label: 'baselineRead', hostSpan: derived.baselineRead.hostSpan }] : []),
    { label: 'callbackReceipt', hostSpan: receipt.hostSpan },
    { label: 'anonymousRedemption', hostSpan: redeem.hostSpan },
    ...(derived ? [{ label: 'followUpRead', hostSpan: derived.followUpRead.hostSpan }] : []),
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
  const direct = is2xx(redeem.status) && disclosed !== null && carriesCanaryBytes(disclosed, canary)
  if (derived === null && !direct) {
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
  // The receiver (or any third site) could answer with a canary it already holds. The receiver is provably cross-site to
  // the relying party, so a host that is not (the app's own API subdomain) is never the receiver. No canonical site: closed.
  if (
    redeemUrl === null ||
    redeemUrl.hostname.endsWith('.') ||
    compareSchemefulSite(redeemUrl.origin, input.rpOrigin).kind === 'cross-site'
  )
    return ['sso_redemption_unbound', 'redemption is on another site than the relying party']
  const sameEndpoint =
    baseUrl !== null &&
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
  switch (anonymousControlOf(baseline, canary, input.rpOrigin)) {
    case 'withheld':
      break
    case 'leaks':
      return [
        'sso_baseline_leaks_canary',
        'the anonymous baseline (its body or redirect) already discloses the victim canary',
      ]
    case 'unreadable':
      return ['sso_baseline_invalid', 'baseline response is not lossless']
    case 'inconclusive':
      return [
        'sso_baseline_invalid',
        `anonymous baseline status ${String(baseline.status)} is an inconclusive control`,
      ]
  }
  if (derived === null) return 'confirmed'
  const publicOnly = (read: SsoExchange): string | null => {
    const params = requestParams(read)
    if (params === null) return 'request is not a lossless URL + form or flat JSON body'
    const extra = params.find(([k]) => !PUBLIC_REDEMPTION_PARAMS.has(k))
    return extra ? `request carries the non-public parameter ${extra[0]}` : null
  }
  return (
    derivedDisclosureIssue(derived, [redeem, baseline], canary, input.rpOrigin, publicOnly) ??
    'confirmed'
  )
}

const readbackText = (ex: SsoExchange): string | null =>
  isRecord(ex) ? losslessBodyText(ex.responseEntity) : null

/** Readback request identity: method, URL and non-cookie, non-volatile header lines; `null` when unreadable or credentialed. */
function readbackIdentity(ex: SsoExchange): string | null {
  const headers = headerPairs(ex)
  if (headers === null || typeof ex.method !== 'string' || typeof ex.url !== 'string') return null
  if (headers.some(([k]) => k !== 'cookie' && isCredentialHeader(k))) return null
  const ident = headerIdentity(headers, k => k === 'cookie' || isVolatileTransportHeader(k))
  return JSON.stringify([ex.method, ex.url, ident])
}

/**
 * Every relying-party cookie the context held at the callback was already presented by `preReadback`: none arrived
 * between the two, and the callback itself presents no other (a path-scoped sign-in state cookie the readback never
 * sends would be a login this context initiated). A log recorded before this custody existed counted every
 * `Set-Cookie` line since the context opened (`rpSetCookieLines`); only its zero still proves the same.
 */
function preCallbackIssue(
  custody:
    | PreCallbackCookieCustody
    | { readonly kind: 'lossless'; readonly rpSetCookieLines: number },
  preReadback: SsoExchange,
  callback: SsoExchange,
): Issue | null {
  const malformed: Issue = [
    'sso_malformed_input',
    'pre-callback relying-party Set-Cookie log is not lossless',
  ]
  if (!isRecord(custody) || custody.kind !== 'lossless' || !isRecord(preReadback)) return malformed
  const lines =
    'rpSetCookieLines' in custody
      ? custody.rpSetCookieLines
      : custody.betweenPreAndCallbackSetCookieLines
  if (!isCount(lines)) return malformed
  if (lines !== 0)
    return [
      'sso_pre_callback_set_cookie',
      'the context received a relying-party cookie before the callback that its pre readback never presented',
    ]
  const [tested, presented] = [requestCookiePairs(preReadback), requestCookiePairs(callback)]
  if (tested === null || presented === null) return malformed
  if (!('rpSetCookieLines' in custody)) {
    const pairs: unknown = custody.preReadbackTestedPairs
    if (!Array.isArray(pairs) || JSON.stringify(pairs) !== JSON.stringify(tested)) return malformed
  }
  return presented.every(pair => hasPair(tested, pair))
    ? null
    : [
        'sso_pre_callback_set_cookie',
        'the callback presented a relying-party cookie the pre readback never presented',
      ]
}

/** The cookies the control's own pre readback tested (`null`: that readback proves nothing about them). */
function controlTestedPairs(
  pre: ControlPreCallback,
  callback: SsoExchange,
  readback: string,
  canary: string,
): readonly CookiePair[] | null {
  switch (pre.kind) {
    case 'none':
      return []
    case 'tested': {
      if (preCallbackIssue(pre.preCallbackSetCookies, pre.preReadback, callback) !== null)
        return null
      const text = readbackText(pre.preReadback)
      if (text === null || carriesCanaryBytes(text, canary)) return null
      return readbackIdentity(pre.preReadback) === readback
        ? requestCookiePairs(pre.preReadback)
        : null
    }
    default:
      return null
  }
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
  const pre = preCallbackIssue(victim.preCallbackSetCookies, victim.preReadback, callback)
  if (pre !== null) return pre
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
  if (before === null || after === null) {
    return [
      'sso_readback_body_unread',
      before === null && after === null
        ? 'victim pre and post readback response bodies are unread or truncated'
        : before === null
          ? 'victim pre readback response body is unread or truncated'
          : 'victim post readback response body is unread or truncated',
    ]
  }
  const swapped =
    setCookies !== null &&
    setCookies.length > 0 &&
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
  const tested = requestCookiePairs(victim.preReadback)
  if (
    minted === null ||
    sent === null ||
    tested === null ||
    !sent.every(pair => hasPair(minted, pair) || hasPair(tested, pair)) ||
    !sent.some(pair => pair[1] !== '' && hasPair(minted, pair) && !hasPair(tested, pair))
  ) {
    return [
      'sso_readback_unbound',
      'post readback cookies are not all callback-minted or presented by the pre readback, one freshly minted',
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
  const ctlPre: ControlPreCallback = control.preCallback ?? { kind: 'none' }
  const ctlTested = controlTestedPairs(ctlPre, control.callbackNavigation, readback, canary)
  const ctlOrder = strictHostChain([
    ...(ctlPre.kind === 'tested'
      ? [{ label: 'control preReadback', hostSpan: ctlPre.preReadback?.hostSpan }]
      : []),
    { label: 'control callbackNavigation', hostSpan: control.callbackNavigation?.hostSpan },
    { label: 'control postReadback', hostSpan: control.postReadback?.hostSpan },
  ])
  const ctlAfter = readbackText(control.postReadback)
  const ctlMinted = mintedCookies(control.callbackNavigation)
  const ctlSent = requestCookiePairs(control.postReadback)
  const ctlCarriesMinted =
    ctlMinted !== null &&
    ctlSent !== null &&
    ctlTested !== null &&
    ctlMinted.every(pair => pair[1] === '' || hasPair(ctlSent, pair)) &&
    // An older cookie under a minted name could shadow the session the tampered callback opened.
    ctlSent.every(
      pair =>
        hasPair(ctlMinted, pair) ||
        (hasPair(ctlTested, pair) && !ctlMinted.some(([name]) => name === pair[0])),
    )
  if (tampered && ctlOrder.ok && ctlAfter === null) {
    return [
      'sso_readback_body_unread',
      'control post readback response body is unread or truncated',
    ]
  }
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
