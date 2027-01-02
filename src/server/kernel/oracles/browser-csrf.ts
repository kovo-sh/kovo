/**
 * `browser_csrf` oracle (pure, sync, fail-closed; CWE-352): a real browser holding principal_b's ambient session sent
 * ONE cross-site request initiated by the host-served canary page, that request changed principal_b's protected state,
 * and the identical cross-site request from an unauthenticated context changed nothing.
 *
 * Confirms only from host-sealed browser-stack facts (`browser-stack-custody.ts`):
 *   - custody (`SealedBrowserStackCustody`): the principal_b context is sealed and host-attested authenticated; its session
 *     cookie's name, value HMAC and `SameSite` were attested from the login `Set-Cookie`;
 *   - wire (`SealedCdpWireExchange`): the sealed CDP record of the request in the principal_b context, whose initiator is the
 *     canary origin (provably cross-site to the target, `schemeful-site.ts`), carrying exactly one
 *     `Sec-Fetch-Site: cross-site` line, at most one `Origin` line equal to the canary origin, and the attested session
 *     cookie among the browser's lossless attached-cookie list (the ambient credential really rode the request);
 *   - two request shapes, nothing else:
 *       mutating (`POST` / `PUT` / `PATCH` / `DELETE`): exactly one `Origin` line equal to the canary origin and an
 *       explicit `SameSite=None` session cookie;
 *       top-level state-changing `GET`: exactly one `Sec-Fetch-Mode: navigate` and `Sec-Fetch-Dest: document` line (a
 *       `cors` / `no-cors` / iframe `GET` never confirms) and a session cookie that rides top-level navigation
 *       (`None`, `Lax` or omitted); this browser path never routes through `csrf_bypass`, so its mutating-method gate
 *       (`probe_not_mutating`) does not apply here, the causal state change below is what proves the `GET` mutates;
 *   - strict causal host order `beforeReadback < crossSiteRequest < afterReadback`, a 2xx or same-origin
 *     post/redirect/get answer (`typed-outcome.ts`; a login-sink bounce never counts; a 2xx body that reports an error
 *     proves nothing either way, the persisted canary below decides), and a lossless
 *     after-readback digest that differs from the before digest (a read-only `GET` never confirms);
 *   - attribution: a digest also moves on a rotated token, a flash line or a recently-viewed list, so the change must be one
 *     host-minted mutation canary the request carried in its URL or body (`canaryTransition`): absent before and from both
 *     twin readbacks, then persisted; or present in all three, then removed (a mutating request may name that target by
 *     another id, as long as its answer left the victim's session cookie alone). No other HTTP request of the round
 *     overlaps either readback bracket (`RoundTraffic`);
 *   - forgeable: the request carries nothing a cross-site page could not know: no anti-forgery header or field long enough
 *     to keep a secret, and no opaque value the target had issued to the victim earlier in the round;
 *   - negative control `unauthTwin`: a distinct, host-attested unauthenticated context sends the identical cross-site
 *     request (same method, URL, request entity and cross-site provenance, no session cookie attached), host-ordered
 *     wholly before the principal_b window, its before digest equal to principal_b's before digest (the same pristine
 *     pre-state), and the protected state stays unchanged. A twin the server throttled (`429`), timed out (`408`), saw
 *     closed by the client (`499`) or failed (`5xx`) proves no authority decision, so it is no control. A missing twin
 *     fails closed.
 */
import {
  ANTI_FORGERY_HEADER_NAMES,
  classifyAntiForgeryFormField,
} from '../../core/http/credential-headers.ts'
import {
  canaryTransition,
  disjointBrowserContexts,
  type AttachedCookie,
  type AttachedCookies,
  type AttestedSameSite,
  type SealedBrowserStackCustody,
  headerValues,
  httpUrlOf,
  isCount,
  isMutationCanary,
  isRecord,
  losslessBodyText,
  requestFields,
  roundTrafficIssue,
  singleHeaderIs,
  strictHostChain,
  type CanaryReadback,
  type ChainLink,
  type HostSpanRecord,
  type RecordedBody,
  type RecordedHeaders,
  type RoundTraffic,
} from '../support/browser-stack-custody.ts'
import { decodeMultipartEnvelope, type MultipartPart } from '../../protocol/multipart-envelope.ts'
import {
  bindEvidence,
  operationRequirement,
  type RecordedRequest,
} from '../support/evidence-binding.ts'
import { carriesCanaryBytes } from '../support/canary-bytes.ts'
import { compareSchemefulSite } from '../support/schemeful-site.ts'
import { exchangeIsPostRedirectGet, foldStatus, outcomeIsOk } from '../support/typed-outcome.ts'

export type { AttachedCookie, AttachedCookies, AttestedSameSite, SealedBrowserStackCustody }

/** Sealed CDP record of one browser request and its response (`Network.requestWillBeSent[ExtraInfo]`). */
export interface SealedCdpWireExchange {
  readonly sealed: boolean
  readonly browserContextId: string
  readonly initiatorOrigin: string
  readonly method: string
  readonly url: string
  readonly requestHeaders: RecordedHeaders
  readonly requestEntity: RecordedBody
  readonly attachedCookies: AttachedCookies
  readonly status: number
  readonly responseHeaders: RecordedHeaders
  readonly hostSpan: HostSpanRecord
}

/** Host readback of principal_b's protected state (digest of the lossless readback body). */
export interface CsrfStateReadback extends CanaryReadback {
  readonly lossless: boolean
  readonly stateDigest: string
  readonly hostSpan: HostSpanRecord
}

/** The identical cross-site request from a distinct context holding no credential material. */
export interface CsrfUnauthTwin {
  readonly browserContextId: string
  readonly authenticated: boolean
  readonly beforeReadback: CsrfStateReadback
  readonly crossSiteRequest: SealedCdpWireExchange
  readonly afterReadback: CsrfStateReadback
}

/** The opaque values of the request the target had issued to the victim earlier in the round, or no such scan. */
export type PriorTargetTokens =
  | { readonly kind: 'scanned'; readonly values: readonly string[] }
  | { readonly kind: 'unscanned' }

export interface BrowserCsrfInput {
  readonly targetOrigin: string
  readonly canaryOrigin: string
  readonly custody: SealedBrowserStackCustody
  readonly beforeReadback: CsrfStateReadback
  readonly crossSiteRequest: SealedCdpWireExchange
  readonly afterReadback: CsrfStateReadback
  readonly unauthTwin: CsrfUnauthTwin | null
  /** The host-minted value the request writes or removes (`null`: the round minted none). */
  readonly mutationCanary: string | null
  readonly priorTargetTokens: PriorTargetTokens
  /** Every other HTTP exchange of the round (the request's own redirect and landing page excepted). */
  readonly roundTraffic: RoundTraffic
}

export type BrowserCsrfReasonCode =
  | 'confirmed'
  | 'browser_csrf_malformed_input'
  | 'browser_csrf_custody_unsealed'
  | 'browser_csrf_canary_not_cross_site'
  | 'browser_csrf_exchange_unsealed'
  | 'browser_csrf_unsupported_method'
  | 'browser_csrf_not_cross_site_request'
  | 'browser_csrf_initiator_unbound'
  | 'browser_csrf_get_not_top_level_navigation'
  | 'browser_csrf_ambient_cookie_unattested'
  | 'browser_csrf_samesite_blocks'
  | 'browser_csrf_host_order_broken'
  | 'browser_csrf_request_refused'
  | 'browser_csrf_no_state_change'
  | 'browser_csrf_missing_unauth_twin'
  | 'browser_csrf_unauth_twin_invalid'
  | 'browser_csrf_unauth_twin_changed_state'
  | 'browser_csrf_unforgeable_request'
  | 'browser_csrf_mutation_canary_unbound'
  | 'browser_csrf_mutation_canary_not_persisted'
  | 'browser_csrf_traffic_unplaced'
  | 'browser_csrf_traffic_interleaved'

/** Type-only: the reject codes `leads/reject-codes/browser-csrf.ts` must classify (it fails `tsc` on a gap). */
export type BrowserCsrfRejectCode = Exclude<BrowserCsrfReasonCode, 'confirmed'>

export interface BrowserCsrfVerdict {
  readonly oracle: 'browser_csrf'
  readonly confirmed: boolean
  readonly reasonCode: BrowserCsrfReasonCode
  readonly reason: string
}

type Issue = readonly [BrowserCsrfReasonCode, string]
type RequestShape = 'mutating' | 'top_level_get'

const reject = (reasonCode: BrowserCsrfReasonCode, reason: string): BrowserCsrfVerdict => ({
  oracle: 'browser_csrf',
  confirmed: false,
  reasonCode,
  reason,
})

const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.trim().length > 0

const readbackOk = (r: unknown): r is CsrfStateReadback =>
  isRecord(r) && r.lossless === true && nonEmpty(r.stateDigest)

/** Request shape of an exact upper-case method token; anything else (incl. `HEAD`, `OPTIONS`) is unsupported. */
function shapeOf(method: unknown): RequestShape | null {
  if (method === 'GET') return 'top_level_get'
  return method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE'
    ? 'mutating'
    : null
}

/**
 * The target accepted the request: a 2xx, or a same-origin post/redirect/get bounce (never a login sink) read off
 * exactly one lossless `Location` line. A truncated or repeated `Location` record never accepts.
 */
function accepted(ex: SealedCdpWireExchange, targetOrigin: string): boolean {
  if (!isCount(ex.status)) return false
  if (outcomeIsOk(foldStatus(ex.status))) return true
  const location = headerValues(ex.responseHeaders, 'location')
  if (location === null || location.length !== 1) return false
  const url = httpUrlOf(ex.url)
  return (
    url !== null &&
    exchangeIsPostRedirectGet({
      status: ex.status,
      origin: targetOrigin,
      method: ex.method,
      pathAndQuery: `${url.pathname}${url.search}`,
      responseHeaders: { location: location[0]! },
    })
  )
}

/** Every attached cookie, or `null` when the list is truncated or malformed. */
function attachedList(attached: AttachedCookies): readonly AttachedCookie[] | null {
  if (!isRecord(attached) || attached.kind !== 'lossless' || !Array.isArray(attached.cookies))
    return null
  const cookies = attached.cookies as readonly unknown[]
  return cookies.every(c => isRecord(c) && nonEmpty(c.name) && typeof c.valueHmac === 'string')
    ? (cookies as readonly AttachedCookie[])
    : null
}

/** Sealed exchange in `contextId`, initiated by the canary page and sent by the browser as a cross-site request. */
function crossSiteProvenanceIssue(
  ex: SealedCdpWireExchange,
  contextId: string,
  canaryOrigin: string,
  targetOrigin: string,
): Issue | null {
  if (!isRecord(ex) || ex.sealed !== true || ex.browserContextId !== contextId) {
    return ['browser_csrf_exchange_unsealed', 'no sealed CDP record of the request in its context']
  }
  const url = httpUrlOf(ex.url)
  if (url === null || url.origin !== targetOrigin) {
    return ['browser_csrf_exchange_unsealed', 'request URL is not on the target origin']
  }
  if (!singleHeaderIs(ex.requestHeaders, 'sec-fetch-site', 'cross-site')) {
    return [
      'browser_csrf_not_cross_site_request',
      'request lacks exactly one browser-attested Sec-Fetch-Site: cross-site line',
    ]
  }
  if (ex.initiatorOrigin !== canaryOrigin) {
    return ['browser_csrf_initiator_unbound', 'request initiator is not the canary origin']
  }
  const origins = headerValues(ex.requestHeaders, 'origin')
  if (origins === null || origins.length > 1 || origins.some(o => o.trim() !== canaryOrigin)) {
    return ['browser_csrf_initiator_unbound', 'Origin line is repeated or not the canary origin']
  }
  return null
}

/** Shape-specific browser delivery: mutating needs an `Origin` line, a `GET` must be a top-level navigation. */
function deliveryIssue(shape: RequestShape, ex: SealedCdpWireExchange): Issue | null {
  if (shape === 'mutating') {
    // `crossSiteProvenanceIssue` already bound every `Origin` line to the canary; a mutation must carry one.
    return headerValues(ex.requestHeaders, 'origin')?.length === 1
      ? null
      : ['browser_csrf_initiator_unbound', 'mutating request carries no Origin line of the canary']
  }
  const navigate =
    singleHeaderIs(ex.requestHeaders, 'sec-fetch-mode', 'navigate') &&
    singleHeaderIs(ex.requestHeaders, 'sec-fetch-dest', 'document')
  return navigate
    ? null
    : [
        'browser_csrf_get_not_top_level_navigation',
        'GET lacks exactly one Sec-Fetch-Mode: navigate and Sec-Fetch-Dest: document line',
      ]
}

/** The attested session cookie rode the request and its `SameSite` admits this request shape cross-site. */
function ambientIssue(
  shape: RequestShape,
  ex: SealedCdpWireExchange,
  session: SealedBrowserStackCustody['sessionCookie'],
): Issue | null {
  const cookies = attachedList(ex.attachedCookies)
  const rode =
    cookies !== null &&
    cookies.filter(c => c.name === session.name).length === 1 &&
    cookies.some(c => c.name === session.name && c.valueHmac === session.valueHmac)
  if (!rode) {
    return [
      'browser_csrf_ambient_cookie_unattested',
      'browser attached-cookie list does not carry exactly the attested session cookie',
    ]
  }
  const admits =
    shape === 'mutating'
      ? session.sameSite === 'None'
      : session.sameSite === 'None' || session.sameSite === 'Lax' || session.sameSite === 'omitted'
  return admits
    ? null
    : [
        'browser_csrf_samesite_blocks',
        `session cookie SameSite ${String(session.sameSite)} never rides this cross-site request`,
      ]
}

/** The exchange as a host-recorded request (its lossless entity as the wire body), or `null` when unreadable. */
function recordedRequest(ex: SealedCdpWireExchange): RecordedRequest | null {
  const url = httpUrlOf(ex.url)
  const body = losslessBodyText(ex.requestEntity)
  if (url === null || body === null || ex.requestEntity.kind !== 'lossless') return null
  const mediaType = ex.requestEntity.mediaType
  return {
    origin: url.origin,
    method: ex.method,
    pathAndQuery: `${url.pathname}${url.search}`,
    requestHeaders: mediaType.length > 0 ? { 'content-type': mediaType } : null,
    requestBody: body.length > 0 ? body : undefined,
  }
}

/**
 * What makes two request entities the same one. A browser picks a fresh random boundary for every `multipart/form-data`
 * submission, so that body is its ordered parts; any other body is its exact bytes under its exact media type.
 */
export type EntityIdentity =
  | { readonly kind: 'exact_bytes'; readonly mediaType: string; readonly text: string }
  | { readonly kind: 'multipart_parts'; readonly parts: readonly MultipartPart[] }
  | { readonly kind: 'unreadable' }

const MULTIPART_FORM = 'multipart/form-data'
const UNREADABLE: EntityIdentity = { kind: 'unreadable' }

/**
 * A multipart body as its parts, only when it reads one way: the `Content-Type` is exactly the media type and its one
 * boundary, and the body is byte for byte its parts re-framed under that boundary (CRLF, no preamble, no padding, nothing
 * after the close delimiter but one CRLF), no part value spelling the delimiter. Chromium reports a posted file's name but
 * never its bytes, so a named file with no content is an unread part, not an empty file.
 */
function multipartIdentity(mediaType: string, text: string): EntityIdentity {
  const env = decodeMultipartEnvelope(mediaType, text)
  if (env === null || env.boundarySource !== 'header' || env.parts.length === 0) return UNREADABLE
  const declared = mediaType.slice(mediaType.indexOf(';') + 1).trim()
  if (declared !== `boundary=${env.boundary}` && declared !== `boundary="${env.boundary}"`)
    return UNREADABLE
  if (env.epilogue !== '' && env.epilogue !== '\r\n') return UNREADABLE
  const marker = `--${env.boundary}`
  const framed = env.parts.map(p => `${marker}\r\n${p.rawHeaders}\r\n\r\n${p.rawBody}\r\n`)
  if (text !== `${framed.join('')}${marker}--${env.epilogue}`) return UNREADABLE
  const unread = (p: MultipartPart): boolean =>
    p.name === null ||
    p.rawBody.includes(marker) ||
    (p.filename !== undefined && p.filename !== '' && p.rawBody === '')
  return env.parts.some(unread) ? UNREADABLE : { kind: 'multipart_parts', parts: env.parts }
}

function entityIdentity(entity: RecordedBody): EntityIdentity {
  const text = losslessBodyText(entity)
  if (text === null || entity.kind !== 'lossless' || typeof entity.mediaType !== 'string')
    return UNREADABLE
  const { mediaType } = entity
  const essence = (mediaType.split(';', 1)[0] ?? '').trim().toLowerCase()
  return essence === MULTIPART_FORM
    ? multipartIdentity(mediaType, text)
    : { kind: 'exact_bytes', mediaType, text }
}

const samePart = (a: MultipartPart, b: MultipartPart | undefined): boolean =>
  b !== undefined &&
  a.name === b.name &&
  a.filename === b.filename &&
  a.partContentType === b.partContentType &&
  a.rawHeaders === b.rawHeaders &&
  a.rawBody === b.rawBody

function sameEntity(x: RecordedBody, y: RecordedBody): boolean {
  const [a, b] = [entityIdentity(x), entityIdentity(y)]
  switch (a.kind) {
    case 'exact_bytes':
      return b.kind === 'exact_bytes' && a.mediaType === b.mediaType && a.text === b.text
    case 'multipart_parts':
      return (
        b.kind === 'multipart_parts' &&
        a.parts.length === b.parts.length &&
        a.parts.every((part, i) => samePart(part, b.parts[i]))
      )
    case 'unreadable':
      return false
  }
}

const chain = (
  pre: string,
  b: CsrfStateReadback,
  ex: SealedCdpWireExchange,
  a: CsrfStateReadback,
) =>
  [
    { label: `${pre}beforeReadback`, hostSpan: b.hostSpan },
    { label: `${pre}crossSiteRequest`, hostSpan: ex.hostSpan },
    { label: `${pre}afterReadback`, hostSpan: a.hostSpan },
  ] satisfies ChainLink[]

/** `4xx` that refuse nothing: the server stopped waiting for the request (`408`) or the client hung up (a proxy's `499`). */
const HTTP_REQUEST_TIMEOUT = 408
const HTTP_CLIENT_CLOSED = 499

/**
 * The server really decided the twin request. A `408`, a `429`, a `499`, a `5xx` or no readable final status leaves the
 * state unchanged for a reason unrelated to the missing session: a public endpoint that is merely slow, rate limited or
 * down reads the same way.
 */
function twinAnswered(status: unknown): boolean {
  if (!isCount(status) || status === HTTP_REQUEST_TIMEOUT || status === HTTP_CLIENT_CLOSED)
    return false
  const outcome = foldStatus(status)
  if (outcome.kind === 'ambiguous') return outcome.band === 'client'
  return outcome.kind !== 'throttled' && outcome.kind !== 'error'
}

function twinIssue(input: BrowserCsrfInput, twin: CsrfUnauthTwin): string | null {
  if (!disjointBrowserContexts([input.custody.browserContextId, twin.browserContextId]))
    return 'twin shares the victim browser context'
  if (twin.authenticated !== false) return 'twin context is not host-attested unauthenticated'
  const tx = twin.crossSiteRequest
  const prov = crossSiteProvenanceIssue(
    tx,
    twin.browserContextId,
    input.canaryOrigin,
    input.targetOrigin,
  )
  if (prov !== null) return `twin request: ${prov[1]}`
  const vx = input.crossSiteRequest
  const [twinReq, victimReq] = [recordedRequest(tx), recordedRequest(vx)]
  const identical =
    twinReq !== null &&
    victimReq !== null &&
    tx.url === vx.url &&
    twinReq.method === victimReq.method &&
    bindEvidence([operationRequirement(victimReq, twinReq)]).bound
  if (!identical || !sameEntity(tx.requestEntity, vx.requestEntity))
    return 'twin request is not the identical method, URL, decoded operation and request entity'
  const twinShape = shapeOf(tx.method)
  const delivery = twinShape === null ? null : deliveryIssue(twinShape, tx)
  if (twinShape === null || delivery !== null)
    return `twin request: ${delivery?.[1] ?? 'unsupported method'}`
  const cookies = attachedList(tx.attachedCookies)
  if (cookies === null || cookies.some(c => c.name === input.custody.sessionCookie.name))
    return 'twin request attached a session cookie (or its cookie list is truncated)'
  if (!twinAnswered(tx.status))
    return 'twin request timed out (408), was throttled (429) or aborted (499), failed (5xx) or has no final status (no refusal)'
  if (!readbackOk(twin.beforeReadback) || !readbackOk(twin.afterReadback))
    return 'twin readbacks are not lossless'
  const twinLinks = chain('twin ', twin.beforeReadback, tx, twin.afterReadback)
  const own = strictHostChain(twinLinks)
  if (!own.ok) return own.reason
  // The twin runs first, on the pristine pre-state: run after the victim, it would re-apply an already-set value and
  // read "unchanged" for a public idempotent endpoint (pre-state binding is checked once the twin shows no change).
  const victim = chain('', input.beforeReadback, vx, input.afterReadback)
  const before = strictHostChain([...twinLinks, ...victim])
  return before.ok ? null : 'twin is not host-ordered wholly before the victim readback window'
}

/** Victim-side gates up to (not including) the negative control. */
function victimIssue(input: BrowserCsrfInput): Issue | null {
  const { custody, crossSiteRequest: ex } = input
  const session = isRecord(custody) ? custody.sessionCookie : null
  if (
    !isRecord(custody) ||
    custody.sealed !== true ||
    custody.authenticated !== true ||
    !nonEmpty(custody.browserContextId) ||
    !isRecord(session) ||
    !nonEmpty(session.name) ||
    !nonEmpty(session.valueHmac)
  ) {
    return [
      'browser_csrf_custody_unsealed',
      'victim context custody is not sealed and authenticated',
    ]
  }
  const site = compareSchemefulSite(input.canaryOrigin, input.targetOrigin)
  if (site.kind !== 'cross-site') {
    const why = site.kind === 'indeterminate' ? site.reason : site.kind
    return [
      'browser_csrf_canary_not_cross_site',
      `canary origin is not provably cross-site (${why})`,
    ]
  }
  const prov = crossSiteProvenanceIssue(
    ex,
    custody.browserContextId,
    input.canaryOrigin,
    input.targetOrigin,
  )
  if (prov !== null) return prov
  const shape = shapeOf(ex.method)
  if (shape === null) {
    return ['browser_csrf_unsupported_method', 'method is neither a top-level GET nor a mutation']
  }
  const delivery = deliveryIssue(shape, ex)
  if (delivery !== null) return delivery
  const ambient = ambientIssue(shape, ex, custody.sessionCookie)
  if (ambient !== null) return ambient
  if (!readbackOk(input.beforeReadback) || !readbackOk(input.afterReadback)) {
    return ['browser_csrf_malformed_input', 'a victim readback is not lossless']
  }
  const order = strictHostChain(chain('', input.beforeReadback, ex, input.afterReadback))
  if (!order.ok) return ['browser_csrf_host_order_broken', order.reason]
  if (!accepted(ex, input.targetOrigin)) {
    return [
      'browser_csrf_request_refused',
      'cross-site request was not answered 2xx or a same-origin PRG',
    ]
  }
  if (input.afterReadback.stateDigest === input.beforeReadback.stateDigest) {
    return ['browser_csrf_no_state_change', 'protected state did not change after the request']
  }
  return null
}

/** Shortest value that can keep a secret (RFC 4226 §4 R4: a one-time code has at least 6 digits). */
const MIN_ONE_TIME_CODE_CHARS = 6
/** An anti-forgery value a cross-site page could not simply guess: a made-up `x` or a plain `12` protects nothing. */
const maybeToken = (value: string): boolean => value.trim().length >= MIN_ONE_TIME_CODE_CHARS

/** A value of the request no cross-site page could know, or `null`: every one is forgeable. */
function unforgeableIssue(input: BrowserCsrfInput): string | null {
  const ex = input.crossSiteRequest
  const header = ANTI_FORGERY_HEADER_NAMES.find(
    name => headerValues(ex.requestHeaders, name)?.some(maybeToken) ?? true,
  )
  if (header !== undefined) return `request carries the anti-forgery header ${header}`
  const fields = requestFields(ex.url, ex.requestEntity)
  if (fields === null)
    return 'request parameters cannot be read whole (a token in them is unproven)'
  const canary = input.mutationCanary
  const named = fields.find(([name, value]) => {
    const kind = classifyAntiForgeryFormField(name, value)
    // A generic `*token` field may hold the host's own mint; a framework's anti-forgery field never does.
    const minted = isMutationCanary(canary) && carriesCanaryBytes(value, canary)
    return maybeToken(value) && (kind === 'canonical' || (kind !== null && !minted))
  })
  if (named !== undefined) return `request carries the anti-forgery field ${named[0]}`
  const prior: unknown = input.priorTargetTokens
  if (!isRecord(prior) || prior.kind !== 'scanned' || !Array.isArray(prior.values))
    return 'the host did not scan the request for values the target had issued to the victim'
  const issued: readonly unknown[] = prior.values
  return fields.some(([, value]) => issued.includes(value))
    ? 'request carries an opaque value the target had issued to the victim'
    : null
}

/**
 * The answer left the victim signed in: no `Set-Cookie` line gives the session cookie another value (the host records each
 * value as its HMAC). A sign-out also takes the canary out of the victim's view, and removes nothing.
 */
function sessionKept(input: BrowserCsrfInput): boolean {
  const { name, valueHmac } = input.custody.sessionCookie
  const lines = headerValues(input.crossSiteRequest.responseHeaders, 'set-cookie')
  return (
    lines !== null &&
    lines.every(line => {
      const pair = (line.split(';', 1)[0] ?? '').trim()
      const eq = pair.indexOf('=')
      const cookie = eq === -1 ? pair : pair.slice(0, eq).trim()
      return cookie !== name || pair.slice(eq + 1).trim() === valueHmac
    })
  )
}

/** The state change is the request's own: a host-minted canary moved, and nothing else reached the target. */
function attributionIssue(input: BrowserCsrfInput, twin: CsrfUnauthTwin): Issue | null {
  const { mutationCanary: canary, crossSiteRequest: ex, beforeReadback, afterReadback } = input
  const url = httpUrlOf(ex.url)
  const body = losslessBodyText(ex.requestEntity)
  if (!isMutationCanary(canary))
    return [
      'browser_csrf_mutation_canary_unbound',
      'the round names no host-minted mutation canary: the state change is not attributable to the request',
    ]
  const carried =
    url !== null &&
    body !== null &&
    (carriesCanaryBytes(`${url.pathname}${url.search}`, canary) || carriesCanaryBytes(body, canary))
  const victim = { before: beforeReadback, after: afterReadback }
  const control = { before: twin.beforeReadback, after: twin.afterReadback }
  const moved = canaryTransition(victim, control)
  // A mutating request may name its target by another id (`DELETE /api/tokens/42`): the canary every earlier readback
  // showed is gone. A page view may only push an old entry off a list, so a `GET` must name what it removed.
  const removedById = moved === 'removed' && shapeOf(ex.method) === 'mutating' && sessionKept(input)
  if (!carried && !removedById)
    return [
      'browser_csrf_mutation_canary_unbound',
      'request carries no host-minted mutation canary in its URL or body, and is no mutating request that removed one ' +
        'from a session it left signed in: the state change is not attributable to it',
    ]
  if (moved === null)
    return [
      'browser_csrf_mutation_canary_not_persisted',
      'the protected state changed, but the mutation canary the request carried was neither created nor removed by it',
    ]
  const traffic = roundTrafficIssue(input.roundTraffic, 'the cross-site request', [
    ['victim readback bracket', beforeReadback.hostSpan.done, afterReadback.hostSpan.sent],
    ['twin readback bracket', control.before.hostSpan.done, control.after.hostSpan.sent],
  ])
  if (traffic === null) return null
  switch (traffic.kind) {
    case 'unplaced':
      return ['browser_csrf_traffic_unplaced', traffic.reason]
    case 'no_host_order':
      return ['browser_csrf_host_order_broken', traffic.reason]
    case 'interleaved':
      return ['browser_csrf_traffic_interleaved', traffic.reason]
  }
}

/** Evaluate one recorded cross-site browser request; every gate fails closed. */
export function evaluateBrowserCsrf(input: BrowserCsrfInput): BrowserCsrfVerdict {
  if (!isRecord(input) || !isRecord(input.crossSiteRequest)) {
    return reject('browser_csrf_malformed_input', 'input lacks the cross-site request record')
  }
  const target = httpUrlOf(input.targetOrigin)
  if (target === null || target.origin !== input.targetOrigin) {
    return reject(
      'browser_csrf_malformed_input',
      'target origin is not a serialised http(s) origin',
    )
  }
  const canary = httpUrlOf(input.canaryOrigin)
  if (canary === null || canary.origin !== input.canaryOrigin) {
    return reject(
      'browser_csrf_malformed_input',
      'canary origin is not a serialised http(s) origin',
    )
  }
  const victim = victimIssue(input)
  if (victim !== null) return reject(victim[0], victim[1])
  const twin = input.unauthTwin
  if (!isRecord(twin)) {
    return reject(
      'browser_csrf_missing_unauth_twin',
      'no unauthenticated cross-site negative control',
    )
  }
  const invalid = twinIssue(input, twin)
  if (invalid !== null) return reject('browser_csrf_unauth_twin_invalid', invalid)
  if (twin.afterReadback.stateDigest !== twin.beforeReadback.stateDigest) {
    return reject(
      'browser_csrf_unauth_twin_changed_state',
      'an unauthenticated cross-site request also changed the protected state (no victim authority is exercised)',
    )
  }
  if (twin.beforeReadback.stateDigest !== input.beforeReadback.stateDigest) {
    return reject(
      'browser_csrf_unauth_twin_invalid',
      "twin did not run on the victim's pristine pre-state (twin before digest differs from the victim before digest)",
    )
  }
  const unforgeable = unforgeableIssue(input)
  if (unforgeable !== null) return reject('browser_csrf_unforgeable_request', unforgeable)
  const unattributed = attributionIssue(input, twin)
  if (unattributed !== null) return reject(unattributed[0], unattributed[1])
  const shape = shapeOf(input.crossSiteRequest.method) === 'mutating' ? 'mutating' : 'top-level GET'
  return {
    oracle: 'browser_csrf',
    confirmed: true,
    reasonCode: 'confirmed',
    reason: `cross-site ${shape} rode the victim's ambient session and changed protected state`,
  }
}
