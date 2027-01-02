/**
 * Browser-stack custody leaf (pure, sync, zero I/O) shared by the `browser_csrf`, `browser_clickjacking`, `browser_sso`
 * and `browser_cswsh` oracles:
 * the host-sealed shapes the host records off the Chrome DevTools Protocol and its brokered wire, and the fail-closed
 * readers both oracles judge them through.
 *
 *   - `RecordedHeaders`: every raw header line in wire order (`lossless`), or `truncated`. Readers collect EVERY line of a
 *     name (a repeated `Set-Cookie` / `Sec-Fetch-Site` / CSP line is never folded last-wins); a truncated record never
 *     proves presence or absence.
 *   - `RecordedBody`: the raw body text plus its `Content-Type`, or `truncated` (never a canary absence witness).
 *   - Host order: every witness carries its host clock span (`hostSpan`); a chain is ordered only when EVERY link is
 *     a validated span and each link completed strictly before the next was sent (`host-order.ts`). An unstamped,
 *     malformed or overlapping link fails closed (never array or citation order).
 *   - State change (`canaryTransition`): a digest that differs proves only that something moved (a rotated token, a
 *     flash line, a heartbeat); the write is attributed by one host-minted value: created by the cross-site request that
 *     carried it, or removed by the cross-site request while every earlier readback still showed it.
 */
import {
  parseDecodedFormUrlEncodedPlane,
  parseDecodedQueryPlane,
  type DecodedParamPlaneParse,
} from '../../core/http/decoded-param-plane.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { decodeMultipartEnvelope } from '../../protocol/multipart-envelope.ts'
import { foldStatus } from '../../protocol/wire-outcome.ts'
import { collectJsonLeavesBounded } from './bounded-json-walk.ts'
import { hostSpanOf, strictlyBeforeByHostOrder, type HostOrderArm } from './host-order.ts'

/** One raw header line as the host recorded it on the wire. */
export interface HeaderLine {
  readonly name: string
  readonly value: string
}

/** Every header line of one request or response, in wire order, or a truncated record (proves nothing). */
export type RecordedHeaders =
  | { readonly kind: 'lossless'; readonly lines: readonly HeaderLine[] }
  | { readonly kind: 'truncated' }

/** A raw request or response body as recorded, or a truncated record (proves nothing). */
export type RecordedBody =
  | { readonly kind: 'lossless'; readonly mediaType: string; readonly text: string }
  | { readonly kind: 'truncated' }

/** The host clock span (ms) of one sealed witness: sent (or begun), then done. */
export interface HostSpanRecord {
  readonly sent: number
  readonly done: number
}

/** One named link of a causal chain. */
export interface ChainLink {
  readonly label: string
  readonly hostSpan: HostSpanRecord
}

/** Strict causal host order of a chain, or the first link pair it cannot order. */
export type ChainOrder = { readonly ok: true } | { readonly ok: false; readonly reason: string }

/** Host-attested `SameSite` of the session cookie (`omitted`: the login `Set-Cookie` carried none). */
export type AttestedSameSite = 'Strict' | 'Lax' | 'None' | 'omitted'

/** One cookie the browser attached to a request (its own `Cookie` line / CDP association), value as a host HMAC. */
export interface AttachedCookie {
  readonly name: string
  readonly valueHmac: string
}

/** The browser's attached-cookie list for one request, or a truncated record (proves nothing). */
export type AttachedCookies =
  | { readonly kind: 'lossless'; readonly cookies: readonly AttachedCookie[] }
  | { readonly kind: 'truncated' }

/** Host custody of one browser context and its attested session cookie. */
export interface SealedBrowserStackCustody {
  readonly sealed: boolean
  readonly browserContextId: string
  readonly authenticated: boolean
  readonly sessionCookie: {
    readonly name: string
    readonly valueHmac: string
    readonly sameSite: AttestedSameSite
  }
}

declare const WS_BRAND: unique symbol
/** Host-minted handle of one sealed WebSocket session (only the boundary recorder mints it). */
export type SealedWsHandle = string & { readonly [WS_BRAND]: 'sealed_ws_session' }

/**
 * The host's canary scan of one frame's decoded payload bytes (the plaintext never enters the kernel): `carries` /
 * `absent`, or `unreadable` (over-ceiling or undecodable payload: proves neither presence nor absence).
 */
export type CanaryHit =
  | { readonly kind: 'carries' }
  | { readonly kind: 'absent' }
  | { readonly kind: 'unreadable' }

/** One data frame Chromium put on (or took off) the socket (`Network.webSocketFrameSent` / `...Received`). */
export interface SealedWsFrame {
  readonly direction: 'sent' | 'received'
  readonly opcode: 'text' | 'binary'
  /** SHA-256 (hex) of the decoded payload bytes. */
  readonly digest: string
  readonly canary: CanaryHit
  readonly hostSpan: HostSpanRecord
}

/** Every data frame of one socket in wire order (`lossless`), or a truncated log (proves nothing). */
export type WsFrameLog =
  | { readonly kind: 'lossless'; readonly frames: readonly SealedWsFrame[] }
  | { readonly kind: 'truncated'; readonly omitted: number }

/** The `Location` a redirect handshake answer carried (`unproven`: repeated, malformed, partial or contradicted). */
export type WsRedirectLocation =
  | { readonly kind: 'single'; readonly uri: string }
  | { readonly kind: 'absent' }
  | { readonly kind: 'unproven' }

/**
 * Chromium's own handshake outcome: an RFC 6455 upgrade, a refused handshake, or a socket the browser blocked itself.
 * Only a redirect refusal carries `location`; one recorded without it proves no redirect target.
 */
export type WsHandshakeOutcome =
  | { readonly kind: 'upgraded'; readonly status: 101; readonly acceptVerified: boolean }
  | { readonly kind: 'refused'; readonly status: number; readonly location?: WsRedirectLocation }
  | { readonly kind: 'blocked_by_browser' }

/** Sealed CDP record of one browser WebSocket session (`Network.webSocket*`). */
export interface SealedWebSocketSession {
  readonly kind: 'sealed_ws_session'
  readonly handle: SealedWsHandle
  readonly browserContextId: string
  readonly initiatorOrigin: string
  readonly wsUrl: string
  readonly handshakeHeaders: RecordedHeaders
  readonly attachedCookies: AttachedCookies
  readonly handshake: WsHandshakeOutcome
  readonly handshakeSpan: HostSpanRecord
  readonly frames: WsFrameLog
}

/** A non-array object (a recorded JSON record). */
export const isRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

const isLine = (v: unknown): v is HeaderLine =>
  isRecord(v) && typeof v.name === 'string' && typeof v.value === 'string'

/** Every value of header `name` (ASCII case-insensitive), or `null` when the record is not a lossless line list. */
export function headerValues(headers: RecordedHeaders, name: string): readonly string[] | null {
  if (!isRecord(headers) || headers.kind !== 'lossless' || !Array.isArray(headers.lines))
    return null
  const want = name.toLowerCase()
  const out: string[] = []
  for (const line of headers.lines as readonly unknown[]) {
    if (!isLine(line)) return null
    if (line.name.trim().toLowerCase() === want) out.push(line.value)
  }
  return out
}

/** Exactly one line of `name` whose trimmed value is ASCII case-insensitively `expected` (fail closed otherwise). */
export function singleHeaderIs(headers: RecordedHeaders, name: string, expected: string): boolean {
  const values = headerValues(headers, name)
  return values !== null && values.length === 1 && values[0]!.trim().toLowerCase() === expected
}

/** Raw text of a lossless body, else `null`. */
export function losslessBodyText(body: RecordedBody): string | null {
  return isRecord(body) && body.kind === 'lossless' && typeof body.text === 'string'
    ? body.text
    : null
}

/** Host-order arm of a recorded span (`malformed` / `unstamped` arms never order). */
const armOf = (span: unknown): HostOrderArm =>
  isRecord(span) ? { span: hostSpanOf(span.sent, span.done) } : { span: 'unstamped' }

const spanned = (arm: HostOrderArm): boolean =>
  typeof arm.span === 'object' && arm.span !== null && 'sent' in arm.span

/**
 * Every link carries a validated host span and completed strictly before the next link was sent. A missing, malformed
 * or instant-only stamp, an overlap or an equal bound fails closed with the offending pair.
 */
export function strictHostChain(links: readonly ChainLink[]): ChainOrder {
  const arms = links.map(link => armOf(isRecord(link) ? link.hostSpan : undefined))
  for (const [i, arm] of arms.entries()) {
    if (!spanned(arm))
      return { ok: false, reason: `${links[i]?.label ?? `link ${i}`} has no valid host span` }
  }
  for (let i = 1; i < arms.length; i++) {
    // Every arm carries a validated span, so the spans alone decide (`strictlyBeforeByHostOrder`: a.done < b.sent).
    if (!strictlyBeforeByHostOrder(arms[i - 1]!, arms[i]!, () => true)) {
      return {
        ok: false,
        reason: `${links[i - 1]!.label} did not complete strictly before ${links[i]!.label} was sent`,
      }
    }
  }
  return { ok: true }
}

/** Every id is a non-empty string and no two are equal (fresh, isolated browser contexts). */
export function disjointBrowserContexts(ids: readonly unknown[]): boolean {
  const seen = new Set<string>()
  for (const id of ids) {
    if (typeof id !== 'string' || id.trim().length === 0 || seen.has(id)) return false
    seen.add(id)
  }
  return true
}

/** A host-attested count: a non-negative safe integer (anything else is unreadable and fails closed). */
export const isCount = (v: unknown): v is number =>
  typeof v === 'number' && Number.isSafeInteger(v) && v >= 0

/** Parsed absolute http(s) URL, else `null` (opaque, relative or malformed). */
export function httpUrlOf(raw: unknown): URL | null {
  if (typeof raw !== 'string') return null
  let u: URL
  try {
    u = new URL(raw)
  } catch {
    return null
  }
  return u.protocol === 'http:' || u.protocol === 'https:' ? u : null
}

/**
 * The http(s) origin a `ws:` / `wss:` URL's handshake (and cookie scope) belongs to, else `null` (malformed, opaque,
 * credential-bearing or not a WebSocket URL).
 */
export function wsHttpOrigin(wsUrl: unknown): string | null {
  if (typeof wsUrl !== 'string') return null
  let u: URL
  try {
    u = new URL(wsUrl)
  } catch {
    return null
  }
  if ((u.protocol !== 'ws:' && u.protocol !== 'wss:') || u.username !== '' || u.password !== '')
    return null
  return new URL(`${u.protocol === 'wss:' ? 'https:' : 'http:'}//${u.host}`).origin
}

/** Floor (chars) of a host-minted mutation canary: a shorter value could occur in a readback by chance. */
const MIN_MUTATION_CANARY_CHARS = 16
export const isMutationCanary = (v: unknown): v is string =>
  typeof v === 'string' && v.trim().length >= MIN_MUTATION_CANARY_CHARS

/** What one readback of the protected state shows of the host-minted mutation canary. */
export interface CanaryReadback {
  readonly status: number
  readonly canary: CanaryHit
}

/** One arm's readbacks around its cross-site request. */
export interface CanaryBracket {
  readonly before: CanaryReadback
  readonly after: CanaryReadback
}

/** A served readback that shows the canary. */
const shows = (r: CanaryReadback): boolean =>
  isRecord(r.canary) && r.canary.kind === 'carries' && foldStatus(r.status).kind === 'ok'

/** A served readback without the canary. An error or sign-in refusal lacks every value, so it proves no absence. */
const lacks = (r: CanaryReadback): boolean =>
  isRecord(r.canary) && r.canary.kind === 'absent' && foldStatus(r.status).kind === 'ok'

/** As {@link lacks}, or the object the canary names does not exist (`404` / `410`): not yet, or no longer. */
const lacksOrGone = (r: CanaryReadback): boolean =>
  lacks(r) ||
  (isRecord(r.canary) && r.canary.kind === 'absent' && foldStatus(r.status).kind === 'not_found')

/**
 * How the protected state moved on the host-minted canary: `created` (absent until the victim's request, then persisted),
 * `removed` (present until the victim's request, then gone), or `null` (neither: the state moved for another reason). The
 * identical signed-out request must leave the canary as it found it. A creation is the request's own only when the
 * request carried the canary, which the caller checks.
 */
export function canaryTransition(
  victim: CanaryBracket,
  twin: CanaryBracket,
): 'created' | 'removed' | null {
  const untouched = [twin.before, twin.after, victim.before]
  if (untouched.every(lacksOrGone) && shows(victim.after)) return 'created'
  return untouched.every(shows) && lacksOrGone(victim.after) ? 'removed' : null
}

/** One HTTP exchange of the round besides the judged cross-site request or sockets, on the host clock. */
export interface RoundRequest {
  readonly hostSpan: HostSpanRecord
}

/** Every other HTTP exchange of the round (`lossless`), or a log with requests the host clock never placed. */
export type RoundTraffic =
  | { readonly kind: 'lossless'; readonly requests: readonly RoundRequest[] }
  | { readonly kind: 'unplaced'; readonly count: number }

export type RoundTrafficIssue = {
  readonly kind: 'unplaced' | 'no_host_order' | 'interleaved'
  readonly reason: string
}

const finite = (n: unknown): n is number => typeof n === 'number' && Number.isFinite(n)

/** Every other round request as a host span, or `null` when the log is unplaced or malformed. */
function trafficSpans(log: unknown): readonly HostSpanRecord[] | null {
  if (!isRecord(log) || log.kind !== 'lossless' || !Array.isArray(log.requests)) return null
  const spans: HostSpanRecord[] = []
  for (const r of log.requests as readonly unknown[]) {
    const h = isRecord(r) && isRecord(r.hostSpan) ? r.hostSpan : null
    if (h === null || !finite(h.sent) || !finite(h.done) || h.sent > h.done) return null
    spans.push({ sent: h.sent, done: h.done })
  }
  return spans
}

/** The first issue when another round request is unplaced or overlaps an open evidence interval `(from, to)`. */
export function roundTrafficIssue(
  traffic: RoundTraffic,
  judged: string,
  intervals: readonly (readonly [label: string, from: number, to: number])[],
): RoundTrafficIssue | null {
  const spans = trafficSpans(traffic)
  if (spans === null)
    return {
      kind: 'unplaced',
      reason: `the round's other HTTP traffic is not a lossless host-ordered log (${judged} alone is unproven)`,
    }
  for (const [label, from, to] of intervals) {
    if (!finite(from) || !finite(to))
      return { kind: 'no_host_order', reason: `the ${label} carries no host order` }
    if (spans.some(h => h.sent < to && h.done > from))
      return {
        kind: 'interleaved',
        reason: `another HTTP request of the round overlaps the ${label}: ${judged} alone did not cause the effect`,
      }
  }
  return null
}

/** One named value a request carries (`name`: its parameter, part or JSON member; `''` for a path segment). */
export type RequestField = readonly [name: string, value: string]

const FORM_URLENCODED = 'application/x-www-form-urlencoded'
const MULTIPART = 'multipart/form-data'

/** A `%` that opens no `%XX` escape: WHATWG percent-decoding keeps it as a literal percent sign. */
// @syntactic-regex: rfc RFC 3986 §2.1 — a percent sign not followed by two hex digits
const BARE_PERCENT = /%(?![0-9A-Fa-f]{2})/g

/**
 * Every `name=value` pair of a query or form plane, total like a browser's and a server's decoder: a bare `%` is a literal
 * percent sign, and a name or value whose escapes are no UTF-8 keeps its raw spelling. Each side decodes on its own, so
 * neither can hide the other (`%5Fcsrf=50%` still names `_csrf`).
 */
function planeFields(
  text: string,
  parse: (raw: string) => DecodedParamPlaneParse,
): readonly RequestField[] {
  const decoded = (raw: string): string => {
    const plane = parse(raw.replace(BARE_PERCENT, '%25').replaceAll('=', '%3D'))
    return plane.kind === 'malformed_percent_encoding' ? raw : (plane.entries[0]?.[0] ?? '')
  }
  return text
    .split('&')
    .filter(segment => segment.length > 0)
    .map(segment => {
      const eq = segment.indexOf('=')
      return eq === -1
        ? ([decoded(segment), ''] as const)
        : ([decoded(segment.slice(0, eq)), decoded(segment.slice(eq + 1))] as const)
    })
}

/** Every `name=value` line of a `text/plain` form body (WHATWG plain-text form encoding). */
const plainFormFields = (text: string): RequestField[] =>
  text.split(/\r?\n/).flatMap(line => {
    const eq = line.indexOf('=')
    return eq > 0 ? [[line.slice(0, eq), line.slice(eq + 1)] as const] : []
  })

function bodyFields(mediaType: string, text: string): readonly RequestField[] | null {
  if (text.length === 0) return []
  const essence = (mediaType.split(';', 1)[0] ?? '').trim().toLowerCase()
  if (essence === FORM_URLENCODED) return planeFields(text, parseDecodedFormUrlEncodedPlane)
  if (essence === MULTIPART) {
    const env = decodeMultipartEnvelope(mediaType, text)
    return env === null ? null : env.parts.map(p => [p.name ?? '', p.rawBody] as const)
  }
  // A form can only post JSON as `text/plain`, so the body is read as JSON whatever its media type says.
  const wire = parseWireJsonText(text)
  if (wire.kind === 'invalid_or_truncated') return plainFormFields(text)
  // A repeated key is read both ways: a server may keep either copy, so a token in one is a token sent.
  const readings = wire.kind === 'unique' ? wire.value : [wire.firstWins, wire.lastWins]
  const leaves = collectJsonLeavesBounded(readings)
  return leaves.kind === 'ok'
    ? leaves.value.map(({ key, value }) => [key, String(value)] as const)
    : null
}

/** Every value a request carries in its path, query and body, or `null` when a plane cannot be read whole. */
export function requestFields(
  rawUrl: string,
  entity: RecordedBody,
): readonly RequestField[] | null {
  const url = httpUrlOf(rawUrl)
  const text = losslessBodyText(entity)
  if (url === null || text === null || entity.kind !== 'lossless') return null
  const body = bodyFields(entity.mediaType, text)
  if (body === null) return null
  const query = planeFields(url.search.slice(1), parseDecodedQueryPlane)
  const path = url.pathname.split('/').filter(s => s.length > 0)
  return [...path.map(s => ['', s] as const), ...query, ...body]
}
