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
 */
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
