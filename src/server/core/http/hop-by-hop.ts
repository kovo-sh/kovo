/**
 * The one RFC 9110 §7.6.1 / RFC 9113 §8.2.2 connection-header table and its named purpose projections. Every
 * transport strip / reject decision reads exactly one projection below; a call site never unions tables of its own.
 * Lowercased wire names only; pure, zero I/O.
 */

/**
 * Transport-managed request headers (RFC 9110 §7.6.1 hop-by-hop + framing the broker recomputes per send). A captured
 * frame's values for these are never replayed verbatim. Lowercased wire names only; pure, zero I/O.
 */
type HopByHopHeader =
  | 'host'
  | 'content-length'
  | 'connection'
  | 'transfer-encoding'
  | 'keep-alive'
  | 'te'
  | 'upgrade'
  | 'accept-encoding'
const HOP_BY_HOP_HEADER_TABLE: Readonly<Record<HopByHopHeader, true>> = {
  host: true,
  'content-length': true,
  connection: true,
  'transfer-encoding': true,
  'keep-alive': true,
  te: true,
  upgrade: true,
  'accept-encoding': true,
}
export const HOP_BY_HOP_HEADERS: ReadonlySet<string> = new Set(Object.keys(HOP_BY_HOP_HEADER_TABLE))

/**
 * Connection-specific fields: RFC 9110 §7.6.1 hop-by-hop fields, the proxy credential / challenge fields that address
 * only the next hop (RFC 9110 §11.7), and the legacy `Proxy-Connection`. RFC 9113 §8.2.2 forbids all of them on
 * HTTP/2. Headers the `Connection` field nominates are equally connection-specific ({@link connectionNominated}).
 */
// @syntactic-regex: rfc RFC 9110 / RFC 9113 / RFC 6455 header-name wire grammar
export const CONNECTION_SPECIFIC: ReadonlySet<string> = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
])

/** The lowercased header names a message's `Connection` field nominates as connection-specific (RFC 9110 §7.6.1). */
export function connectionNominated(
  headers: Readonly<Record<string, string | readonly string[] | undefined>>,
): ReadonlySet<string> {
  const nominated = new Set<string>()
  for (const [name, value] of Object.entries(headers)) {
    if (name.toLowerCase() !== 'connection' || value === undefined) continue
    for (const list of typeof value === 'string' ? [value] : value) {
      for (const token of list.split(',')) {
        const lower = token.trim().toLowerCase()
        if (lower) nominated.add(lower)
      }
    }
  }
  return nominated
}

/**
 * Never emitted as an HTTP/2 regular field: every connection-specific field plus `host` (the `:authority`
 * pseudo-header carries it). Callers also drop {@link connectionNominated} names.
 */
// @syntactic-regex: rfc RFC 9110 / RFC 9113 / RFC 6455 header-name wire grammar
export const H2_FORBIDDEN: ReadonlySet<string> = new Set([...CONNECTION_SPECIFIC, 'host'])

/**
 * Whether a lowercased request field may ride HTTP/2 as a regular field: not {@link H2_FORBIDDEN}, except the one
 * connection-specific field RFC 9113 §8.2.2 admits, `te: trailers` (the sender accepts response trailer fields).
 */
export function h2RequestFieldAllowed(lowerName: string, value: string): boolean {
  if (lowerName === 'te') return value.trim().toLowerCase() === 'trailers'
  return !H2_FORBIDDEN.has(lowerName)
}

/**
 * Stripped from a recorded request before an anonymous control replays it: framing and routing the transport
 * recomputes per send, plus the next-hop proxy credential (never replayed to the origin).
 */
// @syntactic-regex: rfc RFC 9110 / RFC 9113 / RFC 6455 header-name wire grammar
export const REPLAY_REWRITTEN: ReadonlySet<string> = new Set([
  'connection',
  'content-length',
  'host',
  'proxy-authorization',
  'transfer-encoding',
])

/**
 * Owned by the WebSocket opening handshake (RFC 6455 §4.1): a caller header under one of these names never reaches
 * the upgrade request, so the transport's own key / version / subprotocol / extensions (none) / framing stand, and the next-hop proxy
 * credential never reaches the origin.
 */
// @syntactic-regex: rfc RFC 9110 / RFC 9113 / RFC 6455 header-name wire grammar
export const WS_HANDSHAKE_OWNED: ReadonlySet<string> = new Set([
  'connection',
  'host',
  'proxy-authorization',
  'sec-websocket-extensions',
  'sec-websocket-key',
  'sec-websocket-protocol',
  'sec-websocket-version',
  'upgrade',
])

/** Rejected in an operator header profile (`KOVO_UA_PROFILE`): transport-managed framing, routing and proxy custody. */
// @syntactic-regex: rfc RFC 9110 / RFC 9113 / RFC 6455 header-name wire grammar
export const PROFILE_FORBIDDEN: ReadonlySet<string> = new Set([
  'connection',
  'content-length',
  'host',
  'keep-alive',
  'proxy-authorization',
  'proxy-connection',
  'transfer-encoding',
  'upgrade',
])
