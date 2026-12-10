/**
 * Transport-managed request headers (RFC 9110 §7.6.1 hop-by-hop + framing the broker recomputes per send). A captured
 * frame's values for these are never replayed verbatim. Lowercased wire names only; pure, zero I/O.
 */
export const HOP_BY_HOP_HEADERS: ReadonlySet<string> = new Set([
  'host',
  'content-length',
  'connection',
  'transfer-encoding',
  'keep-alive',
  'te',
  'upgrade',
  'accept-encoding',
])
