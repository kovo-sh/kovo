/**
 * Passive WebSocket handshake observer (`boundary/egress`): reads the cookies Chromium itself put on one plaintext
 * RFC 6455 upgrade off the client bytes of a `CONNECT` tunnel through Kovo's own loopback proxy, keyed by the upgrade's
 * `Sec-WebSocket-Key` (a fresh random 128-bit nonce the browser mints and page script can never set, RFC 6455 §4.1).
 * Chromium's CDP omits the `Cookie` line of a cross-origin handshake; this wire is the host's only attested source.
 *
 * - Read only: a tap sees a copy of each chunk the proxy already forwards; it never modifies, delays or answers bytes.
 * - One tap per tunnel, so two concurrent sockets to one target never interleave into one header block.
 * - Only a tunnel's FIRST request is read, and only as an HTTP/1.1 `GET` carrying `Upgrade: websocket`,
 *   `Connection: upgrade` and a 16-byte base64 key. Anything else (TLS bytes, a plain request) records nothing.
 * - Fail closed: a key seen twice, a block past the byte ceiling, a malformed line or an unparsable cookie pair seals
 *   `truncated`; an empty list means a complete, well-formed upgrade block that carried no `Cookie` line.
 *
 * Custody: values are HMAC'd as the block completes and its raw bytes are dropped; no plaintext value is kept or logged.
 * The records live and die with the one proxy that owns the observer.
 */

/** The cookies on one observed upgrade (values HMAC'd), or `truncated` when the block does not prove them. */
export type ObservedWsHandshakeCookies =
  | {
      readonly kind: 'lossless'
      readonly cookies: readonly { readonly name: string; readonly valueHmac: string }[]
    }
  | { readonly kind: 'truncated' }

export interface WsHandshakeWireObserver {
  /** A tap for ONE tunnel: feed it every client-to-target chunk in order (it goes inert once the block settles). */
  openTunnel(): (chunk: Buffer) => void
  /** The cookies of the upgrade that carried exactly this key, or `null` when no such upgrade was observed. */
  lookupByKey(secWebSocketKey: string): ObservedWsHandshakeCookies | null
}

// kovo-cap: physical:WS_HANDSHAKE_HEADER_BLOCK — client header bytes buffered per tunnel (over-ceiling = truncated).
const WS_HANDSHAKE_HEADER_MAX_BYTES = 64 * 1024
// @syntactic-regex: rfc RFC 9112 §3 request-line — the GET form RFC 6455 §4.1 requires of an upgrade
const UPGRADE_REQUEST_LINE = /^GET \S+ HTTP\/1\.1$/
// @syntactic-regex: rfc RFC 9110 §5.5 field-value — SP and visible US-ASCII only
const ASCII_FIELD_VALUE = /^[\x20-\x7e]*$/
const BLOCK_END = '\r\n\r\n'
const GET_PREFIX = 'GET '
const TRUNCATED: ObservedWsHandshakeCookies = { kind: 'truncated' }

interface HeaderBlock {
  readonly requestLine: string
  readonly fields: readonly { readonly name: string; readonly value: string }[]
  /** Every line parsed as one `name: value` field (no folding, no stray CR / LF). */
  readonly wellFormed: boolean
}

function parseBlock(text: string): HeaderBlock {
  const [requestLine = '', ...lines] = text.split('\r\n')
  const fields: { name: string; value: string }[] = []
  let wellFormed = true
  for (const line of lines) {
    const colon = line.indexOf(':')
    const name = line.slice(0, Math.max(colon, 0))
    if (name === '' || /\s/.test(name) || /[\r\n]/.test(line)) wellFormed = false
    else fields.push({ name: name.toLowerCase(), value: line.slice(colon + 1).trim() })
  }
  return { requestLine, fields, wellFormed }
}

const valuesOf = (block: HeaderBlock, name: string): string[] =>
  block.fields.filter(f => f.name === name).map(f => f.value)

/** Whether a comma-separated field lists `token` (ASCII case-insensitive). */
const listsToken = (block: HeaderBlock, name: string, token: string): boolean =>
  valuesOf(block, name).some(v => v.split(',').some(t => t.trim().toLowerCase() === token))

/** RFC 6455 §4.1: the canonical base64 of exactly 16 bytes. */
function isWebSocketKey(value: string): boolean {
  const bytes = Buffer.from(value, 'base64')
  return bytes.byteLength === 16 && bytes.toString('base64') === value
}

/** Every pair of the block's `Cookie` line(s); one non-ASCII or unparsable pair fails the whole list. */
function cookiesOf(
  block: HeaderBlock,
  hmac: (value: string) => string,
): ObservedWsHandshakeCookies {
  const cookies: { name: string; valueHmac: string }[] = []
  for (const line of valuesOf(block, 'cookie')) {
    if (!ASCII_FIELD_VALUE.test(line)) return TRUNCATED
    for (const piece of line.split(';')) {
      const pair = piece.trim()
      const eq = pair.indexOf('=')
      if (eq <= 0) return TRUNCATED
      cookies.push({ name: pair.slice(0, eq).trim(), valueHmac: hmac(pair.slice(eq + 1).trim()) })
    }
  }
  return { kind: 'lossless', cookies }
}

/** One proxy's observer; `hmac` is the recording session's cookie-value HMAC (equal values compare equal). */
export function createWsHandshakeWireObserver(
  hmac: (value: string) => string,
): WsHandshakeWireObserver {
  const byKey = new Map<string, ObservedWsHandshakeCookies>()
  const settle = (text: string, complete: boolean): void => {
    const block = parseBlock(text)
    const upgrade =
      UPGRADE_REQUEST_LINE.test(block.requestLine) &&
      listsToken(block, 'upgrade', 'websocket') &&
      listsToken(block, 'connection', 'upgrade')
    // An over-ceiling prefix may have lost its upgrade lines: any key it shows is still poisoned below.
    if (complete && !upgrade) return
    const keys = valuesOf(block, 'sec-websocket-key')
    const provable = complete && block.wellFormed && keys.length === 1
    for (const key of keys.filter(isWebSocketKey))
      byKey.set(key, provable && !byKey.has(key) ? cookiesOf(block, hmac) : TRUNCATED)
  }
  return {
    openTunnel: () => {
      let pending: Buffer | null = Buffer.alloc(0)
      return chunk => {
        if (pending === null) return
        pending = Buffer.concat([pending, chunk])
        const lead = pending.toString('latin1', 0, GET_PREFIX.length)
        if (!GET_PREFIX.startsWith(lead)) return void (pending = null)
        const end = pending.indexOf(BLOCK_END)
        const complete = end >= 0 && end + BLOCK_END.length <= WS_HANDSHAKE_HEADER_MAX_BYTES
        if (!complete && pending.byteLength <= WS_HANDSHAKE_HEADER_MAX_BYTES) return
        const text = pending.toString('latin1', 0, complete ? end : WS_HANDSHAKE_HEADER_MAX_BYTES)
        pending = null
        settle(text, complete)
      }
    },
    lookupByKey: key => byKey.get(key) ?? null,
  }
}
