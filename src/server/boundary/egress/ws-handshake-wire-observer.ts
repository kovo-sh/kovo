/**
 * Passive WebSocket handshake observer (`boundary/egress`): reads the cookies Chromium itself put on one plaintext
 * RFC 6455 upgrade, and the status the server answered it with, off the bytes of a `CONNECT` tunnel through Kovo's own
 * loopback proxy, keyed by the upgrade's `Sec-WebSocket-Key` (a fresh random 128-bit nonce the browser mints and page
 * script can never set, RFC 6455 §4.1). Chromium's CDP omits the `Cookie` line of a cross-origin handshake and may close
 * a refused socket without naming its status; this wire is the host's only attested source of either.
 *
 * - Read only: a tap sees a copy of each chunk the proxy already forwards; it never modifies, delays or answers bytes.
 * - One tap per tunnel, so two concurrent sockets to one target never interleave into one header block.
 * - Only a tunnel's FIRST request is read, and only as an HTTP/1.1 `GET` carrying `Upgrade: websocket`,
 *   `Connection: upgrade` and a 16-byte base64 key. Anything else (TLS bytes, a plain request) records nothing.
 * - Fail closed: a key seen twice, a block past the byte ceiling, a malformed line or an unparsable cookie pair seals
 *   `truncated`; an empty list means a complete, well-formed upgrade block that carried no `Cookie` line.
 * - The answer is the tunnel's first final status line (interim `1xx` blocks skipped, `101` is final), joined only to
 *   the one provable key of that tunnel's own upgrade. Bytes sent before the upgrade completed, a malformed status line
 *   or a key seen twice leave it `unanswered`, never a guessed status.
 * - A redirect answer (`isRedirectStatus`) also seals its `Location`, read off that same final header block once it is complete: exactly one
 *   ASCII line is `single`, none is `absent`, and anything else (repeated, empty, non-ASCII, a malformed, unfinished or
 *   over-ceiling block) is `unproven`.
 *
 * Custody: values are HMAC'd as the block completes and its raw bytes are dropped; no plaintext value is kept or logged.
 * The records live and die with the one proxy that owns the observer.
 */
import { isRedirectStatus } from './gateway-headers.ts'

/** The cookies on one observed upgrade (values HMAC'd), or `truncated` when the block does not prove them. */
export type ObservedWsHandshakeCookies =
  | {
      readonly kind: 'lossless'
      readonly cookies: readonly { readonly name: string; readonly valueHmac: string }[]
    }
  | { readonly kind: 'truncated' }

/** The `Location` of one redirect handshake answer (`unproven`: its headers name no one target, never a guess). */
export type WsRedirectLocation =
  | { readonly kind: 'single'; readonly uri: string }
  | { readonly kind: 'absent' }
  | { readonly kind: 'unproven' }

/** The server's own answer to one observed upgrade: its final status (a redirect with its `location`), or none proven. */
export type ObservedWsHandshakeResponse =
  | { readonly kind: 'answered'; readonly status: number; readonly location?: WsRedirectLocation }
  | { readonly kind: 'unanswered' }

/** One upgrade as the wire carried it, both directions. */
export interface ObservedWsHandshake {
  readonly cookies: ObservedWsHandshakeCookies
  readonly response: ObservedWsHandshakeResponse
}

/** A read-only tap on ONE `CONNECT` tunnel: a copy of every chunk of each direction, in order. */
export interface ConnectTunnelTap {
  readonly fromClient: (chunk: Buffer) => void
  readonly fromTarget: (chunk: Buffer) => void
}

export interface WsHandshakeWireObserver {
  /** A tap for ONE tunnel (each direction goes inert once its handshake block settles). */
  openTunnel(): ConnectTunnelTap
  /** The upgrade that carried exactly this key, or `null` when no such upgrade was observed. */
  lookupByKey(secWebSocketKey: string): ObservedWsHandshake | null
}

// kovo-cap: physical:WS_HANDSHAKE_HEADER_BLOCK — header bytes buffered per tunnel direction (over-ceiling = truncated / unanswered).
export const WS_HANDSHAKE_HEADER_MAX_BYTES = 64 * 1024
// @syntactic-regex: rfc RFC 9112 §3 request-line — the GET form RFC 6455 §4.1 requires of an upgrade
export const UPGRADE_REQUEST_LINE = /^GET \S+ HTTP\/1\.1$/
// @syntactic-regex: rfc RFC 9110 §5.5 field-value — SP and visible US-ASCII only
const ASCII_FIELD_VALUE = /^[\x20-\x7e]*$/
// @syntactic-regex: rfc RFC 9112 §4 status-line — HTTP-version SP 3DIGIT, then SP reason-phrase (or a bare line end)
export const STATUS_LINE = /^HTTP\/1\.[01] ([1-5][0-9]{2})(?: .*)?$/
const LINE_END = '\r\n'
export const BLOCK_END = '\r\n\r\n'
const GET_PREFIX = 'GET '
const TRUNCATED: ObservedWsHandshakeCookies = { kind: 'truncated' }
const UNANSWERED: ObservedWsHandshakeResponse = { kind: 'unanswered' }
export const UNPROVEN_LOCATION: WsRedirectLocation = { kind: 'unproven' }

export interface HeaderBlock {
  readonly requestLine: string
  readonly fields: readonly { readonly name: string; readonly value: string }[]
  /** Every line parsed as one `name: value` field (no folding, no stray CR / LF). */
  readonly wellFormed: boolean
}

export function parseBlock(text: string): HeaderBlock {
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

export const valuesOf = (block: HeaderBlock, name: string): string[] =>
  block.fields.filter(f => f.name === name).map(f => f.value)

/** Whether a comma-separated field lists `token` (ASCII case-insensitive). */
export const listsToken = (block: HeaderBlock, name: string, token: string): boolean =>
  valuesOf(block, name).some(v => v.split(',').some(t => t.trim().toLowerCase() === token))

/** RFC 6455 §4.1: the canonical base64 of exactly 16 bytes. */
export function isWebSocketKey(value: string): boolean {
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

/** The one target a complete header set's `Location` values name; a repeated line proves none, even an equal one. */
export function redirectLocationOf(values: readonly string[]): WsRedirectLocation {
  const [only, ...extra] = values
  if (only === undefined) return { kind: 'absent' }
  const uri = only.trim()
  return extra.length === 0 && uri !== '' && ASCII_FIELD_VALUE.test(uri)
    ? { kind: 'single', uri }
    : UNPROVEN_LOCATION
}

/** One provable upgrade: its key and the record a server answer may still complete. */
interface JoinableUpgrade {
  readonly key: string
  readonly record: ObservedWsHandshake
}

/** A final answer; `settled` is false while a redirect's header block, and so its `Location`, is still incomplete. */
interface FinalAnswer {
  readonly response: ObservedWsHandshakeResponse
  readonly settled: boolean
}

/** The final answer at the head of `bytes`, `null` when they prove none, or `more` while its status is incomplete. */
function finalAnswerOf(bytes: Buffer): FinalAnswer | 'more' | null {
  let at = 0
  for (;;) {
    const lineEnd = bytes.indexOf(LINE_END, at)
    if (lineEnd < 0) return 'more'
    const line = STATUS_LINE.exec(bytes.toString('latin1', at, lineEnd))
    if (line === null) return null
    const status = Number(line[1])
    // RFC 9110 §15.2: an interim answer precedes the final one; `101` ends HTTP on the connection.
    const final = status >= 200 || status === 101
    if (final && !isRedirectStatus(status))
      return { response: { kind: 'answered', status }, settled: true }
    const blockEnd = bytes.indexOf(BLOCK_END, lineEnd)
    if (final) {
      const block = blockEnd < 0 ? null : parseBlock(bytes.toString('latin1', at, blockEnd))
      const location =
        block?.wellFormed === true
          ? redirectLocationOf(valuesOf(block, 'location'))
          : UNPROVEN_LOCATION
      return { response: { kind: 'answered', status, location }, settled: block !== null }
    }
    if (blockEnd < 0) return 'more'
    at = blockEnd + BLOCK_END.length
  }
}

/** One proxy's observer; `hmac` is the recording session's cookie-value HMAC (equal values compare equal). */
export function createWsHandshakeWireObserver(
  hmac: (value: string) => string,
): WsHandshakeWireObserver {
  const byKey = new Map<string, ObservedWsHandshake>()
  /** Records the block's upgrade; returns it when provable under a key no earlier upgrade carried, else `null`. */
  const settle = (text: string, complete: boolean): JoinableUpgrade | null => {
    const block = parseBlock(text)
    const upgrade =
      UPGRADE_REQUEST_LINE.test(block.requestLine) &&
      listsToken(block, 'upgrade', 'websocket') &&
      listsToken(block, 'connection', 'upgrade')
    // An over-ceiling prefix may have lost its upgrade lines: any key it shows is still poisoned below.
    if (complete && !upgrade) return null
    const keys = valuesOf(block, 'sec-websocket-key')
    const provable = complete && block.wellFormed && keys.length === 1
    let joinable: JoinableUpgrade | null = null
    for (const key of keys.filter(isWebSocketKey)) {
      const unique = provable && !byKey.has(key)
      const record: ObservedWsHandshake = {
        cookies: unique ? cookiesOf(block, hmac) : TRUNCATED,
        response: UNANSWERED,
      }
      byKey.set(key, record)
      if (unique) joinable = { key, record }
    }
    return joinable
  }
  /** Joins the answer to its upgrade; returns the upgrade a later reading of the same answer still completes. */
  const answer = (
    upgrade: JoinableUpgrade,
    response: ObservedWsHandshakeResponse,
  ): JoinableUpgrade => {
    const { key, record } = upgrade
    // A later upgrade that reused the key replaced the record: the answer is no longer attributable.
    if (byKey.get(key) !== record) return upgrade
    const answered: ObservedWsHandshake = { ...record, response }
    byKey.set(key, answered)
    return { key, record: answered }
  }
  return {
    openTunnel: () => {
      let pending: Buffer | null = Buffer.alloc(0)
      let answerBytes: Buffer | null = Buffer.alloc(0)
      let upgrade: JoinableUpgrade | null = null
      const fromClient = (chunk: Buffer): void => {
        if (pending === null) return
        pending = Buffer.concat([pending, chunk])
        const lead = pending.toString('latin1', 0, GET_PREFIX.length)
        if (!GET_PREFIX.startsWith(lead)) return void (pending = null)
        const end = pending.indexOf(BLOCK_END)
        const complete = end >= 0 && end + BLOCK_END.length <= WS_HANDSHAKE_HEADER_MAX_BYTES
        if (!complete && pending.byteLength <= WS_HANDSHAKE_HEADER_MAX_BYTES) return
        const text = pending.toString('latin1', 0, complete ? end : WS_HANDSHAKE_HEADER_MAX_BYTES)
        pending = null
        upgrade = settle(text, complete)
      }
      const fromTarget = (chunk: Buffer): void => {
        if (answerBytes === null) return
        // Bytes before this tunnel's own provable upgrade answer nothing.
        if (upgrade === null) return void (answerBytes = null)
        answerBytes = Buffer.concat([answerBytes, chunk])
        const read = finalAnswerOf(answerBytes.subarray(0, WS_HANDSHAKE_HEADER_MAX_BYTES))
        const open = read === 'more' || read?.settled === false
        if (!open || answerBytes.byteLength >= WS_HANDSHAKE_HEADER_MAX_BYTES) answerBytes = null
        if (read !== null && read !== 'more') upgrade = answer(upgrade, read.response)
      }
      return { fromClient, fromTarget }
    },
    lookupByKey: key => byKey.get(key) ?? null,
  }
}
