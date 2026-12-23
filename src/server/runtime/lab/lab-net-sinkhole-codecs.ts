/**
 * Pure wire codecs for the `kovo-net-sinkhole` sidecar (`lab-net-sinkhole-sidecar.ts`): RFC 1035 DNS query decode +
 * sinkhole answer encode, the TLS ClientHello `server_name` extension (RFC 8446 §4.1.2 / RFC 6066 §3), the HTTP/1.x
 * request head (RFC 9112 §3 request line + `Host`), and RFC 5321 SMTP command lines. Every decoder reads strictly
 * from protocol framing (header bits, label lengths, record / extension length prefixes, CRLF lines): zero regexes,
 * zero keyword lists, zero I/O.
 */
import type { LabBridgeIpv4 } from './sandbox-rule-dns.ts'

// ===========================================================================
// RFC 1035 DNS
// ===========================================================================

const DNS_HEADER_BYTES = 12
const DNS_FLAG_QR = 0x8000
const DNS_FLAG_AA = 0x0400
const DNS_FLAG_RD = 0x0100
// kovo-cap: physical:RFC1035_LABEL_OCTETS — RFC 1035 §2.3.4 label limit (larger octets are pointers).
const DNS_MAX_LABEL_OCTETS = 63
// kovo-cap: physical:RFC1035_NAME_OCTETS — RFC 1035 §2.3.4 maximum encoded domain-name length.
const DNS_MAX_NAME_OCTETS = 255
const DNS_TYPE_A = 1
const DNS_CLASS_IN = 1
const DNS_RCODE_FORMERR = 1
const DNS_RCODE_NOTIMP = 4

/** One standard query with exactly one question. */
export interface DnsQuery {
  readonly id: number
  readonly flags: number
  readonly qname: string
  readonly qtype: number
  readonly qclass: number
  /** The raw question section (echoed verbatim in the answer). */
  readonly question: Buffer
}

export type DnsQueryDecode =
  | { readonly kind: 'query'; readonly query: DnsQuery }
  | {
      readonly kind: 'refused'
      readonly id: number | null
      readonly rcode: number
      readonly detail: string
    }

/** Decode a client DNS query (QR=0, OPCODE=QUERY, QDCOUNT=1, uncompressed QNAME). */
export function decodeDnsQuery(msg: Buffer): DnsQueryDecode {
  if (msg.length < DNS_HEADER_BYTES)
    return {
      kind: 'refused',
      id: null,
      rcode: DNS_RCODE_FORMERR,
      detail: `message of ${msg.length} bytes`,
    }
  const id = msg.readUInt16BE(0)
  const flags = msg.readUInt16BE(2)
  const refused = (rcode: number, detail: string): DnsQueryDecode => ({
    kind: 'refused',
    id,
    rcode,
    detail,
  })
  if (flags & DNS_FLAG_QR) return refused(DNS_RCODE_FORMERR, 'QR bit set on a query')
  const opcode = (flags >> 11) & 0xf
  if (opcode !== 0) return refused(DNS_RCODE_NOTIMP, `opcode ${opcode}`)
  const qdcount = msg.readUInt16BE(4)
  if (qdcount !== 1) return refused(DNS_RCODE_FORMERR, `QDCOUNT ${qdcount}`)
  const labels: string[] = []
  let offset = DNS_HEADER_BYTES
  let nameOctets = 0
  for (;;) {
    if (offset >= msg.length) return refused(DNS_RCODE_FORMERR, 'QNAME runs past the message')
    const len = msg.readUInt8(offset)
    nameOctets += len + 1
    if (len === 0) break
    if (len > DNS_MAX_LABEL_OCTETS)
      return refused(DNS_RCODE_FORMERR, `label length octet 0x${len.toString(16)}`)
    if (offset + 1 + len > msg.length)
      return refused(DNS_RCODE_FORMERR, 'label runs past the message')
    labels.push(msg.toString('latin1', offset + 1, offset + 1 + len))
    offset += 1 + len
  }
  if (nameOctets > DNS_MAX_NAME_OCTETS)
    return refused(DNS_RCODE_FORMERR, `QNAME of ${nameOctets} octets`)
  offset += 1
  if (offset + 4 > msg.length)
    return refused(DNS_RCODE_FORMERR, 'question truncated before QTYPE/QCLASS')
  const query: DnsQuery = {
    id,
    flags,
    qname: labels.join('.'),
    qtype: msg.readUInt16BE(offset),
    qclass: msg.readUInt16BE(offset + 2),
    question: msg.subarray(DNS_HEADER_BYTES, offset + 4),
  }
  return { kind: 'query', query }
}

/** How the sinkhole answered a query. */
export type DnsSinkholeAnswer = 'sinkhole_a' | 'nodata'

/**
 * Authoritative answer pointing every `IN A` question at the sinkhole's own lab-bridge address (TTL 0, so each later
 * lookup is observed again); every other type (AAAA, TXT, ...) gets NOERROR / NODATA so clients fall back to A.
 */
export function encodeDnsSinkholeResponse(
  query: DnsQuery,
  sinkholeIp: LabBridgeIpv4,
): { readonly bytes: Buffer; readonly answer: DnsSinkholeAnswer } {
  const answerA = query.qtype === DNS_TYPE_A && query.qclass === DNS_CLASS_IN
  const header = Buffer.alloc(DNS_HEADER_BYTES)
  header.writeUInt16BE(query.id, 0)
  header.writeUInt16BE(DNS_FLAG_QR | DNS_FLAG_AA | (query.flags & DNS_FLAG_RD), 2)
  header.writeUInt16BE(1, 4)
  header.writeUInt16BE(answerA ? 1 : 0, 6)
  if (!answerA) return { bytes: Buffer.concat([header, query.question]), answer: 'nodata' }
  const rr = Buffer.alloc(16)
  rr.writeUInt16BE(0xc000 | DNS_HEADER_BYTES, 0)
  rr.writeUInt16BE(DNS_TYPE_A, 2)
  rr.writeUInt16BE(DNS_CLASS_IN, 4)
  rr.writeUInt32BE(0, 6)
  rr.writeUInt16BE(4, 10)
  sinkholeIp.split('.').forEach((octet, i) => rr.writeUInt8(Number(octet), 12 + i))
  return { bytes: Buffer.concat([header, query.question, rr]), answer: 'sinkhole_a' }
}

/** Error reply (FORMERR / NOTIMP) echoing the query id; `null` when the header itself was unreadable. */
export function encodeDnsErrorResponse(id: number | null, rcode: number): Buffer | null {
  if (id === null) return null
  const header = Buffer.alloc(DNS_HEADER_BYTES)
  header.writeUInt16BE(id, 0)
  header.writeUInt16BE(DNS_FLAG_QR | rcode, 2)
  return header
}

// ===========================================================================
// TLS ClientHello SNI
// ===========================================================================

const TLS_HANDSHAKE_RECORD = 0x16
const TLS_CLIENT_HELLO = 0x01
const TLS_EXT_SERVER_NAME = 0x0000
const TLS_SNI_HOST_NAME = 0x00
// kovo-cap: physical:RFC8446_RECORD_FRAGMENT — RFC 8446 §5.1 TLSPlaintext.length MUST NOT exceed 2^14 bytes.
const TLS_MAX_PLAINTEXT_FRAGMENT_BYTES = 2 ** 14

export type TlsClientHelloParse =
  | { readonly kind: 'incomplete' }
  | { readonly kind: 'client_hello'; readonly sni: string | null }
  | { readonly kind: 'malformed'; readonly detail: string }

/** Whether a client's first byte opens a TLS handshake record. */
export function opensTlsHandshake(firstByte: number): boolean {
  return firstByte === TLS_HANDSHAKE_RECORD
}

/**
 * Read the ClientHello (reassembled across handshake records) and its `host_name` server name, if any. RFC 8446 §5.1
 * record rules fail closed: a zero-length handshake fragment (which would let a peer grow the buffer forever without
 * advancing the hello) or a fragment over 2^14 bytes is `malformed`. The caller bounds how long it waits for the rest.
 */
export function parseTlsClientHelloSni(buf: Buffer): TlsClientHelloParse {
  const fragments: Buffer[] = []
  let have = 0
  let need = -1
  let offset = 0
  while (need < 0 || have < need) {
    if (buf.length < offset + 5) return { kind: 'incomplete' }
    if (buf[offset] !== TLS_HANDSHAKE_RECORD)
      return { kind: 'malformed', detail: `record type ${buf[offset]}` }
    const len = buf.readUInt16BE(offset + 3)
    if (len === 0) return { kind: 'malformed', detail: 'zero-length handshake fragment' }
    if (len > TLS_MAX_PLAINTEXT_FRAGMENT_BYTES)
      return { kind: 'malformed', detail: `handshake fragment of ${len} bytes` }
    if (buf.length < offset + 5 + len) return { kind: 'incomplete' }
    fragments.push(buf.subarray(offset + 5, offset + 5 + len))
    have += len
    offset += 5 + len
    if (need < 0 && have >= 4) {
      const head = Buffer.concat(fragments)
      if (head[0] !== TLS_CLIENT_HELLO)
        return { kind: 'malformed', detail: `handshake type ${head[0]}` }
      need = 4 + head.readUIntBE(1, 3)
    }
  }
  const hello = Buffer.concat(fragments).subarray(4, need)
  try {
    return { kind: 'client_hello', sni: readServerName(hello) }
  } catch (err) {
    return { kind: 'malformed', detail: err instanceof Error ? err.message : String(err) }
  }
}

function readServerName(hello: Buffer): string | null {
  let o = 2 + 32
  const take = (n: number): number => {
    if (o + n > hello.length) throw new Error('ClientHello field runs past its length')
    const at = o
    o += n
    return at
  }
  take(hello.readUInt8(take(1)))
  take(hello.readUInt16BE(take(2)))
  take(hello.readUInt8(take(1)))
  if (o === hello.length) return null
  const extLen = hello.readUInt16BE(take(2))
  const extStart = take(extLen)
  const end = extStart + extLen
  o = extStart
  while (o < end) {
    const type = hello.readUInt16BE(take(2))
    const len = hello.readUInt16BE(take(2))
    const body = take(len)
    if (type !== TLS_EXT_SERVER_NAME) continue
    let p = body + 2
    while (p + 3 <= body + len) {
      const nameType = hello.readUInt8(p)
      const nameLen = hello.readUInt16BE(p + 1)
      if (p + 3 + nameLen > body + len) throw new Error('server_name entry runs past its extension')
      if (nameType === TLS_SNI_HOST_NAME) return hello.toString('latin1', p + 3, p + 3 + nameLen)
      p += 3 + nameLen
    }
    return null
  }
  return null
}

// ===========================================================================
// HTTP/1.x request head
// ===========================================================================

export type HttpRequestHeadParse =
  | { readonly kind: 'incomplete' }
  | {
      readonly kind: 'request'
      readonly method: string
      readonly target: string
      readonly host: string | null
    }
  | { readonly kind: 'not_http' }

/** RFC 9110 §5.6.2 `tchar`. */
function isTchar(code: number): boolean {
  if (code >= 0x30 && code <= 0x39) return true
  if ((code | 0x20) >= 0x61 && (code | 0x20) <= 0x7a) return true
  return "!#$%&'*+-.^_`|~".includes(String.fromCharCode(code))
}

function requestLine(line: string): { method: string; target: string } | null {
  const [method = '', target = '', version = '', ...extra] = line.split(' ')
  if (extra.length > 0 || method === '' || target === '') return null
  for (let i = 0; i < method.length; i += 1) if (!isTchar(method.charCodeAt(i))) return null
  return version.startsWith('HTTP/1.') && version.length === 8 ? { method, target } : null
}

/** Parse the request line + `Host` header once the head (`CRLF CRLF`) is complete; `maxHeadBytes` bounds waiting. */
export function parseHttpRequestHead(buf: Buffer, maxHeadBytes: number): HttpRequestHeadParse {
  const firstCrlf = buf.indexOf('\r\n')
  if (firstCrlf < 0)
    return buf.length > maxHeadBytes ? { kind: 'not_http' } : { kind: 'incomplete' }
  const line = requestLine(buf.toString('latin1', 0, firstCrlf))
  if (line === null) return { kind: 'not_http' }
  const headEnd = buf.indexOf('\r\n\r\n')
  if (headEnd < 0) return buf.length > maxHeadBytes ? { kind: 'not_http' } : { kind: 'incomplete' }
  let host: string | null = null
  for (const field of buf.toString('latin1', firstCrlf + 2, headEnd).split('\r\n')) {
    const colon = field.indexOf(':')
    if (colon > 0 && field.slice(0, colon).toLowerCase() === 'host')
      host = field.slice(colon + 1).trim()
  }
  return { kind: 'request', ...line, host }
}

// ===========================================================================
// RFC 5321 SMTP command lines
// ===========================================================================

// kovo-cap: physical:RFC5321_COMMAND_LINE_OCTETS — RFC 5321 §4.5.3.1.4 command line limit (incl. CRLF).
export const SMTP_MAX_COMMAND_LINE_OCTETS = 512

export interface SmtpCommand {
  readonly verb: string
  readonly argument: string
}

const SMTP_DATA_TERMINATOR = Buffer.from('\r\n.\r\n', 'latin1')

/** One step of a DATA body: still reading, the body (up to its terminating `CRLF.CRLF`) and the bytes after it, or over the ceiling. */
export type SmtpDataStep =
  | { readonly kind: 'more' }
  | { readonly kind: 'complete'; readonly data: Buffer; readonly rest: Buffer }
  | { readonly kind: 'overflow'; readonly bytes: number }

/**
 * RFC 5321 §4.1.1.4 DATA body reader bounded by `maxBytes`: chunks are kept as received (no re-concatenation per chunk)
 * and the terminator is searched only across the last 4 carried bytes plus the new chunk. The body begins right after
 * the DATA command's CRLF, which counts toward the terminator, so an empty message (`.CRLF`) completes at once.
 */
export class SmtpDataBody {
  private readonly chunks: Buffer[] = []
  private bytes = 0
  /** Trailing bytes of the virtual stream `CRLF + body` (at most 4: a terminator straddling chunks). */
  private carry: Buffer = Buffer.from('\r\n', 'latin1')
  private readonly maxBytes: number

  constructor(maxBytes: number) {
    this.maxBytes = maxBytes
  }

  push(chunk: Buffer): SmtpDataStep {
    const window = Buffer.concat([this.carry, chunk])
    const at = window.indexOf(SMTP_DATA_TERMINATOR)
    if (at < 0) {
      if (this.bytes + chunk.length > this.maxBytes)
        return { kind: 'overflow', bytes: this.bytes + chunk.length }
      this.chunks.push(chunk)
      this.bytes += chunk.length
      this.carry = Buffer.from(window.subarray(Math.max(0, window.length - 4)))
      return { kind: 'more' }
    }
    // The window starts at virtual offset `2 + bytes - carry.length`; the body keeps the terminator's leading CRLF.
    const end = this.bytes - this.carry.length + at + 2
    if (end > this.maxBytes) return { kind: 'overflow', bytes: end }
    const data = Buffer.concat([...this.chunks, chunk]).subarray(0, end)
    return { kind: 'complete', data, rest: window.subarray(at + SMTP_DATA_TERMINATOR.length) }
  }
}

/** Split one CRLF-stripped command line into its verb (case-folded per RFC 5321 §2.4) and argument. */
export function parseSmtpCommand(line: string): SmtpCommand {
  const space = line.indexOf(' ')
  return space < 0
    ? { verb: line.toUpperCase(), argument: '' }
    : { verb: line.slice(0, space).toUpperCase(), argument: line.slice(space + 1) }
}

/** The server reply to one command and whether the session continues, enters DATA, or ends. */
export function smtpReplyFor(command: SmtpCommand): {
  readonly reply: string
  readonly next: 'command' | 'data' | 'quit'
} {
  switch (command.verb) {
    case 'EHLO':
    case 'HELO':
      return { reply: '250 kovo-sinkhole\r\n', next: 'command' }
    case 'DATA':
      return { reply: '354 End data with <CR><LF>.<CR><LF>\r\n', next: 'data' }
    case 'QUIT':
      return { reply: '221 Bye\r\n', next: 'quit' }
    case 'STARTTLS':
      return { reply: '454 TLS not available\r\n', next: 'command' }
    default:
      return { reply: '250 OK\r\n', next: 'command' }
  }
}
