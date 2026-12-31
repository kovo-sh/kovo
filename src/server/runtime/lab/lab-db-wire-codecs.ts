/**
 * Pure client->server wire codecs for the `kovo-db-tap` sidecar (`lab-db-tap-sidecar.ts`): Postgres v3 frontend
 * messages, the MySQL / MariaDB client protocol, MongoDB `OP_MSG` / legacy `OP_QUERY`, and Redis RESP. Each decoder
 * reads strictly from binary framing (message tags, length prefixes, RESP / BSON grammar): zero regexes, zero keyword
 * lists, zero I/O. A decode error or a TLS / compression upgrade is reported once and stops decoding for the
 * connection (later bytes would be misframed); a non-clean end with buffered client bytes reports the truncation.
 *
 * A decoder holds at most one incomplete message per direction, never reads past its declared length, and never keeps
 * more than the registered {@link CAPTURED_WIRE_VAULT_MAX_BYTES} ceiling. An SQL client message declared past it is
 * reported `decode_failed` and skipped by its declared length, so later statements on a pooled connection still decode;
 * any other message that passes the ceiling (session setup, MongoDB, Redis) stops the decoder with `decode_failed`.
 */
import { CAPTURED_WIRE_VAULT_MAX_BYTES } from '../../run-safety-budgets.ts'

// ===========================================================================
// Wire events (pure codecs)
// ===========================================================================

/** A Postgres `Bind` parameter as sent: SQL NULL, a text-format value, or binary-format bytes. */
export type DbWireParam =
  | { readonly kind: 'null' }
  | { readonly kind: 'text'; readonly value: string }
  | { readonly kind: 'binary'; readonly base64: string }

/** Why a decoder stopped reading a connection's frames as protocol messages. */
type DbWireOpaqueReason = 'tls_upgrade' | 'gss_upgrade' | 'compressed'

/** One decoded client->server protocol event (or the explicit reason decoding stopped). */
export type DbWireEvent =
  | {
      readonly protocol: 'postgres'
      readonly message: 'startup'
      readonly user: string
      readonly database: string
    }
  | { readonly protocol: 'postgres'; readonly message: 'query'; readonly sql: string }
  | {
      readonly protocol: 'postgres'
      readonly message: 'parse'
      readonly statement: string
      readonly sql: string
      readonly paramTypeOids: readonly number[]
    }
  | {
      readonly protocol: 'postgres'
      readonly message: 'bind'
      readonly portal: string
      readonly statement: string
      readonly params: readonly DbWireParam[]
    }
  | { readonly protocol: 'postgres'; readonly message: 'cancel' }
  | {
      readonly protocol: 'mysql'
      readonly command: 'handshake'
      readonly user: string
      readonly database: string | null
    }
  | { readonly protocol: 'mysql'; readonly command: 'query' | 'stmt_prepare'; readonly sql: string }
  | {
      readonly protocol: 'mysql'
      readonly command: 'query_with_attributes'
      readonly attributeCount: number
    }
  | { readonly protocol: 'mysql'; readonly command: 'stmt_execute'; readonly statementId: number }
  | { readonly protocol: 'mysql'; readonly command: 'init_db'; readonly schema: string }
  | {
      readonly protocol: 'mongo'
      readonly opCode: 'op_msg'
      readonly command: string
      readonly database: string | null
      readonly collection: string | null
      readonly sequences: readonly { readonly identifier: string; readonly documents: number }[]
    }
  | {
      readonly protocol: 'mongo'
      readonly opCode: 'op_query'
      readonly namespace: string
      readonly command: string
    }
  | { readonly protocol: 'redis'; readonly args: readonly string[] }
  | {
      readonly protocol: DbTapProtocol
      readonly kind: 'opaque'
      readonly reason: DbWireOpaqueReason
    }
  | { readonly protocol: DbTapProtocol; readonly kind: 'decode_failed'; readonly detail: string }
  | {
      readonly protocol: DbTapProtocol
      readonly kind: 'stream_truncated'
      readonly bufferedBytes: number
    }

export type DbTapProtocol = 'postgres' | 'mysql' | 'mongo' | 'redis'

/** Frame direction on the tap stream. */
type DbTapDirection = 'client' | 'server'

/** Streaming decoder for one connection: feed each direction's bytes, collect the decoded client events. */
export interface DbWireDecoder {
  readonly protocol: DbTapProtocol
  push(direction: DbTapDirection, bytes: Buffer): DbWireEvent[]
  /** The stream ended; a partially buffered client message is reported as `stream_truncated`. */
  end(clean: boolean): DbWireEvent[]
}

class DecodeError extends Error {}

/** Byte cursor over one complete protocol message; any read past its end is a decode error. */
class Cursor {
  offset: number
  readonly #buf: Buffer
  readonly #end: number

  constructor(buf: Buffer, offset = 0, end = buf.length) {
    this.#buf = buf
    this.offset = offset
    this.#end = end
  }

  get remaining(): number {
    return this.#end - this.offset
  }

  #need(n: number): void {
    if (n < 0 || this.offset + n > this.#end)
      throw new DecodeError(`read of ${n} bytes past message end`)
  }

  u8(): number {
    this.#need(1)
    return this.#buf.readUInt8(this.offset++)
  }

  i16be(): number {
    this.#need(2)
    const v = this.#buf.readInt16BE(this.offset)
    this.offset += 2
    return v
  }

  i32be(): number {
    this.#need(4)
    const v = this.#buf.readInt32BE(this.offset)
    this.offset += 4
    return v
  }

  u32le(): number {
    this.#need(4)
    const v = this.#buf.readUInt32LE(this.offset)
    this.offset += 4
    return v
  }

  i32le(): number {
    this.#need(4)
    const v = this.#buf.readInt32LE(this.offset)
    this.offset += 4
    return v
  }

  bytes(n: number): Buffer {
    this.#need(n)
    const out = this.#buf.subarray(this.offset, this.offset + n)
    this.offset += n
    return out
  }

  rest(): Buffer {
    return this.bytes(this.remaining)
  }

  /** NUL-terminated string (Postgres / MySQL / BSON cstring). */
  cstring(): string {
    const nul = this.#buf.indexOf(0, this.offset)
    if (nul < 0 || nul >= this.#end) throw new DecodeError('unterminated cstring')
    const out = this.#buf.toString('utf8', this.offset, nul)
    this.offset = nul + 1
    return out
  }

  /** MySQL length-encoded integer. */
  lenenc(): number {
    const first = this.u8()
    if (first < 0xfb) return first
    if (first === 0xfc) return this.bytes(2).readUInt16LE(0)
    if (first === 0xfd) return this.bytes(3).readUIntLE(0, 3)
    if (first === 0xfe) {
      const v = this.bytes(8).readBigUInt64LE(0)
      if (v > BigInt(Number.MAX_SAFE_INTEGER))
        throw new DecodeError('length-encoded integer overflow')
      return Number(v)
    }
    throw new DecodeError(`invalid length-encoded integer prefix 0x${first.toString(16)}`)
  }
}

/** Per-direction accumulation buffer. */
export class ByteQueue {
  #buf: Buffer = Buffer.alloc(0)
  /** Bytes of a skipped message still to arrive; they are dropped, never buffered. */
  #toDrop = 0

  push(bytes: Buffer): void {
    const dropped = Math.min(this.#toDrop, bytes.length)
    this.#toDrop -= dropped
    const kept = dropped === 0 ? bytes : bytes.subarray(dropped)
    this.#buf = this.#buf.length === 0 ? kept : Buffer.concat([this.#buf, kept])
  }

  /** Drop the next `n` bytes of the stream, whether they are held already or still to arrive. */
  skip(n: number): void {
    this.#toDrop += n - this.take(Math.min(n, this.length)).length
  }

  get length(): number {
    return this.#buf.length
  }

  peek(): Buffer {
    return this.#buf
  }

  take(n: number): Buffer {
    const out = this.#buf.subarray(0, n)
    this.#buf = this.#buf.subarray(n)
    return out
  }
}

/**
 * Shared decoder shell: any decoder failure (never thrown into the tap's data handler) or an opaque upgrade is
 * reported once, stops decoding and frees the buffers; a non-clean end with buffered client bytes reports the truncation.
 */
function decoderShell(
  protocol: DbTapProtocol,
  step: (
    direction: DbTapDirection,
    queue: ByteQueue,
    emit: (e: DbWireEvent) => void,
  ) => 'more' | DbWireOpaqueReason,
): DbWireDecoder {
  const queues: Record<DbTapDirection, ByteQueue> = {
    client: new ByteQueue(),
    server: new ByteQueue(),
  }
  let stopped = false
  const stop = (): void => {
    stopped = true
    queues.client = new ByteQueue()
    queues.server = new ByteQueue()
  }
  return {
    protocol,
    push(direction, bytes) {
      const out: DbWireEvent[] = []
      if (stopped) return out
      const queue = queues[direction]
      try {
        queue.push(bytes)
        const outcome = step(direction, queue, e => out.push(e))
        if (outcome !== 'more') {
          stop()
          out.push({ protocol, kind: 'opaque', reason: outcome })
        } else if (queue.length > CAPTURED_WIRE_VAULT_MAX_BYTES)
          throw new DecodeError(`${direction} buffer over ${CAPTURED_WIRE_VAULT_MAX_BYTES} bytes`)
      } catch (err) {
        stop()
        const detail = err instanceof DecodeError ? err.message : `unexpected error: ${String(err)}`
        out.push({ protocol, kind: 'decode_failed', detail })
      }
      return out
    },
    end(clean) {
      const buffered = queues.client.length
      if (stopped || (clean && buffered === 0)) return []
      stopped = true
      return [{ protocol, kind: 'stream_truncated', bufferedBytes: buffered }]
    },
  }
}

/** The report of one client message past the ceiling: its bytes are skipped and the decoder stays framed. */
function skippedMessage(protocol: DbTapProtocol): DbWireEvent {
  const detail = `client message over ${CAPTURED_WIRE_VAULT_MAX_BYTES} bytes skipped`
  return { protocol, kind: 'decode_failed', detail }
}

// --- Postgres v3 (frontend messages) ---------------------------------------

const PG_PROTOCOL_V3 = 196_608
const PG_SSL_REQUEST = 80_877_103
const PG_GSSENC_REQUEST = 80_877_104
const PG_CANCEL_REQUEST = 80_877_102

function postgresDecoder(): DbWireDecoder {
  let phase: 'startup' | 'await_ssl' | 'await_gss' | 'tagged' = 'startup'
  return decoderShell('postgres', (direction, queue, emit) => {
    if (direction === 'server') {
      if (phase !== 'await_ssl' && phase !== 'await_gss') {
        queue.take(queue.length)
        return 'more'
      }
      if (queue.length === 0) return 'more'
      const reply = String.fromCharCode(queue.take(1)[0] ?? 0)
      if (reply === 'N') {
        phase = 'startup'
        return 'more'
      }
      if (reply === 'S' && phase === 'await_ssl') return 'tls_upgrade'
      if (reply === 'G' && phase === 'await_gss') return 'gss_upgrade'
      throw new DecodeError(`unexpected encryption-negotiation reply ${JSON.stringify(reply)}`)
    }
    for (;;) {
      if (phase === 'await_ssl' || phase === 'await_gss') return 'more'
      if (phase === 'startup') {
        if (queue.length < 4) return 'more'
        const len = queue.peek().readInt32BE(0)
        if (len < 8) throw new DecodeError(`startup packet length ${len}`)
        if (queue.length < len) return 'more'
        const c = new Cursor(queue.take(len), 4)
        const code = c.i32be()
        if (code === PG_SSL_REQUEST) phase = 'await_ssl'
        else if (code === PG_GSSENC_REQUEST) phase = 'await_gss'
        else if (code === PG_CANCEL_REQUEST) emit({ protocol: 'postgres', message: 'cancel' })
        else if (code === PG_PROTOCOL_V3) {
          const params = new Map<string, string>()
          for (let key = c.cstring(); key !== ''; key = c.cstring()) params.set(key, c.cstring())
          const user = params.get('user') ?? ''
          emit({
            protocol: 'postgres',
            message: 'startup',
            user,
            database: params.get('database') ?? user,
          })
          phase = 'tagged'
        } else throw new DecodeError(`unsupported startup protocol code ${code}`)
        continue
      }
      if (queue.length < 5) return 'more'
      const len = queue.peek().readInt32BE(1)
      if (len < 4) throw new DecodeError(`message length ${len}`)
      if (len + 1 > CAPTURED_WIRE_VAULT_MAX_BYTES) {
        emit(skippedMessage('postgres'))
        queue.skip(len + 1)
        continue
      }
      if (queue.length < len + 1) return 'more'
      const msg = queue.take(len + 1)
      const c = new Cursor(msg, 5)
      switch (String.fromCharCode(msg[0] ?? 0)) {
        case 'Q':
          emit({ protocol: 'postgres', message: 'query', sql: c.cstring() })
          break
        case 'P': {
          const statement = c.cstring()
          const sql = c.cstring()
          const n = c.i16be()
          const paramTypeOids = Array.from({ length: n }, () => c.i32be() >>> 0)
          emit({ protocol: 'postgres', message: 'parse', statement, sql, paramTypeOids })
          break
        }
        case 'B':
          emit(decodePostgresBind(c))
          break
        default:
          break
      }
    }
  })
}

function decodePostgresBind(c: Cursor): DbWireEvent {
  const portal = c.cstring()
  const statement = c.cstring()
  const formats = Array.from({ length: c.i16be() }, () => c.i16be())
  const count = c.i16be()
  const params: DbWireParam[] = []
  for (let i = 0; i < count; i += 1) {
    const len = c.i32be()
    if (len === -1) {
      params.push({ kind: 'null' })
      continue
    }
    const raw = c.bytes(len)
    const format = formats.length === 0 ? 0 : formats.length === 1 ? formats[0] : formats[i]
    if (format === undefined) throw new DecodeError(`bind parameter ${i} has no format code`)
    params.push(
      format === 0
        ? { kind: 'text', value: raw.toString('utf8') }
        : { kind: 'binary', base64: raw.toString('base64') },
    )
  }
  return { protocol: 'postgres', message: 'bind', portal, statement, params }
}

// --- MySQL / MariaDB client/server protocol ---------------------------------

const MYSQL_CLIENT_CONNECT_WITH_DB = 0x8
/** `CLIENT_COMPRESS` (zlib) | `CLIENT_ZSTD_COMPRESSION_ALGORITHM`: either one switches to compressed framing. */
const MYSQL_CLIENT_ANY_COMPRESSION = 0x20 | (1 << 26)
const MYSQL_CLIENT_SSL = 0x800
const MYSQL_CLIENT_SECURE_CONNECTION = 0x8000
const MYSQL_CLIENT_PLUGIN_AUTH_LENENC = 1 << 21
const MYSQL_CLIENT_QUERY_ATTRIBUTES = 1 << 27
// kovo-cap: physical:MYSQL_PACKET_LENGTH_FIELD — the 3-byte header length; a full-length packet continues.
const MYSQL_MAX_PACKET_PAYLOAD = 0xff_ffff

type MysqlPayload =
  | { readonly kind: 'whole'; readonly payload: Buffer }
  | { readonly kind: 'incomplete' }
  /** Not taken: its packets up to `bytes` pass the ceiling; `continues`: the next packet belongs to it too. */
  | { readonly kind: 'over_ceiling'; readonly bytes: number; readonly continues: boolean }

/** Reassemble one logical MySQL payload (a `0xffffff`-length packet continues into the next). */
function takeMysqlPayload(queue: ByteQueue): MysqlPayload {
  const buf = queue.peek()
  const parts: Buffer[] = []
  let offset = 0
  for (;;) {
    if (buf.length < offset + 4) return { kind: 'incomplete' }
    const len = buf.readUIntLE(offset, 3)
    const bytes = offset + 4 + len
    if (bytes > CAPTURED_WIRE_VAULT_MAX_BYTES)
      return { kind: 'over_ceiling', bytes, continues: len === MYSQL_MAX_PACKET_PAYLOAD }
    if (buf.length < bytes) return { kind: 'incomplete' }
    parts.push(buf.subarray(offset + 4, offset + 4 + len))
    offset += 4 + len
    if (len < MYSQL_MAX_PACKET_PAYLOAD) break
  }
  queue.take(offset)
  return { kind: 'whole', payload: Buffer.concat(parts) }
}

function mysqlDecoder(): DbWireDecoder {
  let phase: 'handshake' | 'auth' | 'command' = 'handshake'
  let caps = 0
  /** The next client packet continues a skipped command. */
  let skipping = false
  return decoderShell('mysql', (direction, queue, emit) => {
    for (;;) {
      // Only the auth outcome matters: a result set is never framed or held.
      if (direction === 'server' && phase === 'command') {
        queue.take(queue.length)
        return 'more'
      }
      if (direction === 'client' && skipping) {
        if (queue.length < 4) return 'more'
        const len = queue.peek().readUIntLE(0, 3)
        skipping = len === MYSQL_MAX_PACKET_PAYLOAD
        queue.skip(4 + len)
        continue
      }
      const taken = takeMysqlPayload(queue)
      if (taken.kind === 'incomplete') return 'more'
      if (taken.kind === 'over_ceiling') {
        // Session setup cannot be skipped (it decides the framing): the shell stops at the ceiling.
        if (phase !== 'command') return 'more'
        emit(skippedMessage('mysql'))
        skipping = taken.continues
        queue.skip(taken.bytes)
        continue
      }
      const { payload } = taken
      if (direction === 'server') {
        // The OK packet that ends authentication opens the command phase.
        if (phase === 'auth' && payload[0] === 0x00) {
          if (caps & MYSQL_CLIENT_ANY_COMPRESSION) return 'compressed'
          phase = 'command'
        }
        continue
      }
      if (phase === 'handshake') {
        const c = new Cursor(payload)
        caps = c.u32le()
        if (caps & MYSQL_CLIENT_SSL && payload.length === 32) return 'tls_upgrade'
        c.bytes(4 + 1 + 23)
        const user = c.cstring()
        if (caps & MYSQL_CLIENT_PLUGIN_AUTH_LENENC) c.bytes(c.lenenc())
        else if (caps & MYSQL_CLIENT_SECURE_CONNECTION) c.bytes(c.u8())
        else c.cstring()
        const database = caps & MYSQL_CLIENT_CONNECT_WITH_DB && c.remaining > 0 ? c.cstring() : null
        emit({ protocol: 'mysql', command: 'handshake', user, database })
        phase = 'auth'
        continue
      }
      if (phase === 'auth') continue
      const c = new Cursor(payload, 1)
      switch (payload[0]) {
        case 0x03: {
          if (caps & MYSQL_CLIENT_QUERY_ATTRIBUTES) {
            const attributeCount = c.lenenc()
            c.lenenc()
            if (attributeCount > 0) {
              emit({ protocol: 'mysql', command: 'query_with_attributes', attributeCount })
              break
            }
          }
          emit({ protocol: 'mysql', command: 'query', sql: c.rest().toString('utf8') })
          break
        }
        case 0x16:
          emit({ protocol: 'mysql', command: 'stmt_prepare', sql: c.rest().toString('utf8') })
          break
        case 0x17:
          emit({ protocol: 'mysql', command: 'stmt_execute', statementId: c.u32le() })
          break
        case 0x02:
          emit({ protocol: 'mysql', command: 'init_db', schema: c.rest().toString('utf8') })
          break
        default:
          break
      }
    }
  })
}

// --- MongoDB wire protocol (OP_MSG / legacy OP_QUERY) -----------------------

const MONGO_OP_QUERY = 2004
const MONGO_OP_COMPRESSED = 2012
const MONGO_OP_MSG = 2013
const MONGO_CHECKSUM_PRESENT = 0x1
const MONGO_HEADER_BYTES = 16

/** Fixed BSON element widths (type byte -> value bytes) for the types with no length prefix. */
const BSON_FIXED_WIDTH: ReadonlyMap<number, number> = new Map([
  [0x01, 8],
  [0x06, 0],
  [0x07, 12],
  [0x08, 1],
  [0x09, 8],
  [0x0a, 0],
  [0x10, 4],
  [0x11, 8],
  [0x12, 8],
  [0x13, 16],
  [0x7f, 0],
  [0xff, 0],
])

interface BsonTopLevel {
  readonly firstKey: string | null
  readonly firstString: string | null
  readonly strings: ReadonlyMap<string, string>
}

/** Walk one BSON document's top-level elements (BSON spec grammar); nested values are skipped by length. */
function readBsonTopLevel(c: Cursor): BsonTopLevel {
  const start = c.offset
  const size = c.i32le()
  if (size < 5 || size - 4 > c.remaining) throw new DecodeError(`BSON document size ${size}`)
  const doc = new Cursor(c.bytes(size - 4), 0, size - 5)
  const strings = new Map<string, string>()
  let firstKey: string | null = null
  let firstString: string | null = null
  while (doc.remaining > 0) {
    const type = doc.u8()
    const key = doc.cstring()
    const isFirst = firstKey === null
    if (isFirst) firstKey = key
    const fixed = BSON_FIXED_WIDTH.get(type)
    if (fixed !== undefined) {
      doc.bytes(fixed)
      continue
    }
    switch (type) {
      case 0x02:
      case 0x0d:
      case 0x0e: {
        const len = doc.i32le()
        if (len < 1) throw new DecodeError(`BSON string length ${len}`)
        const value = doc.bytes(len).toString('utf8', 0, len - 1)
        if (type === 0x02) {
          strings.set(key, value)
          if (isFirst) firstString = value
        }
        break
      }
      case 0x03:
      case 0x04:
      case 0x0f: {
        const len = doc.i32le()
        if (len < 5) throw new DecodeError(`BSON embedded length ${len}`)
        doc.bytes(len - 4)
        break
      }
      case 0x05:
        doc.bytes(doc.i32le() + 1)
        break
      case 0x0b:
        doc.cstring()
        doc.cstring()
        break
      case 0x0c:
        doc.bytes(doc.i32le() + 12)
        break
      default:
        throw new DecodeError(`unknown BSON element type 0x${type.toString(16)} at offset ${start}`)
    }
  }
  return { firstKey, firstString, strings }
}

function mongoDecoder(): DbWireDecoder {
  return decoderShell('mongo', (direction, queue, emit) => {
    if (direction === 'server') {
      queue.take(queue.length)
      return 'more'
    }
    for (;;) {
      if (queue.length < 4) return 'more'
      const len = queue.peek().readInt32LE(0)
      if (len < MONGO_HEADER_BYTES) throw new DecodeError(`message length ${len}`)
      if (queue.length < len) return 'more'
      const c = new Cursor(queue.take(len), 12)
      const opCode = c.i32le()
      if (opCode === MONGO_OP_COMPRESSED) return 'compressed'
      if (opCode === MONGO_OP_MSG) emit(decodeMongoMsg(c, len))
      else if (opCode === MONGO_OP_QUERY) {
        c.u32le()
        const namespace = c.cstring()
        c.bytes(8)
        emit({
          protocol: 'mongo',
          opCode: 'op_query',
          namespace,
          command: readBsonTopLevel(c).firstKey ?? '',
        })
      }
    }
  })
}

function decodeMongoMsg(c: Cursor, len: number): DbWireEvent {
  const flags = c.u32le()
  const end = flags & MONGO_CHECKSUM_PRESENT ? len - 4 : len
  let body: BsonTopLevel | null = null
  const sequences: { identifier: string; documents: number }[] = []
  while (c.offset < end) {
    const kind = c.u8()
    if (kind === 0) {
      if (body !== null) throw new DecodeError('OP_MSG carries two body sections')
      body = readBsonTopLevel(c)
    } else if (kind === 1) {
      const sectionStart = c.offset
      const size = c.i32le()
      const identifier = c.cstring()
      let documents = 0
      while (c.offset < sectionStart + size) {
        readBsonTopLevel(c)
        documents += 1
      }
      if (c.offset !== sectionStart + size)
        throw new DecodeError('OP_MSG document sequence overruns its size')
      sequences.push({ identifier, documents })
    } else throw new DecodeError(`unknown OP_MSG section kind ${kind}`)
  }
  if (body === null) throw new DecodeError('OP_MSG without a body section')
  return {
    protocol: 'mongo',
    opCode: 'op_msg',
    command: body.firstKey ?? '',
    database: body.strings.get('$db') ?? null,
    collection: body.firstString,
    sequences,
  }
}

// --- Redis RESP ------------------------------------------------------------

/** Index just past the CRLF that ends the line starting at `from`, or -1 when the line is incomplete. */
function lineEnd(buf: Buffer, from: number): number {
  const lf = buf.indexOf(0x0a, from)
  if (lf < 0) return -1
  if (lf === from || buf[lf - 1] !== 0x0d) throw new DecodeError('RESP line not terminated by CRLF')
  return lf + 1
}

function respInteger(buf: Buffer, from: number, to: number): number {
  const text = buf.toString('latin1', from, to - 2)
  const n = Number(text)
  if (text === '' || !Number.isSafeInteger(n)) throw new DecodeError(`RESP length "${text}"`)
  return n
}

/** One complete client command (`*N` array of `$len` bulk strings, or an inline line); `null` when incomplete. */
function takeRespCommand(queue: ByteQueue): string[] | null {
  const buf = queue.peek()
  if (buf.length === 0) return null
  if (buf[0] !== 0x2a) {
    const end = lineEnd(buf, 0)
    if (end < 0) return null
    const args = buf
      .toString('utf8', 0, end - 2)
      .split(' ')
      .filter(arg => arg !== '')
    queue.take(end)
    return args
  }
  const headerEnd = lineEnd(buf, 0)
  if (headerEnd < 0) return null
  const count = respInteger(buf, 1, headerEnd)
  if (count < 0) throw new DecodeError(`RESP array length ${count}`)
  const args: string[] = []
  let offset = headerEnd
  for (let i = 0; i < count; i += 1) {
    if (offset >= buf.length) return null
    if (buf[offset] !== 0x24) throw new DecodeError('RESP command element is not a bulk string')
    const end = lineEnd(buf, offset)
    if (end < 0) return null
    const len = respInteger(buf, offset + 1, end)
    if (len < 0) throw new DecodeError(`RESP bulk length ${len}`)
    if (buf.length < end + len + 2) return null
    if (buf[end + len] !== 0x0d || buf[end + len + 1] !== 0x0a)
      throw new DecodeError('RESP bulk string not CRLF-terminated')
    args.push(buf.toString('utf8', end, end + len))
    offset = end + len + 2
  }
  queue.take(offset)
  return args
}

function redisDecoder(): DbWireDecoder {
  return decoderShell('redis', (direction, queue, emit) => {
    if (direction === 'server') {
      queue.take(queue.length)
      return 'more'
    }
    for (let args = takeRespCommand(queue); args !== null; args = takeRespCommand(queue)) {
      if (args.length > 0) emit({ protocol: 'redis', args })
    }
    return 'more'
  })
}

// --- Persisted form: credentials and bound values never leave host memory --------------------------------------

/** A redacted wire value as persisted: its byte length and a host-keyed digest (equality within the run), never bytes. */
export interface DbWireDigest {
  readonly kind: 'redacted'
  readonly bytes: number
  readonly hmacSha256: string
}

/** A Postgres `Bind` parameter as persisted: SQL NULL, or the redacted text / binary value. */
export type DbWireSealedParam =
  | { readonly kind: 'null' }
  | (DbWireDigest & { readonly format: 'text' | 'binary' })

/** A decoded event as a witness persists it: `Bind` values and Redis credentials replaced by {@link DbWireDigest}. */
export type DbWireSealedEvent =
  | Exclude<
      DbWireEvent,
      | { readonly message: 'bind' }
      | { readonly protocol: 'redis'; readonly args: readonly string[] }
    >
  | {
      readonly protocol: 'postgres'
      readonly message: 'bind'
      readonly portal: string
      readonly statement: string
      readonly params: readonly DbWireSealedParam[]
    }
  | { readonly protocol: 'redis'; readonly args: readonly (string | DbWireDigest)[] }

/**
 * Argument indexes of a Redis command that carry a credential, from the command grammar alone: `AUTH [username]
 * password`, `HELLO ... AUTH username password`, `MIGRATE ... AUTH password | AUTH2 username password`. An `AUTH` of
 * any other arity redacts every argument (fail closed); a key that happens to equal an option name is over-redacted.
 */
function redisCredentialIndexes(args: readonly string[]): ReadonlySet<number> {
  const verb = (args[0] ?? '').toUpperCase()
  const out = new Set<number>()
  if (verb === 'AUTH') {
    if (args.length === 3) out.add(2)
    else for (let i = 1; i < args.length; i += 1) out.add(i)
    return out
  }
  if (verb !== 'HELLO' && verb !== 'MIGRATE') return out
  for (let i = 1; i < args.length; i += 1) {
    const option = (args[i] ?? '').toUpperCase()
    if (option === 'AUTH') out.add(verb === 'HELLO' ? i + 2 : i + 1)
    else if (option === 'AUTH2') out.add(i + 2)
  }
  return out
}

/**
 * The persisted form of one decoded event: every Postgres `Bind` value (bound credentials, tokens and PII ride there)
 * and every Redis credential argument becomes a {@link DbWireDigest}; every other event is unchanged. `digest` is the
 * host's keyed digest, so the codec stays pure.
 */
export function scrubDbWireCredentials(
  event: DbWireEvent,
  digest: (bytes: Buffer) => string,
): DbWireSealedEvent {
  const redact = (bytes: Buffer): DbWireDigest => ({
    kind: 'redacted',
    bytes: bytes.length,
    hmacSha256: digest(bytes),
  })
  if ('message' in event && event.message === 'bind') {
    const params = event.params.map((param): DbWireSealedParam => {
      switch (param.kind) {
        case 'null':
          return param
        case 'text':
          return { ...redact(Buffer.from(param.value, 'utf8')), format: 'text' }
        case 'binary':
          return { ...redact(Buffer.from(param.base64, 'base64')), format: 'binary' }
        default:
          return assertNever(param)
      }
    })
    return { ...event, params }
  }
  if (event.protocol === 'redis' && 'args' in event) {
    const secret = redisCredentialIndexes(event.args)
    if (secret.size === 0) return event
    return {
      protocol: 'redis',
      args: event.args.map((arg, i) => (secret.has(i) ? redact(Buffer.from(arg, 'utf8')) : arg)),
    }
  }
  return event
}

/** A fresh streaming decoder for one connection of `protocol`. */
export function createDbWireDecoder(protocol: DbTapProtocol): DbWireDecoder {
  switch (protocol) {
    case 'postgres':
      return postgresDecoder()
    case 'mysql':
      return mysqlDecoder()
    case 'mongo':
      return mongoDecoder()
    case 'redis':
      return redisDecoder()
    default:
      return assertNever(protocol)
  }
}

function assertNever(value: never): never {
  throw new Error(`db wire codec: unhandled ${JSON.stringify(value)}`)
}
