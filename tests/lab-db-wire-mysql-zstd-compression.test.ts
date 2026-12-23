/**
 * Proof: a MySQL connection that negotiates zstd compression (CLIENT_ZSTD_COMPRESSION_ALGORITHM, 1 << 26) without
 * zlib (CLIENT_COMPRESS, 0x20) switches to the 7-byte compressed framing after the auth OK, exactly like zlib. The
 * tap must report `opaque: compressed` and stop, not keep decoding compressed frames as plain packets.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { createDbWireDecoder } from '../src/server/runtime/lab/lab-db-wire-codecs.ts'
import type { DbWireEvent } from '../src/server/runtime/lab/lab-db-wire-codecs.ts'

const CLIENT_CONNECT_WITH_DB = 0x8
const CLIENT_COMPRESS = 0x20
const CLIENT_PROTOCOL_41 = 0x200
const CLIENT_SECURE_CONNECTION = 0x8000
const CLIENT_ZSTD_COMPRESSION_ALGORITHM = 1 << 26

function packet(seq: number, payload: Buffer): Buffer {
  const head = Buffer.alloc(4)
  head.writeUIntLE(payload.length, 0, 3)
  head[3] = seq
  return Buffer.concat([head, payload])
}

/** Compressed-protocol frame carrying `inner` uncompressed (uncompressed-length field 0, as for small packets). */
function compressedFrame(seq: number, inner: Buffer): Buffer {
  const head = Buffer.alloc(7)
  head.writeUIntLE(inner.length, 0, 3)
  head[3] = seq
  head.writeUIntLE(0, 4, 3)
  return Buffer.concat([head, inner])
}

function handshakeResponse(compressionCaps: number): Buffer {
  const caps = Buffer.alloc(4)
  caps.writeUInt32LE(
    CLIENT_CONNECT_WITH_DB | CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION | compressionCaps,
  )
  const auth = Buffer.from('0123456789abcdef0123')
  const parts = [
    caps,
    Buffer.alloc(4),
    Buffer.from([33]),
    Buffer.alloc(23),
    Buffer.from('app\0'),
    Buffer.from([auth.length]),
    auth,
    Buffer.from('appdb\0'),
  ]
  if (compressionCaps & CLIENT_ZSTD_COMPRESSION_ALGORITHM) parts.push(Buffer.from([3])) // zstd level
  return Buffer.concat(parts)
}

function decodeSession(compressionCaps: number): DbWireEvent[] {
  const decoder = createDbWireDecoder('mysql')
  const query = packet(0, Buffer.concat([Buffer.from([0x03]), Buffer.from('SELECT secret FROM t')]))
  return [
    ...decoder.push('server', packet(0, Buffer.from([10, ...Buffer.from('8.0.30\0')]))),
    ...decoder.push('client', packet(1, handshakeResponse(compressionCaps))),
    ...decoder.push('server', packet(2, Buffer.from([0, 0, 0, 2, 0, 0, 0]))),
    ...decoder.push('client', compressedFrame(0, query)),
    ...decoder.end(true),
  ]
}

const handshake: DbWireEvent = {
  protocol: 'mysql',
  command: 'handshake',
  user: 'app',
  database: 'appdb',
}
const compressed: DbWireEvent = { protocol: 'mysql', kind: 'opaque', reason: 'compressed' }

describe('mysql tap compression negotiation', () => {
  test('clean twin: zlib CLIENT_COMPRESS stops decoding as opaque compressed', () => {
    assert.deepEqual(decodeSession(CLIENT_COMPRESS), [handshake, compressed])
  })

  test('zstd-only CLIENT_ZSTD_COMPRESSION_ALGORITHM stops decoding as opaque compressed', () => {
    assert.deepEqual(decodeSession(CLIENT_ZSTD_COMPRESSION_ALGORITHM), [handshake, compressed])
  })
})
