/**
 * The DB tap decoders under hostile or broken streams: a message that never completes stops at the registered
 * `CAPTURED_WIRE_VAULT_MAX_BYTES` ceiling, and an unexpected decoder error becomes a `decode_failed` event instead of
 * escaping into the tap's socket data handler. Traffic up to the ceiling decodes unchanged.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { CAPTURED_WIRE_VAULT_MAX_BYTES } from '../src/server/run-safety-budgets.ts'
import { createDbWireDecoder } from '../src/server/runtime/lab/lab-db-wire-codecs.ts'
import type { DbTapProtocol, DbWireDecoder } from '../src/server/runtime/lab/lab-db-wire-codecs.ts'

const CHUNK_BYTES = 1024 * 1024

function i32(n: number): Buffer {
  const b = Buffer.alloc(4)
  b.writeInt32BE(n)
  return b
}

function pgStartup(): Buffer {
  const body = Buffer.concat([i32(196_608), Buffer.from('user\0app\0database\0appdb\0\0')])
  return Buffer.concat([i32(body.length + 4), body])
}

function pgQuery(sql: string): Buffer {
  const body = Buffer.from(`${sql}\0`)
  return Buffer.concat([Buffer.from('Q'), i32(body.length + 4), body])
}

const startupEvent = { protocol: 'postgres', message: 'startup', user: 'app', database: 'appdb' }

function startedPostgres(): DbWireDecoder {
  const decoder = createDbWireDecoder('postgres')
  assert.deepEqual(decoder.push('client', pgStartup()), [startupEvent])
  return decoder
}

/** The first bytes of a message whose declared length is past the ceiling, per protocol. */
const UNFINISHED: readonly {
  protocol: DbTapProtocol
  direction: 'client' | 'server'
  head: Buffer
}[] = [
  { protocol: 'postgres', direction: 'client', head: i32(0x7fff_ffff) },
  // A full-length MySQL packet continues into the next one, so this payload is never complete.
  { protocol: 'mysql', direction: 'client', head: Buffer.from([0xff, 0xff, 0xff, 0]) },
  { protocol: 'mysql', direction: 'server', head: Buffer.from([0xff, 0xff, 0xff, 0]) },
  { protocol: 'mongo', direction: 'client', head: Buffer.from([0xff, 0xff, 0xff, 0x7f]) },
  { protocol: 'redis', direction: 'client', head: Buffer.from('*1\r\n$2000000000\r\n') },
]

describe('db wire decoder buffer ceiling', () => {
  for (const { protocol, direction, head } of UNFINISHED) {
    test(`${protocol} ${direction}: an unfinished message stops at the ceiling, reported once`, () => {
      const decoder = createDbWireDecoder(protocol)
      const filler = Buffer.alloc(CHUNK_BYTES, 0xff)
      assert.deepEqual(decoder.push(direction, head), [])
      let queued = head.length
      while (queued + filler.length <= CAPTURED_WIRE_VAULT_MAX_BYTES) {
        assert.deepEqual(decoder.push(direction, filler), [])
        queued += filler.length
      }
      assert.deepEqual(decoder.push(direction, filler), [
        {
          protocol,
          kind: 'decode_failed',
          detail: `${direction} buffer over ${CAPTURED_WIRE_VAULT_MAX_BYTES} bytes`,
        },
      ])
      assert.deepEqual(decoder.push(direction, filler), [])
      assert.deepEqual(decoder.end(false), [])
    })
  }

  test('a message of exactly the ceiling decodes; one byte more is refused', () => {
    // Tag (1) + length field (4) + trailing NUL (1) surround the SQL text.
    const sql = 'x'.repeat(CAPTURED_WIRE_VAULT_MAX_BYTES - 6)
    const decoder = startedPostgres()
    const [event, ...rest] = decoder.push('client', pgQuery(sql))
    assert.ok(event && 'sql' in event)
    assert.equal(event.sql === sql, true)
    assert.deepEqual(rest, [])
    const [refused] = decoder.push('client', pgQuery(`${sql}x`))
    assert.ok(refused && 'kind' in refused)
    assert.equal(refused.kind, 'decode_failed')
  })

  test('the ceiling bounds buffered bytes, not the connection total', () => {
    const decoder = startedPostgres()
    const sql = 'y'.repeat(CHUNK_BYTES)
    const message = pgQuery(sql)
    for (let sent = 0; sent <= CAPTURED_WIRE_VAULT_MAX_BYTES; sent += message.length) {
      const split = message.length >> 1
      assert.deepEqual(decoder.push('client', message.subarray(0, split)), [])
      const [event] = decoder.push('client', message.subarray(split))
      assert.ok(event && 'sql' in event)
      assert.equal(event.sql === sql, true)
      assert.deepEqual(decoder.push('server', message), [])
    }
    assert.deepEqual(decoder.end(true), [])
  })
})

test('an unexpected decoder error is a decode_failed event and stops the decoder', () => {
  const decoder = startedPostgres()
  const faulty = pgQuery('SELECT 1')
  faulty.readInt32BE = () => {
    throw new RangeError('injected fault')
  }
  assert.deepEqual(decoder.push('client', faulty), [
    {
      protocol: 'postgres',
      kind: 'decode_failed',
      detail: 'unexpected error: RangeError: injected fault',
    },
  ])
  assert.deepEqual(decoder.push('client', pgQuery('SELECT 2')), [])
  assert.deepEqual(decoder.end(false), [])
})
