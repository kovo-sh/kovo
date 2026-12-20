/**
 * `db-plant-text-key.ts`: a text primary key whose existing rows are 20-char `xid`s (`[0-9a-v]{20}`) gets a fresh,
 * `xid.FromString`-valid `xid`; uuid / ULID / integer / arbitrary string keys keep their own shapes.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { DbColumnSchema } from '../src/server/runtime/lab/db-plant.ts'
import {
  keyLength,
  mintTextKey,
  textKeyShapeOf,
} from '../src/server/runtime/lab/db-plant-text-key.ts'

const ALPHABET = '0123456789abcdefghijklmnopqrstuv'
const text = (maxLength: number | null = null): DbColumnSchema => ({
  declaredType: 'TEXT',
  valueClass: 'text',
  maxLength,
  fill: 'required',
})
const uuidCol: DbColumnSchema = {
  declaredType: 'UUID',
  valueClass: 'uuid',
  maxLength: null,
  fill: 'required',
}
const bounds = (lo: string | null, hi: string | null) => ({ lo, hi })

/** A reference `xid` decode (mirrors `xid.FromString`): 20 base32hex chars -> 12 bytes, pad bits zero, else null. */
function decodeXid(s: string): Uint8Array | null {
  if (s.length !== 20) return null
  let acc = 0n
  for (const ch of s) {
    const v = ALPHABET.indexOf(ch)
    if (v < 0) return null
    acc = (acc << 5n) | BigInt(v)
  }
  if ((acc & 0xfn) !== 0n) return null
  acc >>= 4n
  const out = new Uint8Array(12)
  for (let i = 11; i >= 0; i--) {
    out[i] = Number(acc & 0xffn)
    acc >>= 8n
  }
  return out
}

// Real `xid`s (github.com/rs/xid README / storyapp-style rows).
const XID_LO = '9m4e2mr0ui3e8a215n4g'
const XID_HI = 'cv9g6n2te1kb4q7e0lr0'

describe('db plant xid text keys', () => {
  test('existing xid rows shape the key as xid20', () => {
    assert.ok(decodeXid(XID_LO) && decodeXid(XID_HI))
    assert.equal(textKeyShapeOf(text(), bounds(XID_LO, XID_HI), null), 'xid20')
    assert.equal(textKeyShapeOf(text(20), bounds(XID_HI, XID_HI), null), 'xid20')
    assert.equal(keyLength('xid20'), 20)
  })

  test('a minted xid is a valid, fresh, current-timestamp 20-char xid', () => {
    const seen = new Set([XID_LO, XID_HI])
    const nowSec = Math.floor(Date.now() / 1000)
    for (let i = 0; i < 200; i++) {
      const key = mintTextKey('xid20')
      assert.match(key, /^[0-9a-v]{20}$/)
      const bytes = decodeXid(key)
      assert.ok(bytes, key)
      const ts = new DataView(bytes.buffer).getUint32(0)
      assert.ok(Math.abs(ts - nowSec) <= 2, `timestamp ${ts}`)
      assert.ok(!seen.has(key), key)
      seen.add(key)
      assert.equal(textKeyShapeOf(text(), bounds(key, key), null), 'xid20')
    }
  })

  test('uuid, ULID, integer and arbitrary string keys never take the xid shape', () => {
    const u = '3f1c2b4a-9d8e-4f7a-b6c5-1e2d3c4b5a69'
    assert.equal(textKeyShapeOf(text(), bounds(u, u), null), 'uuid36')
    assert.equal(
      textKeyShapeOf(text(), bounds(u.replaceAll('-', ''), u.replaceAll('-', '')), null),
      'hex32',
    )
    const ulid = '01ARZ3NDEKTSV4RRFFQ69G5FAV'
    assert.equal(textKeyShapeOf(text(), bounds(ulid, ulid), null), 'prefixed')
    assert.equal(
      textKeyShapeOf(text(), bounds('10000000000000000000', '99999999999999999990'), null),
      'prefixed',
    )
    assert.equal(textKeyShapeOf(text(), bounds('1', '42'), null), 'prefixed')
    assert.equal(textKeyShapeOf(text(), bounds('user_alice', 'user_bob'), null), 'prefixed')
    // 20 lowercase base32hex chars whose last char carries nonzero pad bits: not an xid.
    assert.equal(
      textKeyShapeOf(text(), bounds('9m4e2mr0ui3e8a215n4h', '9m4e2mr0ui3e8a215n4h'), null),
      'prefixed',
    )
    // Mixed grammars, an uppercase run, or a uuid-typed column never mint an xid.
    assert.equal(textKeyShapeOf(text(), bounds(XID_LO, 'user_bob'), null), 'prefixed')
    assert.equal(
      textKeyShapeOf(text(), bounds(XID_LO.toUpperCase(), XID_HI.toUpperCase()), null),
      'prefixed',
    )
    assert.equal(textKeyShapeOf(uuidCol, bounds(XID_LO, XID_HI), null), 'uuid36')
    // No rows: a declared length 20 alone never guesses xid.
    assert.equal(textKeyShapeOf(text(20), bounds(null, null), null), 'prefixed')
  })
})
