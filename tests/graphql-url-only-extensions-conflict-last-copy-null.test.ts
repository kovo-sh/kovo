/**
 * @kernel
 * systemic-33468ae29f: a URL-only request may repeat `?extensions=` with a persisted query in an earlier copy and a last
 * copy that is no envelope (empty, `{}`, not JSON). The codec saw the conflict, but the last-wins fold decoded to no
 * envelope, so the request fell back to a REST read while a first-wins server runs the persisted operation.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { parseGraphqlRequestView } from '../src/server/protocol/codecs/graphql.ts'
import { toRequestView } from '../src/server/protocol/operation-args.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'

const PERSISTED = JSON.stringify({ persistedQuery: { version: 1, sha256Hash: 'a'.repeat(64) } })
const NO_ENVELOPE = ['', '{}', 'not-json']

const path = (copies: readonly string[]) =>
  `/graphql?${copies.map(c => `extensions=${encodeURIComponent(c)}`).join('&')}`
const decode = (copies: readonly string[]) =>
  decodeProtocolRequest({ method: 'GET', path: path(copies) })

describe('systemic-33468ae29f: a repeated URL `extensions` conflict fails closed in any copy order', () => {
  for (const other of NO_ENVELOPE) {
    for (const copies of [
      [PERSISTED, other],
      [other, PERSISTED],
      [other, PERSISTED, other],
    ]) {
      const order = copies.map(c => (c === PERSISTED ? '<persisted>' : JSON.stringify(c)))
      it(`extensions = ${order.join(', ')}`, () => {
        const parsed = parseGraphqlRequestView(toRequestView({ method: 'GET', path: path(copies) }))
        assert.equal(parsed?.conflict, true)
        assert.equal(parsed.pairs.length, 1)
        assert.equal(parsed.pairs[0]!.truncated, true)
        const d = decode(copies)
        assert.equal(d.transport, 'graphql')
        assert.equal(d.isReadOperation, false)
        assert.deepEqual(d.fidelity, { kind: 'opaque', reason: 'url_body_carrier_conflict' })
      })
    }
  }

  it('twin: a repeat in which no copy is a persisted query stays a REST read', () => {
    for (const copies of [
      ['', '{}'],
      ['{}', 'not-json'],
      ['png', 'jpg'],
    ]) {
      const d = decode(copies)
      assert.equal(d.transport, 'rest', copies.join())
      assert.equal(d.isReadOperation, true, copies.join())
    }
  })

  it('twin: one persisted query, or byte-identical copies of it, stays an exact read', () => {
    for (const copies of [[PERSISTED], [PERSISTED, PERSISTED]]) {
      const d = decode(copies)
      assert.equal(d.transport, 'graphql')
      assert.equal(d.isReadOperation, true)
      assert.equal(d.fidelity.kind, 'exact')
    }
  })
})
