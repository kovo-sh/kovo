/**
 * A multi-item reply (Socket.IO packets, tRPC batch members) keeps the data an item served beside a failure, and an unread
 * tail past the item cap reads "may have served"; framing that decoded to nothing serves nothing. Outcomes are unchanged.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { decodeSocketIoResponse } from '../src/server/protocol/codecs/socketio.ts'
import { decodeTrpcResponse } from '../src/server/protocol/codecs/trpc.ts'
import { decodeProtocolResponse } from '../src/server/protocol/operation-ir.ts'
import { foldItems, type ItemRead } from '../src/server/protocol/wire-error.ts'

const RS = '\x1e'
const EVENT = '42["invoice",{"id":"inv_1","amount":900}]'
const poll = (bodyText: string) =>
  decodeSocketIoResponse(
    { status: 200, headers: {}, bodyText },
    { ackIds: [], isReadOperation: true },
  )
const batch = (json: unknown) => decodeTrpcResponse({ status: 200, headers: {}, json }, true)
const served = { result: { data: { json: { id: 'inv_1' } } } }
const refused = { error: { json: { data: { code: 'FORBIDDEN', httpStatus: 403 } } } }

describe('foldItems', () => {
  const read = (substantive: boolean): ItemRead => ({
    kind: 'read',
    facts: { outcome: 'ok' },
    substantive,
  })

  test('an unread item makes the reply an error and keeps its cause', () => {
    assert.deepEqual(
      foldItems([
        read(false),
        { kind: 'unread', reason: 'past_item_cap', errorCause: 'batch_arity' },
      ]),
      { outcome: 'error', errorCause: 'batch_arity', hasSubstantiveData: true },
    )
    assert.deepEqual(foldItems([{ kind: 'unread', reason: 'malformed_framing' }]), {
      outcome: 'error',
      hasSubstantiveData: false,
    })
  })

  test('malformed framing never hides data another item served', () => {
    const malformed: ItemRead = { kind: 'unread', reason: 'malformed_framing' }
    assert.equal(foldItems([malformed, read(true)]).hasSubstantiveData, true)
    assert.equal(foldItems([malformed, read(false)]).hasSubstantiveData, false)
  })
})

describe('Socket.IO replies', () => {
  test('an event served before a disconnect, close or refusal stays visible', () => {
    for (const [tail, outcome] of [
      ['41', 'error'],
      ['1', 'error'],
      ['44{"message":"refused"}', 'denied'],
    ] as const) {
      const d = poll([EVENT, tail].join(RS))
      assert.equal(d.outcome, outcome, tail)
      assert.equal(d.hasSubstantiveData, true, tail)
      assert.equal(d.dataPayload, undefined, `${tail}: a failed reply projects no payload`)
    }
  })

  test('a failure with no served event stays data-free', () => {
    for (const body of ['41', '1', '44{"message":"refused"}', `42["ping"]${RS}41`, '4?garbled'])
      assert.equal(poll(body).hasSubstantiveData, false, body)
  })

  test('packets past the cap may have served; the cap itself is fully read', () => {
    const pings = (n: number) => Array.from({ length: n }, () => '2').join(RS)
    assert.deepEqual(poll(pings(33)), { outcome: 'error', hasSubstantiveData: true })
    assert.deepEqual(poll(pings(32)), { outcome: 'ok', hasSubstantiveData: false })
  })

  test('an empty GET poll answered by data then a disconnect is no data-free refusal', () => {
    const d = decodeProtocolResponse(
      { method: 'GET', path: '/socket.io/?EIO=4&transport=polling&sid=s1' },
      { status: 200, body: [EVENT, '41'].join(RS) },
    )
    assert.equal(d.outcome, 'error')
    assert.equal(d.dataState, 'clean')
  })
})

describe('tRPC batch replies', () => {
  test('a batch past the cap keeps batch_arity and may have served', () => {
    const overflow = { outcome: 'error', errorCause: 'batch_arity', hasSubstantiveData: true }
    assert.deepEqual(batch(Array.from({ length: 33 }, () => served)), overflow)
    assert.deepEqual(batch({ 0: refused, 40: served }), overflow)
  })

  test('a fully read refused batch at the cap stays data-free', () => {
    const d = batch(Array.from({ length: 32 }, () => refused))
    assert.equal(d.outcome, 'denied')
    assert.equal(d.hasSubstantiveData, false)
  })

  test('misframed digit keys pair with no call: batch_arity, never credited as served', () => {
    for (const json of [
      { 0: served, '01': refused },
      { 0: refused, note: 'x' },
    ])
      assert.deepEqual(batch(json), {
        outcome: 'error',
        errorCause: 'batch_arity',
        hasSubstantiveData: false,
      })
  })

  test('an empty batch answered nothing', () => {
    assert.deepEqual(batch([]), { outcome: 'error', hasSubstantiveData: false, dataPayload: [] })
  })
})
