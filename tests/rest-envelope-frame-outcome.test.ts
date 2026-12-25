/**
 * Structured error-envelope outcome ADT (`rest-envelope.ts`) and the WebSocket `frame` outcome source
 * (`decodeErrorEnvelope(member, 'frame')`): case-folded envelope members (PascalCase `Success:false` is never `ok`), a hit-less
 * `opaque_error` arm that never mints a denial, HTTP-200 / HTTP-400 app-shaped envelopes, and clean twins that stay `ok`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { CodecResponseDecode } from '../src/server/protocol/operation-types.ts'
import {
  classifyErrorEnvelope,
  decodeErrorEnvelope,
  decodeRestResponse,
} from '../src/server/protocol/codecs/rest.ts'
import { envelopeFailureOf, envelopeHitOf } from '../src/server/protocol/codecs/rest-envelope.ts'
import {
  decodeWsArrayReplyFrame,
  type WsMemberOutcome,
} from '../src/server/protocol/codecs/ws-array-frame.ts'

const CANARY = 'kovo_tc_c107e1a9'

const decode = (status: number, json: unknown, isReadOperation = true): CodecResponseDecode =>
  decodeRestResponse(
    {
      status,
      headers: { 'content-type': 'application/json' },
      bodyText: JSON.stringify(json),
      json,
    },
    { isReadOperation },
  )

/** Transport stand-in: a record member reads `ok` with data, no scalar spells a failure token. */
const OK_MEMBERS = Object.freeze({
  record: (): WsMemberOutcome => ({ envelope: { outcome: 'ok' }, substantive: true }),
  token: () => null,
})

describe('rest-envelope: opaque_error stays distinct from typed authorization codes', () => {
  test('Cloudbox-shaped {code, msg, correlation_id} error-family envelope is hit-less opaque_error', () => {
    const json = { code: 40004, msg: 'Object not exist', correlation_id: 'c-17a2' }
    const o = decodeErrorEnvelope(json, 'envelope')
    assert.equal(o.kind, 'opaque_error')
    assert.equal(Object.hasOwn(o, 'hit'), false)
    assert.deepEqual(envelopeFailureOf(o), { outcome: 'error' })
    assert.deepEqual(envelopeHitOf(o), { outcome: 'error', basis: 'text' })
    const d = decode(200, json)
    assert.equal(d.outcome, 'error')
    assert.equal(d.denialReason, undefined)
    assert.equal(d.hasSubstantiveData, false)
  })

  test('opaque_error never promotes sibling type / status / detail / reason to a standalone denial', () => {
    for (const json of [
      { code: 50300, msg: 'upstream unavailable', type: 'FORBIDDEN', correlation_id: 'c-1' },
      { code: 50300, msg: 'upstream unavailable', status: '403' },
      { code: 40001, msg: 'opaque', detail: 'forbidden' },
      { code: 40001, msg: 'opaque', reason: 'access denied' },
    ]) {
      for (const source of ['envelope', 'frame'] as const) {
        const o = decodeErrorEnvelope(json, source)
        assert.equal(o.kind, 'opaque_error', JSON.stringify(json))
        assert.deepEqual(envelopeFailureOf(o), { outcome: 'error' })
      }
      assert.equal(envelopeFailureOf(decodeErrorEnvelope(json, 'frame'))?.denialReason, undefined)
      assert.equal(decode(200, json).denialReason, undefined)
    }
  })

  test('message-phrased error-family envelope is classified error, never a denial', () => {
    const json = { code: 40082, msg: 'permission denied', correlation_id: 'c-2' }
    const o = decodeErrorEnvelope(json, 'envelope')
    assert.equal(o.kind, 'classified')
    assert.deepEqual(envelopeFailureOf(o), { outcome: 'error' })
    assert.equal(decode(200, json).denialReason, undefined)
  })

  test('veto monotonicity: a bare prose-only 2xx read is an untyped error, never a clean ok witness', () => {
    for (const json of [
      { message: 'You must be logged in to continue' },
      { msg: 'Session expired, please sign in again', timestamp: '2026-01-01T00:00:00Z' },
      { success: true, message: 'Not permitted for this workspace', data: null },
    ]) {
      for (const source of ['envelope', 'frame'] as const) {
        const o = decodeErrorEnvelope(json, source)
        assert.equal(o.kind, 'prose_only', JSON.stringify(json))
        // Prose is never a hit or a failure on its own: it mints no denial.
        assert.equal(envelopeHitOf(o), null)
        assert.equal(envelopeFailureOf(o), null)
      }
      const read = decode(200, json)
      assert.equal(read.outcome, 'error', JSON.stringify(json))
      assert.equal(read.denialReason, undefined)
      assert.equal(read.hasSubstantiveData, false)
      // A write's prose acknowledgement stays `ok`: its effect is proven by a readback, never by the ack.
      assert.equal(decode(200, json, false).outcome, 'ok', JSON.stringify(json))
    }
  })

  test('clean twins: a prose message beside payload, or a blank message, stays an ok read', () => {
    for (const json of [
      { message: 'Loaded', data: { id: 7, note: CANARY } },
      { id: 7, note: CANARY, message: 'Loaded' },
      { message: '  ', data: null },
    ]) {
      assert.equal(decodeErrorEnvelope(json, 'envelope').kind, 'none', JSON.stringify(json))
      assert.equal(decode(200, json).outcome, 'ok', JSON.stringify(json))
    }
  })

  test('a structured denial code is a classified hit with its typed reason', () => {
    const json = { success: false, code: 'FORBIDDEN', message: 'nope' }
    const o = decodeErrorEnvelope(json, 'envelope')
    assert.equal(o.kind, 'classified')
    const denial = {
      kind: 'forbidden',
      basis: 'structured_code',
      canonicalCode: 'FORBIDDEN',
      isTableCode: true,
    }
    assert.deepEqual(envelopeFailureOf(o), { outcome: 'denied', denial, denialReason: 'FORBIDDEN' })
    assert.deepEqual(classifyErrorEnvelope(json), {
      outcome: 'denied',
      denial,
      reason: 'FORBIDDEN',
      basis: 'code',
    })
    const d = decode(200, json)
    assert.equal(d.outcome, 'denied')
    assert.equal(d.denialReason, 'FORBIDDEN')
  })

  test('clean twin: Cloudbox-shaped success envelope with data stays ok', () => {
    const json = { code: 0, msg: '', data: { owner: 'alice', note: CANARY }, correlation_id: 'c-3' }
    assert.equal(decodeErrorEnvelope(json, 'envelope').kind, 'none')
    assert.equal(classifyErrorEnvelope(json), null)
    const d = decode(200, json)
    assert.equal(d.outcome, 'ok')
    assert.equal(d.hasSubstantiveData, true)
  })
})

describe('rest-envelope: ENVELOPE_SLOT_FOLD case folding', () => {
  test('PascalCase {Success:false, Data} is an error envelope, never ok', () => {
    const json = { Success: false, Data: { requestedId: 42 } }
    const o = decodeErrorEnvelope(json, 'envelope')
    assert.equal(o.kind, 'classified')
    const d = decode(200, json)
    assert.notEqual(d.outcome, 'ok')
    assert.equal(d.hasSubstantiveData, false)
    assert.equal(d.dataPayload, undefined)
  })

  test('colliding case variants keep the error signal (fail closed)', () => {
    const json = { Success: true, SUCCESS: false, Data: { requestedId: 42 } }
    assert.equal(decodeErrorEnvelope(json, 'envelope').kind, 'classified')
    assert.notEqual(decode(200, json).outcome, 'ok')
  })

  test('clean twin: PascalCase {Success:true, Data} stays ok and substantive', () => {
    const json = { Success: true, Data: { requestedId: 42, title: CANARY } }
    assert.equal(decodeErrorEnvelope(json, 'envelope').kind, 'none')
    const d = decode(200, json)
    assert.equal(d.outcome, 'ok')
    assert.equal(d.hasSubstantiveData, true)
  })
})

describe('rest-envelope: app-shaped HTTP-200 / HTTP-400 envelopes', () => {
  test('admapp-shaped HTTP-200 {status:"error"} is never ok; its success twin is', () => {
    assert.notEqual(
      decode(200, { status: 'error', message: 'Entry could not be read.' }).outcome,
      'ok',
    )
    const twin = decode(200, { status: 'success', data: { usr_id: 7, name: CANARY } })
    assert.equal(twin.outcome, 'ok')
    assert.equal(twin.hasSubstantiveData, true)
  })

  test('dolphapp-shaped HTTP-200 {code, msg, success:false} is error with no denial', () => {
    const json = {
      code: 30001,
      msg: 'user has no operation privilege',
      data: null,
      failed: true,
      success: false,
    }
    const d = decode(200, json)
    assert.equal(d.outcome, 'error')
    assert.equal(d.denialReason, undefined)
    assert.equal(d.hasSubstantiveData, false)
    const twin = decode(200, {
      code: 0,
      msg: 'success',
      data: { id: 3, name: CANARY },
      success: true,
      failed: false,
    })
    assert.equal(twin.outcome, 'ok')
    assert.equal(twin.hasSubstantiveData, true)
  })

  test('lemapp-shaped HTTP-400 app code outside the denial table is invalid, never denied', () => {
    const d = decode(400, { error: 'not_a_moderator' })
    assert.equal(d.outcome, 'invalid')
    assert.equal(d.denialReason, undefined)
  })

  test('stump-shaped HTTP-400 typed authorization code is a structured denial; HTTP 401 is a status denial', () => {
    const coded = decode(400, { error: 'UNAUTHORIZED' })
    assert.equal(coded.outcome, 'denied')
    assert.equal(coded.denialReason, 'UNAUTHORIZED')
    const status = decode(401, { message: 'Unauthorized' })
    assert.equal(status.outcome, 'denied')
    assert.equal(status.denialReason, 'http_401')
  })
})

describe('frame source: the dedicated frame outcome source', () => {
  test('a frame member decodes at the frame source with the same grammar as the HTTP envelope', () => {
    for (const json of [
      { Success: false, Data: { requestedId: 42 } },
      { code: 40004, msg: 'Object not exist', correlation_id: 'c-4' },
      { success: false, code: 'FORBIDDEN' },
      { ok: true, data: { id: 1 } },
      'scalar',
      [1, 2],
    ]) {
      const frame = decodeErrorEnvelope(json, 'frame')
      const body = decodeErrorEnvelope(json, 'envelope')
      assert.equal(frame.source, 'frame')
      assert.equal(frame.kind, body.kind, JSON.stringify(json))
      assert.deepEqual(envelopeHitOf(frame), envelopeHitOf(body))
    }
  })

  test('a status hint in an envelope denies at either source, but is no table code', () => {
    const json = { success: false, status: 403 }
    assert.equal(decodeErrorEnvelope(json, 'frame').kind, 'classified')
    for (const source of ['frame', 'envelope'] as const)
      assert.deepEqual(envelopeFailureOf(decodeErrorEnvelope(json, source)), {
        outcome: 'denied',
        denial: {
          kind: 'forbidden',
          basis: 'structured_code',
          canonicalCode: 'status_403',
          isTableCode: false,
        },
        denialReason: 'status_403',
      })
  })

  test('tuple frames: envelope members fail the tuple, opaque_error never mints a denial', () => {
    const pascal = decodeWsArrayReplyFrame(
      [null, 'r1', { Success: false, Data: { requestedId: 42 } }],
      OK_MEMBERS,
    )
    assert.notEqual(pascal.envelope.outcome, 'ok')
    assert.equal(pascal.substantive, false)
    const opaque = decodeWsArrayReplyFrame(
      ['r2', { code: 40004, msg: 'Object not exist' }],
      OK_MEMBERS,
    )
    assert.equal(opaque.envelope.outcome, 'error')
    assert.equal(opaque.envelope.denialReason, undefined)
    const denied = decodeWsArrayReplyFrame(
      ['r3', { success: false, code: 'FORBIDDEN' }],
      OK_MEMBERS,
    )
    assert.equal(denied.envelope.outcome, 'denied')
    assert.equal(denied.envelope.denialReason, 'FORBIDDEN')
  })

  test('clean twin: a tuple whose container member is a success envelope stays ok', () => {
    const d = decodeWsArrayReplyFrame(
      ['r4', { Success: true, Data: { requestedId: 42 } }],
      OK_MEMBERS,
    )
    assert.equal(d.envelope.outcome, 'ok')
    assert.equal(d.substantive, true)
  })
})
