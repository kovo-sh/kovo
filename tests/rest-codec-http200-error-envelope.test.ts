/**
 * REST codec: an HTTP 200 bare `{ code, msg }` envelope whose integer `code` is in the HTTP 4xx/5xx family (`403`,
 * `40001`, `50008`) and whose `data` is absent / null / empty decodes as a non-`ok` outcome with no substantive data,
 * so a canary echoed only inside `msg` never reads as a data leak. Success-shaped codes (`0`, `200`, `20000`) and
 * envelopes carrying substantive `data` or record fields stay `ok`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { classifyErrorEnvelope, decodeRestResponse } from '../src/server/protocol/codecs/rest.ts'

const CANARY = 'kovo_tc_9f3a1c7e'

function decode200(json: unknown) {
  return decodeRestResponse(
    {
      status: 200,
      headers: { 'content-type': 'application/json' },
      bodyText: JSON.stringify(json),
      json,
    },
    { isReadOperation: true },
  )
}

describe('rest codec: HTTP 200 JSON error envelope', () => {
  test('error-family code with message and no data is an error, never ok', () => {
    for (const json of [
      { code: 40001, msg: 'opaque failure text' },
      { code: 50008, message: 'opaque failure text', data: null },
      { code: 40020, msg: 'opaque', data: {} },
      { Code: 40004, Msg: 'opaque' },
    ]) {
      const d = decode200(json)
      assert.notEqual(d.outcome, 'ok', JSON.stringify(json))
      assert.equal(d.hasSubstantiveData, false)
      assert.equal(d.dataPayload, undefined)
    }
  })

  test('error-family envelope with denial text in msg is never ok', () => {
    const d = decode200({ code: 40001, msg: 'forbidden' })
    assert.notEqual(d.outcome, 'ok')
    assert.equal(d.hasSubstantiveData, false)
  })

  test('canary only inside msg of an error envelope is not a data payload', () => {
    for (const json of [
      { code: 403, data: null, msg: CANARY },
      { code: 40001, data: null, msg: CANARY },
    ]) {
      const d = decode200(json)
      assert.notEqual(d.outcome, 'ok')
      assert.equal(d.hasSubstantiveData, false)
      assert.equal(d.dataPayload, undefined)
    }
  })

  test('error-family arm is error only: sibling status / type / detail / reason never mint a denial', () => {
    for (const json of [
      { code: 50300, msg: 'upstream signer unavailable', status: '403' },
      { code: 50300, msg: 'upstream signer unavailable', type: 'FORBIDDEN' },
      { code: 40001, msg: 'opaque', detail: 'forbidden' },
      { code: 40001, msg: 'opaque', reason: 'access denied' },
      { code: 40001, message: '', msg: 'forbidden' },
    ]) {
      const d = decode200(json)
      assert.equal(d.outcome, 'error', JSON.stringify(json))
      assert.equal(d.hasSubstantiveData, false)
      assert.equal(classifyErrorEnvelope(json)?.outcome, 'error')
    }
  })

  test('success-shaped envelopes stay ok and substantive', () => {
    const tp = decode200({ code: 0, data: { secret: CANARY } })
    assert.equal(tp.outcome, 'ok')
    assert.equal(tp.hasSubstantiveData, true)
    assert.deepEqual(tp.dataPayload, { code: 0, data: { secret: CANARY } })
    for (const json of [
      { code: 200, data: { id: 7 } },
      { code: 40001, msg: 'x', data: { id: 7 } },
      { id: 42, status: 1 },
      { id: 42, code: 40001, msg: 'record field named code' },
    ]) {
      const d = decode200(json)
      assert.equal(d.outcome, 'ok', JSON.stringify(json))
      assert.equal(d.hasSubstantiveData, true)
    }
  })

  test('success-family or messageless codes are not error envelopes', () => {
    for (const json of [
      { code: 0, msg: 'success' },
      { code: 200, msg: 'success' },
      { code: 20000, msg: 'success' },
      { code: 1001, msg: 'done' },
      { code: 40001 },
      { code: 40001, msg: '' },
      { code: '40001', msg: 'string code' },
      { code: 40001.5, msg: 'non-integer' },
    ])
      assert.equal(classifyErrorEnvelope(json), null, JSON.stringify(json))
  })

  test('scalar tracing metadata (correlation_id / request_id / trace_id) keeps an error envelope bare', () => {
    const auth = decode200({ code: 401, msg: 'login required', correlation_id: 'abc-123' })
    assert.equal(auth.outcome, 'denied')
    assert.deepEqual(auth.denial, {
      kind: 'unauthenticated',
      basis: 'structured_code',
      canonicalCode: 'code_401',
      isTableCode: false,
    })
    assert.equal(auth.hasSubstantiveData, false)
    assert.equal(auth.dataPayload, undefined)
    assert.equal(
      classifyErrorEnvelope({ code: 401, msg: 'login required', correlation_id: 'abc-123' })?.basis,
      'code',
    )
    for (const json of [
      { code: 401, msg: 'x', request_id: 'r-1' },
      { code: 403, msg: 'x', 'Trace-Id': 't-1', timestamp: 1765800000 },
      { code: 403, message: 'x', traceID: 't-1' },
    ])
      assert.equal(decode200(json).outcome, 'denied', JSON.stringify(json))
  })

  test('error-family code with denial wording and correlation_id is error (msg text never mints a denial)', () => {
    const json = { code: 40082, msg: 'permission denied', correlation_id: 'abc-123' }
    const d = decode200(json)
    assert.equal(d.outcome, 'error')
    assert.equal(d.hasSubstantiveData, false)
    assert.equal(d.dataPayload, undefined)
  })

  test('clean twin: canary only in msg beside correlation_id is never a data leak', () => {
    for (const json of [
      { code: 401, msg: CANARY, correlation_id: 'abc-123' },
      { code: 40001, msg: CANARY, data: null, request_id: 'r-1' },
    ]) {
      const d = decode200(json)
      assert.notEqual(d.outcome, 'ok', JSON.stringify(json))
      assert.equal(d.hasSubstantiveData, false)
      assert.equal(d.dataPayload, undefined)
    }
  })

  test('tracing metadata never hides payload: data, record fields, and object-valued ids stay ok', () => {
    for (const json of [
      { code: 0, data: { secret: CANARY }, correlation_id: 'abc-123' },
      { code: 401, msg: 'x', correlation_id: { secret: CANARY } },
      { id: 42, code: 401, msg: 'record field named code', request_id: 'r-1' },
      { code: 401, msg: 'x', user_id: 7 },
      { code: 403, msg: 'x', correlation_id: 'c-1', data_: CANARY },
      { code: 403, msg: 'x', '-Data': CANARY },
    ]) {
      const d = decode200(json)
      assert.equal(d.outcome, 'ok', JSON.stringify(json))
      assert.equal(d.hasSubstantiveData, true)
    }
  })

  test('a separator-spelled status member is metadata only and never mints an outcome', () => {
    assert.equal(classifyErrorEnvelope({ status_code: 403, message: 'x' }), null)
    assert.equal(classifyErrorEnvelope({ status_code: 200, code: 0, msg: 'success' }), null)
  })
})
