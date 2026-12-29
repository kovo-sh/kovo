/**
 * `classifyTypedDenialEnvelope` (`typed-denial-envelope.ts`): the one clean typed-denial reading of a `2xx` reply. The
 * bare REST / WebSocket envelope credits an exact table code and nothing that may be a record; a dead session wins over
 * a refusal in both the classifier and the REST codec, whatever slot and order the two codes come in.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { classifyErrorEnvelope, decodeRestResponse } from '../src/server/protocol/codecs/rest.ts'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
} from '../src/server/protocol/operation-ir.ts'
import {
  classifyTypedDenialEnvelope,
  type TypedDenialEnvelope,
} from '../src/server/protocol/typed-denial-envelope.ts'

const JSON_TYPE = 'application/json; charset=utf-8'
const raw = (
  json: unknown,
  contentType = JSON_TYPE,
  bodyText = JSON.stringify(json),
  transport: 'rest' | 'ws' = 'rest',
): TypedDenialEnvelope =>
  classifyTypedDenialEnvelope(transport, json, { kind: 'raw_reply', bodyText, contentType })
const POSITIVE = { status: 'error', errorCode: 'FORBIDDEN', errorMessage: 'Not allowed' }
const CLEAN = {
  kind: 'clean_denial',
  denial: 'forbidden',
  grammar: 'envelope',
  codeBasis: 'table_code',
}

describe('bare REST / WebSocket envelope', () => {
  test('TP: a typed refusal that serves nothing is clean, on both transports, from its raw reply only', () => {
    for (const json of [
      POSITIVE,
      { ok: false, error: { code: 'FORBIDDEN' } },
      { success: false, code: 'ACCESS_DENIED', message: 'no', data: null, request_id: 'r-1' },
      { error: 'forbidden' },
      { err: { errorCode: 'FORBIDDEN', httpStatus: 403 } },
      { errors: [{ code: 'FORBIDDEN', message: 'no' }] },
    ]) {
      for (const transport of ['rest', 'ws'] as const) {
        const read = raw(json, JSON_TYPE, JSON.stringify(json), transport)
        assert.deepEqual(read, CLEAN, JSON.stringify(json))
        // A decoded value shows neither a repeated key nor the media type.
        assert.equal(classifyTypedDenialEnvelope(transport, json).kind, 'untyped')
      }
    }
  })

  test('FP: a record, a served value or a contradiction beside the code never credits', () => {
    const cases: readonly (readonly [unknown, TypedDenialEnvelope['kind']])[] = [
      [{ id: 1, status: 'error', code: 'FORBIDDEN', title: 'Job failed' }, 'untyped'],
      [{ status: 'error', code: 'FORBIDDEN', path: '/hook' }, 'untyped'],
      [{ status: 'error', code: 'FORBIDDEN', timestamp: 1_700_000_000 }, 'untyped'],
      [{ status: 'error', errorMessage: 'Forbidden' }, 'untyped'],
      [{ ok: false, code: 'FORBIDDEN', value: { secret: 's' } }, 'partial_data'],
      [{ status: 'error', code: 'FORBIDDEN', value: [] }, 'partial_data'],
      [{ error: { code: 'FORBIDDEN' }, result: 'secret' }, 'partial_data'],
      [{ ok: false, error: 'FORBIDDEN', payload: false }, 'partial_data'],
      [{ ok: false, error: 'FORBIDDEN', user: { secret: 's' } }, 'untyped'],
      [{ ok: false, error: 'FORBIDDEN', details: [{ secret: 's' }] }, 'untyped'],
      [{ ok: false, error: { code: 'FORBIDDEN', user: { secret: 's' } } }, 'untyped'],
      [{ ok: true, error: 'FORBIDDEN' }, 'untyped'],
      [{ status: 200, error: 'FORBIDDEN' }, 'untyped'],
      [{ status: 'error', code: 'FORBIDDEN', errorCode: 'NOT_FOUND' }, 'untyped'],
      [{ status: 'error', code: 'FORBIDDEN', Code: 'OK' }, 'untyped'],
      [{ errors: [{ code: 'FORBIDDEN' }, { message: 'other' }] }, 'untyped'],
      [{ ok: false, statusCode: 403 }, 'untyped'],
      [{ code: 'FORBIDDEN', message: 'a row of a code catalogue' }, 'untyped'],
      [[POSITIVE], 'untyped'],
    ]
    for (const [json, kind] of cases) assert.equal(raw(json).kind, kind, JSON.stringify(json))
  })

  test('title / path / instance / timestamp count only under a declared application/problem+json', () => {
    const problem = { type: 'about:blank', title: 'Forbidden', status: 403, code: 'FORBIDDEN' }
    assert.deepEqual(raw(problem, 'Application/Problem+JSON; charset=utf-8'), CLEAN)
    assert.equal(raw(problem).kind, 'untyped')
    assert.equal(classifyTypedDenialEnvelope('rest', problem).kind, 'untyped')
  })

  test('FP: a repeated key at any depth, or a cut body, of the raw reply is untyped', () => {
    const last = { status: 'error', code: 'FORBIDDEN', value: null }
    const twice = '{"status":"error","code":"FORBIDDEN","value":{"secret":"s"},"value":null}'
    assert.equal(raw(last).kind, 'clean_denial')
    assert.equal(raw(last, JSON_TYPE, twice).kind, 'untyped')
    assert.equal(
      raw(last, JSON_TYPE, '{"ok":false,"error":{"code":"NOPE","code":"FORBIDDEN"}}').kind,
      'untyped',
    )
    assert.equal(raw(last, JSON_TYPE, '{"status":"error","code":"FORBIDDEN"').kind, 'untyped')
  })
})

test('a dead session wins over a refusal in the classifier and the REST codec alike', () => {
  for (const json of [
    { status: 'error', errorCode: 'UNAUTHORIZED' },
    { status: 'error', code: 'FORBIDDEN', errorCode: 'UNAUTHORIZED' },
    { status: 'error', errorCode: 'UNAUTHORIZED', code: 'FORBIDDEN' },
    { status: 'error', code: 'UNAUTHORIZED', errorCode: 'FORBIDDEN' },
    { ok: false, code: 'FORBIDDEN', err: 'UNAUTHORIZED' },
    { ok: false, code: 'FORBIDDEN', error: { code: 'SESSION_EXPIRED' } },
    { ok: false, code: 'FORBIDDEN', err: { code: 'SESSION_EXPIRED' } },
    { ok: false, code: 'FORBIDDEN', httpStatus: 401 },
  ]) {
    const env = raw(json)
    assert.equal(env.kind === 'clean_denial' && env.denial, 'unauthenticated', JSON.stringify(json))
    const hit = classifyErrorEnvelope(json)
    assert.equal(hit?.outcome === 'denied' && hit.denial.kind, 'unauthenticated')
  }
  // The same two codes in a `400` body: the codec's status-less reading agrees.
  const json = { code: 'FORBIDDEN', errorCode: 'UNAUTHORIZED' }
  const d = decodeRestResponse(
    { status: 400, headers: {}, bodyText: JSON.stringify(json), json },
    { isReadOperation: true },
  )
  assert.equal(d.outcome === 'denied' && d.denial.kind, 'unauthenticated')
})

describe('JSON-RPC', () => {
  const read = (json: unknown) => classifyTypedDenialEnvelope('jsonrpc', json)
  const error = { code: -32000, message: 'no', data: { code: 'FORBIDDEN' } }
  test('TP: a 1.0 reply whose result is null is clean, and a numeric status is only a hint', () => {
    const clean = { ...CLEAN, grammar: 'protocol' }
    assert.deepEqual(read({ result: null, error, id: 1 }), clean)
    assert.deepEqual(read({ jsonrpc: '2.0', result: null, error, id: 1 }), clean)
    assert.deepEqual(read({ jsonrpc: '2.0', error: { code: 403, message: 'no' }, id: 1 }), {
      ...clean,
      codeBasis: 'transport_status_hint',
    })
  })
  test('FP: a served result, an unversioned non-1.0 body and a stray member never credit', () => {
    assert.equal(read({ result: [], error, id: 1 }).kind, 'partial_data')
    assert.equal(read({ error, id: 1 }).kind, 'untyped')
    assert.equal(read({ jsonrpc: '1.5', result: null, error, id: 1 }).kind, 'untyped')
    assert.equal(read({ result: null, error, id: 1, user: 'u' }).kind, 'untyped')
  })
})

test('a per-item 207 / 208 REST refusal stays denied for vetoes but names no creditable code', () => {
  const op = decodeProtocolRequest({
    origin: 'https://app-a.example.test',
    method: 'GET',
    path: '/a',
  })
  const at = (status: number) =>
    decodeProtocolResponse(op, {
      status,
      headers: { 'content-type': JSON_TYPE },
      body: JSON.stringify(POSITIVE),
    })
  const whole = at(200)
  assert.ok(whole.outcome === 'denied')
  assert.equal(whole.denial.basis, 'structured_code')
  for (const status of [207, 208]) {
    const d = at(status)
    assert.ok(d.outcome === 'denied', String(status))
    assert.deepEqual(d.denial, { kind: 'forbidden', basis: 'transport_envelope' })
  }
})
