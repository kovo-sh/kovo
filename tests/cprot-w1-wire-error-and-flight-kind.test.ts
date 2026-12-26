/**
 * cprot-w1: the one wire error classifier (`protocol/wire-error.ts`) and the Flight dead-session signal, driven through
 * the real `decodeProtocolRequest` / `decodeProtocolResponse` / `foldOutcome` entry points (no mocks). Each rejecting
 * dead-session case sits beside the authorization refusal that must stay a refusal control.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { readNextActionResponse } from '../src/server/core/http/next-flight.ts'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
  type ProtocolRequestInput,
} from '../src/server/protocol/operation-ir.ts'
import type {
  DenialEvidence,
  HostCeilingFacts,
  OutcomeFacts,
} from '../src/server/protocol/operation-types.ts'
import { mergeDenials } from '../src/server/protocol/wire-error.ts'
import { foldOutcome } from '../src/server/protocol/wire-outcome.ts'

const denialKindOfDecoded = (d: OutcomeFacts | HostCeilingFacts) =>
  d.outcome === 'denied' ? d.denial.kind : null
const ORIGIN = 'https://app-a.test'
const ACTION = 'a'.repeat(40)
const FLIGHT = { 'content-type': 'text/x-component' }
const flight = (row: string): string => `0:{"a":"$@1"}\n1:${row}`

const ACTION_REQ: ProtocolRequestInput = {
  origin: ORIGIN,
  method: 'POST',
  path: '/docs',
  headers: { 'next-action': ACTION, 'content-type': 'text/plain;charset=UTF-8' },
  body: '["doc-1"]',
}
const action = (row: string) =>
  decodeProtocolResponse(ACTION_REQ, { status: 200, headers: FLIGHT, body: flight(row) })
const foldAction = (row: string) =>
  foldOutcome({
    method: 'POST',
    pathAndQuery: '/docs',
    origin: ORIGIN,
    status: 200,
    requestHeaders: ACTION_REQ.headers!,
    requestBody: '["doc-1"]',
    responseHeaders: FLIGHT,
    responseBody: flight(row),
  }).kind

describe('Flight denial kind: a dead session is never an authorization refusal', () => {
  const DEAD = [
    'E{"digest":"NEXT_HTTP_ERROR_FALLBACK;401"}',
    'E{"message":"UNAUTHORIZED"}',
    '{"status":401}',
    '{"status":"401","error":"x"}',
    '{"unauthorized":true}',
    '{"authenticated":false}',
    '{"code":"SESSION_EXPIRED"}',
    '{"error":{"status":401}}',
    '{"error":{"status":403,"code":"SESSION_EXPIRED"}}',
    '{"errors":[{"code":"FORBIDDEN"},{"code":"UNAUTHENTICATED"}]}',
    '{"serverError":"Unauthorized"}',
    '"UNAUTHENTICATED"',
  ]
  const REFUSED = [
    'E{"digest":"NEXT_HTTP_ERROR_FALLBACK;403"}',
    'E{"message":"Forbidden"}',
    '{"status":403}',
    '{"forbidden":true}',
    '{"authorized":false}',
    '{"code":"PERMISSION_DENIED"}',
    '{"error":{"code":"FORBIDDEN"}}',
    '{"serverError":"Forbidden"}',
    '"FORBIDDEN"',
  ]
  for (const [rows, kind] of [
    [DEAD, 'unauthenticated'],
    [REFUSED, 'forbidden'],
  ] as const)
    for (const row of rows)
      test(`${kind}: ${row}`, () => {
        const d = action(row)
        assert.equal(d.transport, 'next-action')
        assert.equal(d.outcome, 'denied')
        assert.equal(d.denial.basis, 'rsc_auth_denial') // the class itself never changes
        assert.equal(denialKindOfDecoded(d), kind)
        assert.equal(foldAction(row), kind)
      })

  test('a dead-session frame beside a forbidden one wins in either order', () => {
    const [f403, f401] = [REFUSED[0]!, DEAD[0]!]
    for (const [a, b] of [
      [f403, f401],
      [f401, f403],
    ])
      assert.equal(
        readNextActionResponse({ status: 200, headers: FLIGHT, body: `1:${a}\n2:${b}` }).denialKind,
        'unauthenticated',
      )
  })

  test('an HTTP 401 carrying a forbidden-looking digest is a dead session', () => {
    const at = (status: number) =>
      readNextActionResponse({ status, headers: FLIGHT, body: flight(REFUSED[0]!) }).denialKind
    assert.equal(at(401), 'unauthenticated')
    assert.equal(at(403), 'forbidden')
  })

  test('clean twins: served data and a login redirect keep their reading', () => {
    const ok = action('{"id":"doc-1","title":"t"}')
    assert.equal(ok.outcome, 'ok')
    assert.equal(denialKindOfDecoded(ok), null)
    const login = readNextActionResponse({
      status: 303,
      headers: { 'x-action-redirect': '/en-US/login;replace' },
      requestOrigin: ORIGIN,
    })
    assert.deepEqual(login, { cls: 'auth_redirect', denialKind: 'unauthenticated' })
  })
})

const ws = (json: unknown) =>
  decodeProtocolResponse(
    { method: 'WS', path: '/ws', body: '{"type":"doc.get","id":"d1"}' },
    { status: 101, body: JSON.stringify(json) },
  )

describe('compound WebSocket frame types', () => {
  test('a refusal key scoped by `auth` stays a refusal', () => {
    for (const type of ['auth:access_denied', 'auth:forbidden', 'auth.permission_denied']) {
      const d = ws({ type })
      assert.equal(d.outcome, 'denied', type)
      assert.equal(denialKindOfDecoded(d), 'forbidden', type)
    }
  })
  test('a dead-session compound type never reads as a refusal', () => {
    for (const type of [
      'login_forbidden',
      'login:access_denied',
      'session:forbidden',
      'error:401:forbidden',
      'sign_in_required:forbidden',
      'token_invalid:access_denied',
      'auth:session:forbidden',
      'auth_required',
      'invalid_session',
    ]) {
      const d = ws({ type })
      assert.equal(d.outcome, 'denied', type)
      assert.equal(denialKindOfDecoded(d), 'unauthenticated', type)
    }
  })
})

describe('several denials merge whatever their wire order', () => {
  const codes = ['FORBIDDEN', 'UNAUTHENTICATED']
  const kinds = (decode: (order: string[]) => Parameters<typeof denialKindOfDecoded>[0]) =>
    [codes, codes.toReversed()].map(o => denialKindOfDecoded(decode(o)))
  const BOTH = ['unauthenticated', 'unauthenticated']

  test('REST errors[], WS frames, WS tuples and Socket.IO packets', () => {
    const rest = kinds(o =>
      decodeProtocolResponse(
        { method: 'GET', path: '/api/docs/1' },
        { status: 200, body: JSON.stringify({ errors: o.map(code => ({ code })) }) },
      ),
    )
    assert.deepEqual(rest, BOTH)
    assert.deepEqual(
      kinds(o => ws({ frames: o.map(code => ({ error: { code } })) })),
      BOTH,
    )
    assert.deepEqual(
      kinds(o => ws(o.map(code => ({ error: { code } })))),
      BOTH,
    )
    const sio = kinds(o =>
      decodeProtocolResponse(
        {
          method: 'POST',
          path: '/socket.io/?EIO=4&transport=polling&sid=s',
          body: '42["get","d1"]',
        },
        { status: 200, body: o.map(code => `42["r",{"error":{"code":"${code}"}}]`).join('\x1e') },
      ),
    )
    assert.deepEqual(sio, BOTH)
  })

  test('all-refusal sets keep the first denial (clean refusal control)', () => {
    const refusal = (canonicalCode: string): { readonly denial: DenialEvidence } => ({
      denial: { kind: 'forbidden', basis: 'message_code', canonicalCode },
    })
    const [first, second] = [refusal('ACCESS_DENIED'), refusal('FORBIDDEN')]
    assert.equal(mergeDenials([first, second]), first)
  })
})

test('HTTP preamble: WS and Socket.IO read a login redirect and a status refusal alike', () => {
  for (const req of [
    { method: 'WS', path: '/ws' },
    { method: 'GET', path: '/socket.io/?EIO=4&transport=polling' },
  ]) {
    const at = (status: number, headers = {}) => {
      const d = decodeProtocolResponse(decodeProtocolRequest(req), { status, headers })
      return [d.outcome, d.outcome === 'denied' ? d.denial : undefined]
    }
    assert.deepEqual(at(302, { location: '/login' }), [
      'denied',
      { kind: 'unauthenticated', basis: 'auth_redirect' },
    ])
    assert.deepEqual(at(302, { location: '/home' }), ['error', undefined])
    assert.deepEqual(at(403), ['denied', { kind: 'forbidden', basis: 'http_status' }])
    assert.deepEqual(at(404), ['not_found', undefined])
  }
})
