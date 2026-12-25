/**
 * pmr-181fc84e1fac / pmr-c58a11b29253: auth-redirect classification has exactly one path, the canonical positional floor
 * plus auth wire grammar (`isAuthRedirectTarget`). The hollow optional `authSinks` custody seam (no production producer,
 * silent positional fallback when unset) is gone: a stray `authSinks` member on a response is never read by any codec.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import * as authSinkModule from '../src/server/core/http/auth-sink-custody.ts'
import { classifyNextActionResponse } from '../src/server/core/http/next-flight.ts'
import { decodeSocketIoResponse } from '../src/server/protocol/codecs/socketio.ts'
import { decodeProtocolResponse } from '../src/server/protocol/operation-ir.ts'

const ORIGIN = 'https://app-a.test'
const REQ = { origin: ORIGIN, method: 'GET', path: '/orders/42' }
/** The custody shape the deleted seam read: an anon-control bounce to a non-positional page. */
const STRAY_CUSTODY = {
  requestOrigin: ORIGIN,
  verifiedLoginTargets: [{ origin: ORIGIN, method: 'GET', path: '/welcome/gate' }],
  loginEntryRoutes: [{ origin: ORIGIN, method: 'GET', path: '/welcome/gate' }],
  idpOrigins: [],
  anonControl: {
    anon: { status: 302, location: '/welcome/gate' },
    baseline: { status: 200, location: '' },
  },
}

test('auth-sink module exports only the live wire-grammar classifier', () => {
  assert.deepEqual(Object.keys(authSinkModule).sort(), ['authWireGrammarSink'])
})

test('a stray authSinks member never widens REST / Socket.IO 3xx auth-redirect classification', () => {
  const res = { status: 302, headers: { location: '/welcome/gate' }, authSinks: STRAY_CUSTODY }
  assert.equal(decodeProtocolResponse(REQ, res).outcome, 'ok')
  assert.notEqual(
    decodeSocketIoResponse(res, { isReadOperation: true, ackIds: [] }).outcome,
    'denied',
  )
})

test('a stray authSinks member never turns a Flight directive row into an auth redirect', () => {
  const input = {
    status: 200,
    headers: { 'content-type': 'text/x-component' },
    body: '0:{"a":"$@1","f":"","b":"dev"}\n1:{"to":"/welcome/gate"}\n',
    requestHeaders: { 'next-action': 'a'.repeat(40) },
    requestOrigin: ORIGIN,
    authSinks: STRAY_CUSTODY,
  }
  assert.equal(classifyNextActionResponse(input), 'success')
})

test('the canonical positional floor and auth wire grammar still classify', () => {
  for (const location of [
    '/login',
    '/o/authorize?response_type=code&client_id=c&redirect_uri=https%3A%2F%2Fapp-a.test%2Fcb',
  ]) {
    const d = decodeProtocolResponse(REQ, { status: 302, headers: { location } })
    assert.equal(d.outcome, 'denied', location)
    assert.equal(d.denialReason, 'auth_redirect', location)
  }
})
