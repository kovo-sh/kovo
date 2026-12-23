/**
 * W1-5: custody-attested auth sinks (`core/http/auth-sink-custody.ts`) and the structural bare navigation-directive Flight
 * row (`core/http/flight-row-classify.ts`) that replaced the `REDIRECT_PAYLOAD_KEYS` redirect-key vocabulary.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  type AuthSinkCustody,
  custodyAuthSinkBasis,
} from '../src/server/core/http/auth-sink-custody.ts'
import { bareNavigationDirective } from '../src/server/core/http/flight-row-classify.ts'
import { classifyNextActionResponse } from '../src/server/core/http/next-flight.ts'
import { decodeSocketIoResponse } from '../src/server/protocol/codecs/socketio.ts'
import { decodeProtocolResponse } from '../src/server/protocol/operation-ir.ts'

const ORIGIN = 'https://app-a.test'
const FLIGHT = { 'content-type': 'text/x-component' }
const ACTION_REQ = { 'next-action': 'a'.repeat(40) }
const ROOT = '0:{"a":"$@1","f":"","b":"dev"}\n'

const custody = (over: Partial<AuthSinkCustody> = {}): AuthSinkCustody => ({
  requestOrigin: ORIGIN,
  verifiedLoginTargets: [],
  loginEntryRoutes: [],
  idpOrigins: [],
  anonControl: null,
  ...over,
})

const flightCls = (row: string, authSinks: AuthSinkCustody | null = null) =>
  classifyNextActionResponse({
    status: 200,
    headers: FLIGHT,
    body: `${ROOT}1:${row}\n`,
    requestHeaders: ACTION_REQ,
    requestOrigin: ORIGIN,
    authSinks,
  })

describe('bare navigation-directive Flight row (structural, no redirect-key vocabulary)', () => {
  test('{"name":"alice"} and other bare words stay data, never a redirect / error row', () => {
    for (const row of [
      { name: 'alice' },
      { name: 'login' },
      { to: 'signin' },
      { next: '../login' },
    ])
      assert.equal(bareNavigationDirective(row), null, JSON.stringify(row))
    assert.equal(flightCls('{"name":"alice"}'), 'success')
    assert.equal(flightCls('{"name":"login"}'), 'success')
  })

  test('a root-relative / absolute auth target is a directive whatever its member name', () => {
    assert.equal(bareNavigationDirective({ to: '/login' }), '/login')
    assert.equal(
      bareNavigationDirective({ url: `${ORIGIN}/login`, extra: null, hint: '' }),
      `${ORIGIN}/login`,
    )
    assert.equal(flightCls('{"to":"/login"}'), 'auth_redirect')
    assert.equal(flightCls('{"redirect":"/login","note":null}'), 'auth_redirect')
    assert.equal(flightCls(`{"goto":"${ORIGIN}/auth/signin"}`), 'auth_redirect')
  })

  test('network-path, non-http and mixed rows are never directives', () => {
    for (const row of [
      { to: '//evil.test/login' },
      { to: '/\\evil.test/login' },
      { to: 'javascript:alert(1)' },
      { to: 'http:login' },
      { to: '/login', user: { id: 7 } },
      { to: '/login', ok: false },
    ])
      assert.equal(bareNavigationDirective(row), null, JSON.stringify(row))
    // A served record beside a login link keeps its data semantics.
    assert.equal(flightCls('{"redirect":"/login","user":{"id":7}}'), 'success')
    // A non-auth directive is ordinary data.
    assert.equal(flightCls('{"to":"/dashboard"}'), 'success')
  })
})

describe('custody-attested auth sinks', () => {
  test('login custody routes match only GET on the exact origin + path', () => {
    const c = custody({
      verifiedLoginTargets: [{ origin: ORIGIN, method: 'GET', path: '/session/callback' }],
      loginEntryRoutes: [{ origin: ORIGIN, method: 'GET', path: '/welcome/enter' }],
    })
    assert.equal(custodyAuthSinkBasis('/session/callback', c), 'verified_login_target')
    assert.equal(custodyAuthSinkBasis(`${ORIGIN}/welcome/enter?next=%2F`, c), 'login_entry_route')
    assert.equal(custodyAuthSinkBasis('/welcome/enter/more', c), null)
    assert.equal(custodyAuthSinkBasis('https://app-b.test/welcome/enter', c), null)
    const post = custody({
      verifiedLoginTargets: [{ origin: ORIGIN, method: 'POST', path: '/session' }],
    })
    assert.equal(custodyAuthSinkBasis('/session', post), null)
  })

  test('an attested IdP origin counts only cross-origin; protocol grammar counts on any origin', () => {
    const c = custody({ idpOrigins: ['https://idp.test', ORIGIN] })
    assert.equal(custodyAuthSinkBasis('https://idp.test/any/page', c), 'idp_origin')
    assert.equal(custodyAuthSinkBasis('/orders/42', c), null)
    const authz =
      '/o/authorize?response_type=code&client_id=c&redirect_uri=https%3A%2F%2Fapp-a.test%2Fcb'
    assert.equal(custodyAuthSinkBasis(authz, custody()), 'auth_wire_grammar')
  })

  test('anonymous-control Location differential: anon bounced there, persona baseline served', () => {
    const anon = { status: 302, location: '/welcome/gate' }
    const c = custody({ anonControl: { anon, baseline: { status: 200, location: '' } } })
    assert.equal(custodyAuthSinkBasis(`${ORIGIN}/welcome/gate`, c), 'anon_control_location')
    assert.equal(custodyAuthSinkBasis('/welcome/other', c), null)
    // Persona baseline bounced too (or not served): no differential.
    for (const baseline of [
      { status: 302, location: '/welcome/gate' },
      { status: 500, location: '' },
    ])
      assert.equal(
        custodyAuthSinkBasis('/welcome/gate', custody({ anonControl: { anon, baseline } })),
        null,
      )
    // Anon was not a redirect.
    const notRedirect = custody({
      anonControl: {
        anon: { status: 200, location: '/welcome/gate' },
        baseline: { status: 200, location: '' },
      },
    })
    assert.equal(custodyAuthSinkBasis('/welcome/gate', notRedirect), null)
  })

  test('a non-canonical operation origin or non-http target attests nothing', () => {
    const c = custody({ requestOrigin: 'not a url', idpOrigins: ['https://idp.test'] })
    assert.equal(custodyAuthSinkBasis('https://idp.test/x', c), null)
    assert.equal(custodyAuthSinkBasis('javascript:alert(1)', custody()), null)
  })

  test('codecs read the custodied sinks: REST / Socket.IO 3xx and Flight directive rows', () => {
    const c = custody({
      anonControl: {
        anon: { status: 302, location: '/welcome/gate' },
        baseline: { status: 200, location: '' },
      },
    })
    const res = { status: 302, headers: { location: '/welcome/gate' } }
    const req = { origin: ORIGIN, method: 'GET', path: '/orders/42' }
    assert.equal(decodeProtocolResponse(req, res).outcome, 'ok')
    const denied = decodeProtocolResponse(req, { ...res, authSinks: c })
    assert.equal(denied.outcome, 'denied')
    assert.equal(denied.denialReason, 'auth_redirect')
    const sio = decodeSocketIoResponse({ ...res, authSinks: c }, { isReadOperation: true })
    assert.equal(sio.outcome, 'denied')
    assert.equal(flightCls('{"to":"/welcome/gate"}'), 'success')
    assert.equal(flightCls('{"to":"/welcome/gate"}', c), 'auth_redirect')
    // Positional floor without custody: root-relative /login still classifies cleanly.
    assert.equal(
      decodeProtocolResponse(req, { status: 302, headers: { location: '/login' } }).outcome,
      'denied',
    )
  })
})
