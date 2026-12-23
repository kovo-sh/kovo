/**
 * W1-5: the structural bare navigation-directive Flight row (`core/http/flight-row-classify.ts`) that replaced the
 * `REDIRECT_PAYLOAD_KEYS` redirect-key vocabulary.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  bareNavigationDirective,
  navigationMembers,
} from '../src/server/core/http/flight-row-classify.ts'
import { classifyNextActionResponse } from '../src/server/core/http/next-flight.ts'

const ORIGIN = 'https://app-a.test'
const FLIGHT = { 'content-type': 'text/x-component' }
const ACTION_REQ = { 'next-action': 'a'.repeat(40) }
const ROOT = '0:{"a":"$@1","f":"","b":"dev"}\n'

const flightCls = (row: string) =>
  classifyNextActionResponse({
    status: 200,
    headers: FLIGHT,
    body: `${ROOT}1:${row}\n`,
    requestHeaders: ACTION_REQ,
    requestOrigin: ORIGIN,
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
    // A non-auth directive is ordinary data.
    assert.equal(flightCls('{"to":"/dashboard"}'), 'success')
  })

  test('pmr-7d94c2ebb4e5: a mixed row with an auth-sink navigation member fails closed, never served data', () => {
    // Probe side: a same-origin login redirect beside echoed public state is never `success` (nor a denial).
    assert.equal(flightCls('{"redirect":"/sign-in","plan":"enterprise","seats":25}'), 'rsc_error')
    assert.equal(flightCls('{"redirect":"/login","user":{"id":7}}'), 'rsc_error')
    assert.equal(flightCls(`{"next":"${ORIGIN}/auth/signin","ok":true}`), 'rsc_error')
    assert.deepEqual(navigationMembers({ a: ' /login ', b: 'login', c: '//x.test/login', d: 3 }), [
      '/login',
    ])
    // Mixed rows whose navigation members are non-auth pages, bare words or cross-origin stay data.
    assert.equal(flightCls('{"href":"/dashboard","plan":"enterprise"}'), 'success')
    assert.equal(flightCls('{"name":"login","plan":"enterprise"}'), 'success')
    assert.equal(flightCls('{"href":"https://other.test/login","plan":"enterprise"}'), 'success')
    // An explicit in-band auth denial beside the link stays a denial (the control-side reading is unchanged).
    assert.equal(flightCls('{"redirect":"/login","unauthorized":true}'), 'rsc_auth_denial')
    // Control side: an explicit-success mixed auth-link row still vetoes a sibling denial row (contradictory stream).
    assert.equal(
      flightCls('{"ok":true,"next":"/login","plan":"pro"}\n2:{"error":"Unauthorized"}'),
      'rsc_error',
    )
    assert.equal(flightCls('{"success":true,"to":"/sign-in","n":1}\n2:"UNAUTHORIZED"'), 'rsc_error')
  })
})
