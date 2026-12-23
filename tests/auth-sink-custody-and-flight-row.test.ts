/**
 * W1-5: the structural bare navigation-directive Flight row (`core/http/flight-row-classify.ts`) that replaced the
 * `REDIRECT_PAYLOAD_KEYS` redirect-key vocabulary.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { bareNavigationDirective } from '../src/server/core/http/flight-row-classify.ts'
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
    // A served record beside a login link keeps its data semantics.
    assert.equal(flightCls('{"redirect":"/login","user":{"id":7}}'), 'success')
    // A non-auth directive is ordinary data.
    assert.equal(flightCls('{"to":"/dashboard"}'), 'success')
  })
})
