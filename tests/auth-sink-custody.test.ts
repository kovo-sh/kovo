/**
 * `authWireGrammarSink` (core/http/auth-sink-custody.ts): the one live auth-sink classifier for redirect targets. A
 * target is an auth sink by protocol grammar alone — an RFC 6749 / OIDC authorization request or a SAML 2.0 message —
 * on any origin, resolved against the request origin. Path spelling never makes a sink: a docs page under an `auth`
 * path stays data, and a renamed authorization endpoint still classifies.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { authWireGrammarSink } from '../src/server/core/http/auth-sink-custody.ts'

const BASE = 'https://app-a.test/'
const AUTHZ_QUERY = 'response_type=code&client_id=c&redirect_uri=https%3A%2F%2Fapp-a.test%2Fcb'
const SAML_VALUE = encodeURIComponent(Buffer.from('<samlp:AuthnRequest/>').toString('base64'))

test('OAuth 2.0 authorization requests are sinks on any origin and under any path', () => {
  for (const target of [
    `https://idp.test/o/authorize?${AUTHZ_QUERY}`,
    `/renamed/entry?${AUTHZ_QUERY}`,
    `//idp-b.test/x?${AUTHZ_QUERY}`,
    `https://idp.test/a?response_type=${encodeURIComponent('code id_token')}&client_id=c`,
  ]) {
    assert.equal(authWireGrammarSink(target, BASE), true, target)
  }
})

test('SAML 2.0 redirect-binding messages are sinks', () => {
  for (const name of ['SAMLRequest', 'SAMLResponse', 'SAMLart']) {
    const target = `https://idp.test/sso?${name}=${SAML_VALUE}&RelayState=r`
    assert.equal(authWireGrammarSink(target, BASE), true, name)
  }
})

test('path spelling alone never makes a sink', () => {
  for (const target of [
    '/docs/auth/login',
    '/login',
    '/auth/oauth/authorize',
    'https://idp.test/saml/sso',
    `${BASE}signin?next=%2Forders`,
  ]) {
    assert.equal(authWireGrammarSink(target, BASE), false, target)
  }
})

test('malformed or ambiguous grammar fails closed', () => {
  for (const target of [
    // client_id missing, unregistered response type, repeated response_type (RFC 6749 §3.1)
    '/authorize?response_type=code',
    '/authorize?response_type=ticket&client_id=c',
    '/authorize?response_type=code&response_type=token&client_id=c',
    // two SAML messages at once, non-base64 SAML payload
    `/sso?SAMLRequest=${SAML_VALUE}&SAMLResponse=${SAML_VALUE}`,
    '/sso?SAMLRequest=%3Cnot-base64%3E',
    // non-http(s) schemes and unparseable targets
    `mailto:ops@app-a.test?${AUTHZ_QUERY}`,
    'http://[::1',
  ]) {
    assert.equal(authWireGrammarSink(target, BASE), false, target)
  }
})

test('an authorization response (code / error callback) is not an auth-redirect sink', () => {
  for (const target of ['/cb?code=x&state=y', '/cb?error=access_denied&state=y']) {
    assert.equal(authWireGrammarSink(target, BASE), false, target)
  }
})
