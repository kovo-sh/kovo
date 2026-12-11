/**
 * IdP-origin token-exchange allowance (`isAuthTokenExchangeRequest`): the token / discovery segment must be the
 * TERMINAL path segment. Sub-paths such as `/oauth/token/revoke` or `/api/token/delete` are active state changes on
 * the IdP and stay behind the `auth_origin_active_probe` deny.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { isAuthTokenExchangeRequest } from '../src/server/core/scope/policy-request-guards.ts'

const FORM = { 'content-type': 'application/x-www-form-urlencoded' }
const JSON_BODY = { 'content-type': 'application/json' }

describe('isAuthTokenExchangeRequest terminal token segment', () => {
  it('denies token sub-path actions on the IdP origin', () => {
    for (const path of [
      '/oauth/token/revoke',
      '/api/token/delete',
      '/oauth2/token/introspect',
      '/connect/token/x?y=1',
      '/.well-known/openid-configuration/extra',
    ]) {
      assert.equal(isAuthTokenExchangeRequest(path, 'POST', FORM), false, `POST ${path}`)
      assert.equal(isAuthTokenExchangeRequest(path, 'GET'), false, `GET ${path}`)
    }
  })

  it('keeps OAuth token exchange and OIDC discovery allowed', () => {
    assert.equal(isAuthTokenExchangeRequest('/oauth/token', 'POST', FORM), true)
    assert.equal(isAuthTokenExchangeRequest('/oauth2/token', 'POST', JSON_BODY), true)
    assert.equal(isAuthTokenExchangeRequest('/connect/token?client_id=a', 'POST', FORM), true)
    assert.equal(isAuthTokenExchangeRequest('/o/token/', 'POST', FORM), true)
    assert.equal(isAuthTokenExchangeRequest('/.well-known/openid-configuration', 'GET'), true)
  })

  it('still refuses non-exchange methods and body shapes on the terminal token path', () => {
    assert.equal(isAuthTokenExchangeRequest('/oauth/token', 'DELETE', FORM), false)
    assert.equal(
      isAuthTokenExchangeRequest('/oauth/token', 'POST', { 'content-type': 'text/plain' }),
      false,
    )
  })
})
