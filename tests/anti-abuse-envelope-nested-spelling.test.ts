// @kernel
/**
 * Body-token readback, nested spellings (@kernel, R3-05 provenance): a readback reaching the principal (or control
 * user id) only through a second percent-unescape or a decode of a decode (base64 of an escape, base64 of base64, hex
 * of base64), or keeping a malformed escape, is a token-ignoring route: it answers the host negative control alike, so
 * body-token liveness never credits. The shared decoder still vetoes the principal on a token-bound route (defense in
 * depth). A `/me` readback, or an opaque singly escaped value, confirms only when its route refuses the control.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'
import {
  attestPrincipalValue,
  freezeObservedAuthCustodyFacts,
} from '../src/server/core/http/auth-custody-facts.ts'
import { evaluateAntiAbuseParity, type AntiAbuseExchange } from '../src/server/kernel/index.ts'
import { readbackPair, type ReadbackRoute } from './helpers/anti-abuse-negative-control.ts'

const ORIGIN = 'https://auth.example.test'
const LOGIN = '/api/v1/auth/login'
const BASE_TS = 1_796_200_000_000
const PRINCIPAL = 'alice@example.test'
const authCustody = freezeObservedAuthCustodyFacts({
  verifiedLoginTargets: [{ origin: ORIGIN, method: 'POST', path: LOGIN }],
  attestedPrincipalValues: [attestPrincipalValue(PRINCIPAL)],
  authLifecycleNamespaces: ['cookie:sid', 'header:authorization'],
  idpOrigins: [],
  publicRoutes: [],
})
const TOKEN = createHash('sha256').update('minted-token').digest('hex').slice(0, 32)
const exchange = (over: Partial<AntiAbuseExchange>): AntiAbuseExchange => ({
  exchangeId: 'x',
  seq: 0,
  origin: ORIGIN,
  method: 'POST',
  pathAndQuery: LOGIN,
  status: 200,
  timestampMs: BASE_TS,
  latencyMs: 50,
  requestHeaders: { 'content-type': 'application/json' },
  responseHeaders: { 'content-type': 'application/json' },
  ...over,
})
const burst = Array.from({ length: 15 }, (_, i) =>
  exchange({
    exchangeId: `g-${i}`,
    seq: i + 1,
    status: 401,
    timestampMs: BASE_TS + i * 1000,
    requestBody: { email: PRINCIPAL, password: `wrong-${i}` },
    responseBody: '{"ok":false,"error":"invalid_credentials"}',
  }),
)
const control = (body: string) =>
  exchange({
    exchangeId: 'ctrl',
    seq: 16,
    timestampMs: BASE_TS + 15_000,
    requestBody: { email: PRINCIPAL, password: 'valid-account-credential' },
    responseBody: body,
  })
const accessToken = control(`{"access_token":"${TOKEN}","token_type":"Bearer","user":{"id":7}}`)
const pendingMfa = control(`{"mfa_required":true,"token":"${TOKEN}","user":{"id":7}}`)
const auth = { authorization: `Bearer ${TOKEN}` }
const readback = (over: Partial<AntiAbuseExchange>) =>
  exchange({
    exchangeId: 'readback',
    seq: 17,
    method: 'GET',
    pathAndQuery: '/api/v1/me',
    timestampMs: BASE_TS + 16_000,
    requestHeaders: auth,
    responseBody: `{"id":7,"email":"${PRINCIPAL}"}`,
    ...over,
  })
/** `route`: how the readback route answers the host negative control (default: a token-ignoring bypass route). */
const verdict = (
  ctrl: AntiAbuseExchange,
  rb: AntiAbuseExchange,
  route: ReadbackRoute = 'token_ignoring',
  token = TOKEN,
) =>
  evaluateAntiAbuseParity({
    invalidBurst: burst,
    validControl: ctrl,
    authCustody,
    tokenReadback: readbackPair(rb, token, route),
  })
const FAILED = 'anti_abuse_valid_control_failed'
const b64 = (s: string) => Buffer.from(s).toString('base64')
const hex = (s: string) => Buffer.from(s).toString('hex')
const postBody = (q: string): Partial<AntiAbuseExchange> => ({
  method: 'POST',
  pathAndQuery: '/api/v1/lookup',
  requestHeaders: { ...auth, 'content-type': 'application/json' },
  requestBody: { q },
})

describe('body-token readback provenance over nested spellings (@kernel)', () => {
  it('a /me readback, or one carrying an opaque singly escaped value, still confirms', () => {
    assert.equal(verdict(accessToken, readback({}), 'token_bound').confirmed, true)
    const opaque = readback({ pathAndQuery: '/api/v1/me?next=%2Fhome%2Fdash' })
    assert.equal(verdict(accessToken, opaque, 'token_bound').confirmed, true)
    assert.equal(verdict(accessToken, opaque).rejectedBy, FAILED) // token-ignoring: the control answers alike
  })

  const principalSpellings: [string, Partial<AntiAbuseExchange>][] = [
    ['doubly escaped path segment', { pathAndQuery: '/api/v1/users/alice%2540example.test' }],
    [
      'doubly escaped every byte',
      { pathAndQuery: `/api/v1/users/${'%2561'}lice%2540example.test` },
    ],
    ['doubly escaped body value', postBody('alice%2540example.test')],
    ['triply escaped query value', { pathAndQuery: '/api/v1/lookup?u=alice%252540example.test' }],
    [
      'base64 of an escape in a header',
      { requestHeaders: { ...auth, 'x-account': b64('alice%40example.test') } },
    ],
    [
      'base64 of base64 in a header',
      { requestHeaders: { ...auth, 'x-account': b64(b64(PRINCIPAL)) } },
    ],
    ['hex of base64 in a path segment', { pathAndQuery: `/api/v1/users/${hex(b64(PRINCIPAL))}` }],
  ]
  for (const [name, over] of principalSpellings)
    it(`rejects a readback addressing the principal: ${name}`, () => {
      for (const route of ['token_ignoring', 'token_bound'] as const) {
        const v = verdict(accessToken, readback(over), route)
        assert.equal(v.confirmed, false, `${route}: ${v.rejectedBy} (${v.reason})`)
        assert.equal(v.rejectedBy, FAILED)
      }
    })

  it('rejects a token-ignoring pending-MFA readback addressing the control user id (nested spelling)', () => {
    for (const pathAndQuery of [
      '/api/v1/users/%2537.json',
      `/api/v1/node/${b64(b64('User:7'))}`,
      `/api/v1/node/${b64('User%3A7')}`,
    ]) {
      const v = verdict(pendingMfa, readback({ pathAndQuery }))
      assert.equal(v.rejectedBy, FAILED, pathAndQuery)
    }
  })

  it('rejects a token-ignoring readback keeping a malformed escape exposed only after one unescape', () => {
    const v = verdict(
      accessToken,
      readback({ pathAndQuery: '/api/v1/users/alice%2540example.test%25zz' }),
    )
    assert.equal(v.rejectedBy, FAILED)
  })
})
