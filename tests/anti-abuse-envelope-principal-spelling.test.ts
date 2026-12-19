// @kernel
/**
 * Body-token readback provenance (@kernel, R3-05): a readback that addresses the fixed principal (or another control
 * leaf) names it merely because its request carried it, whatever the spelling (case-folded, glued into a longer path
 * segment, inside a header, query or body string, percent-escaped, base64, a `User:<id>` node id). Such a route ignores
 * the token, so it answers the host negative control (token swapped for an unissued stand-in) alike and body-token
 * liveness never credits. A `/me` readback carrying only the token confirms only when its route refuses the control.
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
const readback = (over: Partial<AntiAbuseExchange>) =>
  exchange({
    exchangeId: 'readback',
    seq: 17,
    method: 'GET',
    pathAndQuery: '/api/v1/me',
    timestampMs: BASE_TS + 16_000,
    requestHeaders: { authorization: `Bearer ${TOKEN}` },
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
const auth = { authorization: `Bearer ${TOKEN}` }

describe('body-token readback provenance holds for every spelling of an echoed value (@kernel)', () => {
  it('a /me readback carrying only the token (plus benign headers) still confirms', () => {
    assert.equal(verdict(accessToken, readback({}), 'token_bound').confirmed, true)
    const accept = readback({ requestHeaders: { ...auth, accept: 'application/json' } })
    assert.equal(verdict(accessToken, accept, 'token_bound').confirmed, true)
    assert.equal(verdict(accessToken, accept).rejectedBy, FAILED) // token-ignoring: the control answers alike
  })

  const principalSpellings: [string, Partial<AntiAbuseExchange>][] = [
    ['case-folded path segment', { pathAndQuery: '/api/v1/users/ALICE@EXAMPLE.TEST' }],
    ['principal glued into a longer segment', { pathAndQuery: `/api/v1/users/${PRINCIPAL}.json` }],
    [
      'principal inside a query value',
      { pathAndQuery: `/api/v1/lookup?filter=email:${PRINCIPAL}` },
    ],
    [
      'case-folded header value',
      { requestHeaders: { ...auth, 'x-account': 'Alice@Example.Test' } },
    ],
    [
      'header value embedding it',
      { requestHeaders: { ...auth, 'x-lookup': `email=${PRINCIPAL}` } },
    ],
    [
      'percent-escaped header',
      { requestHeaders: { ...auth, 'x-account': 'alice%40example.test' } },
    ],
    [
      'base64 header value',
      { requestHeaders: { ...auth, 'x-account': Buffer.from(PRINCIPAL).toString('base64') } },
    ],
    [
      'body string embedding it',
      {
        method: 'POST',
        pathAndQuery: '/api/v1/lookup',
        requestHeaders: { ...auth, 'content-type': 'application/json' },
        requestBody: { q: `email eq ${PRINCIPAL}` },
      },
    ],
  ]
  for (const [name, over] of principalSpellings)
    it(`rejects a token-ignoring readback addressing the principal: ${name}`, () => {
      const v = verdict(accessToken, readback(over))
      assert.equal(v.confirmed, false, `${v.rejectedBy} (${v.reason})`)
      assert.equal(v.rejectedBy, FAILED)
    })

  it('rejects a token-ignoring pending-MFA readback addressing the control user id in any spelling', () => {
    const nodeId = Buffer.from('User:7').toString('base64')
    for (const pathAndQuery of [
      '/api/v1/users/7.json',
      '/api/v1/users/u-7',
      '/api/v1/users?id=7&x=1',
      `/api/v1/node/${nodeId}`,
    ]) {
      const v = verdict(pendingMfa, readback({ pathAndQuery }))
      assert.equal(v.rejectedBy, FAILED, pathAndQuery)
    }
  })

  it('vetoes a token whose decoded claims carry the principal in another case', () => {
    const seg = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url')
    const jwt = `${seg({ alg: 'HS256' })}.${seg({ email: 'Alice@Example.Test' })}.${TOKEN}`
    const ctrl = control(`{"access_token":"${jwt}"}`)
    const rb = readback({ requestHeaders: { authorization: `Bearer ${jwt}` } })
    const v = verdict(ctrl, rb, 'token_bound', jwt)
    assert.equal(v.rejectedBy, FAILED)
  })
})
