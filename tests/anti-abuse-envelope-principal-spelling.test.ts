// @kernel
/**
 * Body-token readbacks that address the fixed principal (or another control leaf) in any spelling: case-folded, glued into
 * a longer path segment, inside a header, query or body string, percent-escaped, base64. No Tier-1 evaluator judges them
 * any more: each, and the `/me` readbacks that used to confirm, is left open for the Tier-2 policy review.
 */
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'
import {
  attestPrincipalValue,
  freezeObservedAuthCustodyFacts,
} from '../src/server/core/http/auth-custody-facts.ts'
import type { AntiAbuseExchange } from '../src/server/verify/coding-prove/oracles/anti-abuse-parity.variant.ts'
import {
  assertAntiAbuseUnconfirmable,
  readbackPair,
  type ReadbackRoute,
} from './helpers/anti-abuse-negative-control.ts'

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
const unconfirmable = (
  ctrl: AntiAbuseExchange,
  rb: AntiAbuseExchange,
  route: ReadbackRoute = 'token_ignoring',
  token = TOKEN,
) =>
  assertAntiAbuseUnconfirmable({
    invalidBurst: burst,
    validControl: ctrl,
    authCustody,
    tokenReadback: readbackPair(rb, token, route),
  })
const auth = { authorization: `Bearer ${TOKEN}` }

const ROUTES = ['token_bound', 'token_ignoring'] as const

describe('spellings of an echoed principal are unconfirmable (@kernel)', () => {
  it('the token-bound /me readbacks that used to confirm are left open', () => {
    unconfirmable(accessToken, readback({}), 'token_bound')
    const accept = readback({ requestHeaders: { ...auth, accept: 'application/json' } })
    for (const route of ROUTES) unconfirmable(accessToken, accept, route)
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
    it(`a readback addressing the principal: ${name}`, () => {
      for (const route of ROUTES) unconfirmable(accessToken, readback(over), route)
    })

  it('a pending-MFA readback addressing the control user id', () => {
    unconfirmable(pendingMfa, readback({ pathAndQuery: '/api/v1/users/User:7' }))
  })
})
