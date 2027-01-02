// @kernel
/**
 * Body-token readback, nested spellings: a readback reaching the principal (or control user id) only through a second
 * percent-unescape or a decode of a decode (base64 of an escape, base64 of base64, hex of base64). No Tier-1 evaluator
 * judges them any more: each, and the `/me` readbacks that used to confirm, is left open for the Tier-2 policy review.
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
const b64 = (s: string) => Buffer.from(s).toString('base64')
const hex = (s: string) => Buffer.from(s).toString('hex')
const postBody = (q: string): Partial<AntiAbuseExchange> => ({
  method: 'POST',
  pathAndQuery: '/api/v1/lookup',
  requestHeaders: { ...auth, 'content-type': 'application/json' },
  requestBody: { q },
})

const ROUTES = ['token_bound', 'token_ignoring'] as const

describe('nested spellings of the principal are unconfirmable (@kernel)', () => {
  it('the token-bound /me readbacks that used to confirm are left open', () => {
    unconfirmable(accessToken, readback({}), 'token_bound')
    const opaque = readback({ pathAndQuery: '/api/v1/me?next=%2Fhome%2Fdash' })
    for (const route of ROUTES) unconfirmable(accessToken, opaque, route)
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
    it(`a readback addressing the principal: ${name}`, () => {
      for (const route of ROUTES) unconfirmable(accessToken, readback(over), route)
    })

  it('a pending-MFA readback addressing the control user id', () => {
    unconfirmable(pendingMfa, readback({ pathAndQuery: '/api/v1/users/%2537' }))
  })
})
