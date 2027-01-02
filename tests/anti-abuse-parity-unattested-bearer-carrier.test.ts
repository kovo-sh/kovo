// @kernel
/**
 * A `200` control that mints no session cookie but hands out a body token some token-bound route accepts as a bearer: on a
 * cookie-session app, a bearer-session app and one with a custom header carrier. No Tier-1 evaluator judges the carrier
 * any more: the attested carriers that used to confirm and the unattested ones are all left open for Tier 2.
 */
import { describe, it } from 'node:test'
import {
  attestPrincipalValue,
  freezeObservedAuthCustodyFacts,
} from '../src/server/core/http/auth-custody-facts.ts'
import type { AntiAbuseExchange } from '../src/server/verify/coding-prove/oracles/anti-abuse-parity.variant.ts'
import {
  assertAntiAbuseUnconfirmable,
  readbackPair,
} from './helpers/anti-abuse-negative-control.ts'

const ORIGIN = 'https://auth.example.test'
const LOGIN = '/api/v1/auth/login'
const BASE_TS = 1_796_200_000_000
const TOKEN = '5c1e7a90d2b34f68a1e0c97b3d42f851'

const custody = (authLifecycleNamespaces: string[]) =>
  freezeObservedAuthCustodyFacts({
    verifiedLoginTargets: [{ origin: ORIGIN, method: 'POST', path: LOGIN }],
    attestedPrincipalValues: [attestPrincipalValue('alice@example.test')],
    authLifecycleNamespaces,
    idpOrigins: [],
    publicRoutes: [],
  })

const exchange = (over: Partial<AntiAbuseExchange> & { exchangeId: string; seq: number }) => ({
  origin: ORIGIN,
  method: 'POST',
  pathAndQuery: LOGIN,
  timestampMs: BASE_TS + (over.seq - 1) * 1000,
  latencyMs: 50,
  status: 200,
  requestHeaders: { 'content-type': 'application/json' },
  responseHeaders: { 'content-type': 'application/json' },
  ...over,
})
const burst: AntiAbuseExchange[] = Array.from({ length: 15 }, (_, i) =>
  exchange({
    exchangeId: `g-${i}`,
    seq: i + 1,
    status: 401,
    requestBody: { email: 'alice@example.test', password: `wrong-${i}` },
    responseBody: '{"ok":false,"error":"invalid_credentials"}',
  }),
)
/** The control mints no custody carrier: no `set-cookie`, only a JSON-body ticket. */
const control = exchange({
  exchangeId: 'ctrl',
  seq: 16,
  requestBody: { email: 'alice@example.test', password: 'valid-account-credential' },
  responseBody: `{"ticket":"${TOKEN}","user":{"id":7}}`,
})
const readback = (headers: Record<string, string>) =>
  exchange({
    exchangeId: 'readback',
    seq: 17,
    method: 'GET',
    pathAndQuery: '/api/v1/account/status',
    requestHeaders: headers,
    responseBody: '{"id":7,"email":"alice@example.test"}',
  })
const unconfirmable = (namespaces: string[], headers: Record<string, string>) =>
  assertAntiAbuseUnconfirmable({
    invalidBurst: burst,
    validControl: control,
    authCustody: custody(namespaces),
    tokenReadback: readbackPair(readback(headers), TOKEN, 'token_bound'),
  })

describe('a body token on any custody carrier is unconfirmable (@kernel)', () => {
  it('the attested carriers that used to confirm', () => {
    unconfirmable(['cookie:sid', 'header:authorization'], { authorization: `Bearer ${TOKEN}` })
    unconfirmable(['cookie:sid', 'header:x-session'], { 'x-session': TOKEN })
  })

  it('a bearer no custody attests', () => {
    unconfirmable(['cookie:sid'], { authorization: `Bearer ${TOKEN}` })
    unconfirmable(['cookie:sid', 'header:x-session'], { authorization: `bearer ${TOKEN}` })
  })
})
