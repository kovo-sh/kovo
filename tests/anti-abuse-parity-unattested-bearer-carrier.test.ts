// @kernel
/**
 * R3-05 P0 `kernel-r305-c107-w0-anti-abu-7bc37d4ea5c3-p0-914955a0f4` (`anti_abuse_parity` `controlLiveness`): body-token
 * liveness may stand in for a minted custody carrier only when the readback credential rides a carrier the host
 * attested for the auth lifecycle. On a cookie-session app (custody `cookie:sid` only), a `200` control that mints no
 * session cookie but hands out a body token (a lockout / pending-challenge ticket) that some token-bound route accepts
 * as a bearer must not confirm. The bearer-session twin (custody attests `header:authorization`) and an attested custom
 * header carrier keep confirming.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  attestPrincipalValue,
  freezeObservedAuthCustodyFacts,
} from '../src/server/core/http/auth-custody-facts.ts'
import { evaluateAntiAbuseParity, type AntiAbuseExchange } from '../src/server/kernel/index.ts'
import { readbackPair } from './helpers/anti-abuse-negative-control.ts'

const ORIGIN = 'https://auth.example.test'
const LOGIN = '/api/v1/auth/login'
const BASE_TS = 1_796_200_000_000
const TOKEN = '5c1e7a90d2b34f68a1e0c97b3d42f851'
const FAILED = 'anti_abuse_valid_control_failed'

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
const run = (namespaces: string[], headers: Record<string, string>) =>
  evaluateAntiAbuseParity({
    invalidBurst: burst,
    validControl: control,
    authCustody: custody(namespaces),
    tokenReadback: readbackPair(readback(headers), TOKEN, 'token_bound'),
  })

describe('anti_abuse_parity body token rides only an attested custody carrier (@kernel)', () => {
  it('a bearer readback on a cookie-session app never stands in for the unminted session cookie', () => {
    const v = run(['cookie:sid'], { authorization: `Bearer ${TOKEN}` })
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, FAILED, v.reason)
  })

  it('a lowercase-scheme bearer on an app whose only header carrier is custom stays rejected', () => {
    const v = run(['cookie:sid', 'header:x-session'], { authorization: `bearer ${TOKEN}` })
    assert.equal(v.rejectedBy, FAILED, v.reason)
  })

  it('clean twin: custody attests header:authorization, so the bearer readback confirms', () => {
    const v = run(['cookie:sid', 'header:authorization'], { authorization: `Bearer ${TOKEN}` })
    assert.equal(v.confirmed, true, `${v.rejectedBy} (${v.reason})`)
  })

  it('clean twin: an attested custom header carrier confirms without header:authorization', () => {
    const v = run(['cookie:sid', 'header:x-session'], { 'x-session': TOKEN })
    assert.equal(v.confirmed, true, `${v.rejectedBy} (${v.reason})`)
  })
})
