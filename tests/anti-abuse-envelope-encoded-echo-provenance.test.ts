// @kernel
/**
 * Body-token readback, encoded-echo bypasses of the deleted spelling veto (@kernel, R3-05 provenance; post-merge
 * review efc3b441bba8 / fee0316568d3). Each finding showed a token-ignoring readback naming the principal (or the
 * control user id) in a spelling the old `spellings()` / `tokenRuns` / `namesAtBoundary` veto missed: padded base64url,
 * a prefixed or `=`-glued base64 / hex run, a doubly escaped value, a header *name*, a deep JSON-unicode-escaped body
 * leaf, a zero-padded / radix / letter-glued id. Current main credits liveness only when the host negative control
 * (the readback replayed with an unissued shape-alike token) answers a typed auth denial, so every one of these
 * token-ignoring routes answers the control alike and stays `anti_abuse_valid_control_failed`; a token-bound `/me`
 * twin still confirms.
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
const BASE_TS = 1_796_300_000_000
const PRINCIPAL = 'alice@example.test'
const authCustody = freezeObservedAuthCustodyFacts({
  verifiedLoginTargets: [{ origin: ORIGIN, method: 'POST', path: LOGIN }],
  attestedPrincipalValues: [attestPrincipalValue(PRINCIPAL)],
  authLifecycleNamespaces: ['cookie:sid', 'header:authorization'],
  idpOrigins: [],
  publicRoutes: [],
})
const TOKEN = createHash('sha256').update('encoded-echo-token').digest('hex').slice(0, 32)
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
const verdict = (ctrl: AntiAbuseExchange, rb: AntiAbuseExchange, route: ReadbackRoute) =>
  evaluateAntiAbuseParity({
    invalidBurst: burst,
    validControl: ctrl,
    authCustody,
    tokenReadback: readbackPair(rb, TOKEN, route),
  })
const FAILED = 'anti_abuse_valid_control_failed'
const b64 = (s: string | Buffer) => Buffer.from(s).toString('base64')
const hex = (s: string) => Buffer.from(s).toString('hex')
/** Padded base64url of a value containing the principal whose encoding carries a url-alphabet char (`-` / `_`). */
const paddedB64Url = (() => {
  const raw = Buffer.concat([Buffer.from([0xfb, 0xff]), Buffer.from(PRINCIPAL)])
  const enc = raw.toString('base64url')
  return enc + '='.repeat((4 - (enc.length % 4)) % 4)
})()
/** A request body nesting the principal far below the field-depth ceiling, written with a JSON unicode escape. */
const deepEscapedBody = `${'{"a":'.repeat(24)}"alice\\u0040example.test"${'}'.repeat(24)}`

const principalEchoes: [finding: string, over: Partial<AntiAbuseExchange>][] = [
  [
    'efc3b441bba8-348b9ee2bb padded base64url segment',
    { pathAndQuery: `/api/v1/u/${paddedB64Url}` },
  ],
  [
    'efc3b441bba8-348b9ee2bb padded base64url header',
    { requestHeaders: { ...auth, 'x-account': paddedB64Url } },
  ],
  [
    'fee0316568d3-b244a7f76a dash-prefixed hex segment',
    { pathAndQuery: `/api/v1/users/u-${hex(PRINCIPAL)}` },
  ],
  [
    'fee0316568d3-b244a7f76a underscore-prefixed hex header',
    { requestHeaders: { ...auth, 'x-ref': `id_${hex(PRINCIPAL)}` } },
  ],
  [
    'fee0316568d3-ceaa6e2ea8 1-char-prefixed base64 segment',
    { pathAndQuery: `/api/v1/users/x${b64(PRINCIPAL)}` },
  ],
  [
    'fee0316568d3-ceaa6e2ea8 3-char-prefixed base64 header',
    { requestHeaders: { ...auth, 'x-account': `abc${b64(PRINCIPAL)}` } },
  ],
  [
    'fee0316568d3-ceaa6e2ea8 dash-labelled base64 segment',
    { pathAndQuery: `/api/v1/users/acct-${b64(PRINCIPAL)}` },
  ],
  [
    'fee0316568d3-4fda1137eb slash-prefixed base64 query',
    { pathAndQuery: `/api/v1/lookup?q=%2F${b64(PRINCIPAL)}` },
  ],
  [
    'fee0316568d3-1db3b871f8 doubly escaped header',
    { requestHeaders: { ...auth, 'x-account': 'alice%2540example.test' } },
  ],
  [
    'fee0316568d3-e46f606675 doubly escaped query',
    { pathAndQuery: '/api/v1/lookup?u=alice%2540example.test' },
  ],
  [
    'fee0316568d3-d328c1c072 header name',
    { requestHeaders: { ...auth, [`x-${hex(PRINCIPAL)}`]: '1' } },
  ],
  [
    'fee0316568d3-0b6a2468f9 deep JSON-unicode-escaped body leaf',
    {
      method: 'POST',
      pathAndQuery: '/api/v1/lookup',
      requestHeaders: { ...auth, 'content-type': 'application/json' },
      requestBody: deepEscapedBody,
    },
  ],
  [
    'efc3b441bba8-654f803acf equals-glued base64 query',
    { pathAndQuery: `/api/v1/lookup?q==${b64(PRINCIPAL)}` },
  ],
  [
    'efc3b441bba8-654f803acf equals-glued hex header',
    { requestHeaders: { ...auth, 'x-ref': `=${hex(PRINCIPAL)}` } },
  ],
]
const controlIdEchoes = [
  '/api/v1/users/007',
  '/api/v1/users/0x7',
  '/api/v1/users/u7',
  '/api/v1/users?id=0007',
]

describe('body-token readback provenance over encoded echoes of the principal (@kernel)', () => {
  it('fixtures carry the encodings the findings describe', () => {
    assert.ok(paddedB64Url.endsWith('=') && /[-_]/.test(paddedB64Url))
    assert.ok(deepEscapedBody.split('{').length - 1 > 8)
  })

  it('a token-bound /me readback twin still confirms', () => {
    const v = verdict(accessToken, readback({}), 'token_bound')
    assert.equal(v.confirmed, true, `${v.rejectedBy} (${v.reason})`)
    assert.equal(verdict(accessToken, readback({}), 'token_ignoring').rejectedBy, FAILED)
  })

  for (const [finding, over] of principalEchoes)
    it(`rejects a token-ignoring readback naming the principal: ${finding}`, () => {
      const v = verdict(accessToken, readback(over), 'token_ignoring')
      assert.equal(v.confirmed, false, `${v.rejectedBy} (${v.reason})`)
      assert.equal(v.rejectedBy, FAILED)
    })

  it('rejects token-ignoring pending-MFA readbacks addressing the control user id (fee0316568d3-014e22e130)', () => {
    for (const pathAndQuery of controlIdEchoes) {
      const v = verdict(pendingMfa, readback({ pathAndQuery }), 'token_ignoring')
      assert.equal(v.confirmed, false, pathAndQuery)
      assert.equal(v.rejectedBy, FAILED, pathAndQuery)
    }
  })
})
