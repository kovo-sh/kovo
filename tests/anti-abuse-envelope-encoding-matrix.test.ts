// @kernel
/**
 * Body-token readback, encoding x plane matrix (@kernel, R3-05 provenance): a readback addressing the principal in any
 * encoding (percent at any depth, JSON unicode escape, nested JSON-in-string escape, base64 with trimmed / glued /
 * concatenated padding, base64url, hex, NFKC compatibility form, and their compositions) in any plane (path segment,
 * query value, header value, body root, nested JSON leaf) is a token-ignoring route: it answers the host negative
 * control (token swapped for an unissued stand-in) alike, so body-token liveness never credits, whatever the spelling.
 * A spelling the shared decoder reads vetoes even on a token-bound route (defense in depth). A `/me` readback with
 * realistic benign headers confirms only when its route refuses the negative control.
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
const TOKEN = createHash('sha256').update('matrix-minted-token').digest('hex').slice(0, 32)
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
const BENIGN = {
  ...auth,
  accept: 'application/json, text/plain, */*',
  'accept-language': 'en-US,en;q=0.9',
  'user-agent':
    'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36',
  'cache-control': 'no-cache',
  'x-request-id': '3f9c2a14-8be0-4d6a-9c1e-5a7f0b2d4e61',
}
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
) =>
  evaluateAntiAbuseParity({
    invalidBurst: burst,
    validControl: ctrl,
    authCustody,
    tokenReadback: readbackPair(rb, TOKEN, route),
  })
const FAILED = 'anti_abuse_valid_control_failed'

const b64 = (s: string) => Buffer.from(s).toString('base64')
const pct = (s: string) =>
  [...Buffer.from(s)].map(b => `%${b.toString(16).padStart(2, '0')}`).join('')
const jsonU = (s: string) =>
  [...s].map(c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`).join('')
/** Every encoding a server-side decoder may read the principal through (each must veto in every plane). */
const ENCODINGS: [string, string][] = [
  ['literal', PRINCIPAL],
  ['case-folded', 'Alice@Example.TEST'],
  ['NFKC compatibility form', 'ａｌｉｃｅ@example.test'],
  ['percent every byte', pct(PRINCIPAL)],
  ['doubly percent-escaped', pct(PRINCIPAL).replaceAll('%', '%25')],
  ['triply percent-escaped', 'alice%252540example.test'],
  ['JSON unicode escape', `${jsonU('a')}lice@example.test`],
  ['JSON unicode escape every char', jsonU(PRINCIPAL)],
  ['nested JSON string escape', `\\\\u0061lice@example.test`],
  ['base64 padded', b64(PRINCIPAL)],
  ['base64 trimmed padding', b64(PRINCIPAL).replace(/=+$/, '')],
  ['base64 glued extra padding', `${b64(PRINCIPAL)}==`],
  ['base64 leading glued padding', `==${b64(PRINCIPAL)}`],
  ['base64 chunks joined by padding', `${b64('alice')}${b64('@example.test')}`],
  ['base64url', Buffer.from(PRINCIPAL).toString('base64url')],
  ['hex', Buffer.from(PRINCIPAL).toString('hex')],
  ['base64 of a percent escape', b64('alice%40example.test')],
  ['base64 of a JSON unicode escape', b64(`${jsonU('a')}lice@example.test`)],
  ['hex of base64', Buffer.from(b64(PRINCIPAL)).toString('hex')],
]
/** Every readback request plane an encoded value can sit in. */
const PLANES: [string, (enc: string) => Partial<AntiAbuseExchange>][] = [
  ['path segment', enc => ({ pathAndQuery: `/api/v1/users/${enc}` })],
  ['query value', enc => ({ pathAndQuery: `/api/v1/lookup?u=${enc}` })],
  ['header value', enc => ({ requestHeaders: { ...auth, 'x-account': enc } })],
  [
    'body root string',
    enc => ({
      method: 'POST',
      pathAndQuery: '/api/v1/lookup',
      requestHeaders: { ...auth, 'content-type': 'application/json' },
      requestBody: `{"q":"${enc}"}`,
    }),
  ],
  [
    'nested JSON-in-string leaf',
    enc => ({
      method: 'POST',
      pathAndQuery: '/api/v1/lookup',
      requestHeaders: { ...auth, 'content-type': 'application/json' },
      requestBody: `{"filter":"{\\"email\\":\\"${enc}\\"}"}`,
    }),
  ],
]

describe('body-token readback echo veto: encoding x plane matrix over the shared decoder (@kernel)', () => {
  it('true-positive controls: a /me readback (bare, or with realistic benign headers / query) confirms', () => {
    assert.equal(verdict(accessToken, readback({}), 'token_bound').confirmed, true)
    const benign = readback({ requestHeaders: BENIGN })
    assert.equal(verdict(accessToken, benign, 'token_bound').confirmed, true)
    const q = readback({
      pathAndQuery: '/api/v1/me?fields=id%2Cemail&next=%2Fhome',
      requestHeaders: BENIGN,
    })
    assert.equal(verdict(accessToken, q, 'token_bound').confirmed, true)
    assert.equal(verdict(pendingMfa, benign, 'token_bound').confirmed, true)
  })

  it('the same /me readback on a token-ignoring route (the negative control answers alike) never credits', () => {
    for (const ctrl of [accessToken, pendingMfa])
      assert.equal(verdict(ctrl, readback({ requestHeaders: BENIGN })).rejectedBy, FAILED)
  })

  for (const [plane, place] of PLANES)
    for (const [encoding, enc] of ENCODINGS)
      it(`rejects the principal in a ${plane} on a token-ignoring route: ${encoding}`, () => {
        const v = verdict(accessToken, readback(place(enc)))
        assert.equal(v.confirmed, false, `${v.rejectedBy} (${v.reason})`)
        assert.equal(v.rejectedBy, FAILED)
      })

  it('defense in depth: a principal spelling the shared decoder reads vetoes even on a token-bound route', () => {
    for (const enc of [PRINCIPAL, pct(PRINCIPAL), b64(PRINCIPAL)]) {
      const rb = readback({ pathAndQuery: `/api/v1/lookup?u=${enc}` })
      assert.equal(verdict(accessToken, rb, 'token_bound').rejectedBy, FAILED, enc)
    }
  })

  it('rejects a token-ignoring pending-MFA readback addressing the control user id (short encodings)', () => {
    for (const id of [
      b64('User:7'),
      b64('User:7').replace(/=+$/, ''),
      `${b64('User:7')}=`,
      jsonU('7'),
    ]) {
      const v = verdict(pendingMfa, readback({ pathAndQuery: `/api/v1/node/${id}` }))
      assert.equal(v.rejectedBy, FAILED, id)
    }
  })

  it('rejects a stray percent escape no decoder reads on a token-ignoring route, in any plane', () => {
    for (const [plane, place] of PLANES) {
      const v = verdict(accessToken, readback(place('%u0061lice@example.test')))
      assert.equal(v.rejectedBy, FAILED, plane)
    }
  })
})
