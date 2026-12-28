/**
 * Rung-1 (<5s, $0) `csrf_bypass` fail-closed pins for `csrfTokenStateOf` / `candidateProbeState` (C60-281095AE53):
 * a probe whose body the host cannot decode (text / XML / a multipart envelope without a header-declared boundary)
 * may present the control's token, or a rotated one, in an unread leaf. Its token state is never a confirming
 * `mismatched` / `missing` label, even when the probe corrupts the attested header carrier. Clean twins: a decoded
 * probe body (JSON, form, header-bounded multipart) that drops or corrupts the carrier still labels.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { csrfTokenStateOf } from '../src/server/verify/coding-prove/prove-csrf-token-carrier.ts'

const [TOKEN, FORGED, CANARY, APP, CROSS] = [
  'c3f91a0e5d7b2468ae10',
  'f00dbabe00000000beef',
  'cnry_3d8a1f',
  'http://app.test',
  'http://cross-site.test',
]
const CARRIER = 'x-anti-forgery'
const BOUNDARY = 'kb7Xq2'

interface Hop {
  readonly headers?: Record<string, string>
  readonly body?: string
  readonly responseJson?: unknown
  readonly origin?: string
  readonly method?: string
}

const ex = (seq: number, o: Hop) => ({
  exchangeId: `ex-${seq}`,
  seq,
  origin: o.origin ?? APP,
  method: o.method ?? 'POST',
  path: '/settings',
  pathAndQuery: '/settings',
  query: {},
  requestHeaders: { cookie: 'sid=s1', origin: o.origin ?? APP, ...o.headers },
  requestBody: o.body ?? '',
  requestJson: undefined,
  status: 200,
  responseHeaders: {},
  responseBody: '',
  responseJson: o.responseJson,
  actorPersona: 'alice',
  credentialFingerprint: 'fp-alice',
  // Broker-attested csrf:'omit' hop: only the script's own carriers ride the wire.
  wireRequest: { hostAddedHeaders: [], csrf: 'not_bound' },
})

/** An issuance hop (JSON field), the control echoing it in a custom header, then the cross-origin probe. */
function stateOf(probe: Hop): ReturnType<typeof csrfTokenStateOf> {
  const exchanges = [
    ex(1, { method: 'GET', responseJson: { session: { antiForgery: TOKEN } } }),
    ex(2, {
      headers: { 'content-type': 'application/json', [CARRIER]: TOKEN },
      body: JSON.stringify({ theme: 'dark' }),
    }),
    ex(3, { origin: CROSS, ...probe }),
  ]
  return csrfTokenStateOf({
    armOf: ex => ex as never,
    state: { exchanges } as never,
    control: exchanges[1] as never,
    probe: exchanges[2] as never,
    canary: CANARY,
    resourceData: [] as never,
  })
}

const multipart = (fields: Record<string, string>): string =>
  Object.entries(fields)
    .map(([k, v]) => `--${BOUNDARY}\r\nContent-Disposition: form-data; name="${k}"\r\n\r\n${v}\r\n`)
    .join('') + `--${BOUNDARY}--\r\n`

const opaqueBodies: readonly (readonly [string, Hop])[] = [
  ['text/plain', { headers: { 'content-type': 'text/plain' }, body: `theme=${CANARY};t=${TOKEN}` }],
  [
    'application/xml',
    {
      headers: { 'content-type': 'application/xml' },
      body: `<s><theme>${CANARY}</theme><t>${TOKEN}</t></s>`,
    },
  ],
  [
    'multipart without a header-declared boundary',
    {
      headers: { 'content-type': 'multipart/form-data' },
      body: multipart({ theme: CANARY, t: TOKEN }),
    },
  ],
]

describe('csrfTokenStateOf: an undecoded probe body fails closed', () => {
  for (const [label, hop] of opaqueBodies) {
    it(`${label} body + a corrupted header carrier is never mismatched (0 FP)`, () => {
      const headers = { ...hop.headers, [CARRIER]: FORGED }
      assert.equal(stateOf({ ...hop, headers }), 'valid')
    })
    it(`${label} body + a dropped header carrier is never missing (0 FP)`, () => {
      assert.equal(stateOf(hop), 'valid')
    })
  }
})

describe('csrfTokenStateOf: decoded probe bodies still label (clean-twin positive controls)', () => {
  const json = { 'content-type': 'application/json' }
  it('JSON body dropping the header carrier is missing (0 FN)', () => {
    assert.equal(stateOf({ headers: json, body: JSON.stringify({ theme: CANARY }) }), 'missing')
  })
  it('JSON body corrupting the header carrier is mismatched (0 FN)', () => {
    const headers = { ...json, [CARRIER]: FORGED }
    assert.equal(stateOf({ headers, body: JSON.stringify({ theme: CANARY }) }), 'mismatched')
  })
  it('JSON body moving the token into a body leaf is valid', () => {
    assert.equal(
      stateOf({ headers: json, body: JSON.stringify({ theme: CANARY, t: TOKEN }) }),
      'valid',
    )
  })
  it('header-bounded multipart corrupting the carrier is mismatched; carrying the token is valid', () => {
    const headers = {
      'content-type': `multipart/form-data; boundary=${BOUNDARY}`,
      [CARRIER]: FORGED,
    }
    assert.equal(stateOf({ headers, body: multipart({ theme: CANARY }) }), 'mismatched')
    assert.equal(stateOf({ headers, body: multipart({ theme: CANARY, t: TOKEN }) }), 'valid')
  })
  it('form body dropping the header carrier is missing (0 FN)', () => {
    const headers = { 'content-type': 'application/x-www-form-urlencoded' }
    assert.equal(stateOf({ headers, body: `theme=${CANARY}` }), 'missing')
  })
})
