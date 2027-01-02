/**
 * Rung-1 (<5s, $0) C74 M5 `csrf_bypass` credential-plane custody for `csrfTokenStateOf`: a control header is a
 * credential (never an issuance-attested token carrier) by custody and behavior, never by its name: (a) the kernel
 * credential predicate under the control's broker-attested custody names, (b) a value byte-identical to a jar- or
 * vault-custody credential (an `HttpOnly` session cookie, the control's own credential header), or (c) its single
 * omission drew an auth denial.
 *
 * Clean twin (cookie-auth, token-less app; `0.0%` FP): an unattested script-carried `X-User-Token` (never issued, or a
 * copy of the jar / vault credential) never labels a dropped-carrier probe `missing`. Vulnerable twin: an app-issued
 * anti-forgery token presented in `X-Session-Csrf` / `X-Signature` (served in markup, a script-readable cookie or a
 * response header) and dropped by the probe is `missing`, which the old name regex hid.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { csrfTokenStateOf } from '../src/server/verify/coding-prove/prove-csrf-token-carrier.ts'

const [TOKEN, SID, BEARER, CANARY, APP, CROSS] = [
  'a3f9c27e10b84d65e2c1',
  'sess-8b1e40d7c29a5f36',
  'brr-61d0a9e4f7c3b258',
  'cnry_7c4e1b',
  'http://app.test',
  'http://cross-site.test',
]

interface Hop {
  readonly method?: 'GET' | 'POST'
  readonly form?: string
  readonly headers?: Record<string, string>
  readonly status?: number
  readonly origin?: string
  readonly responseHeaders?: Record<string, string>
  readonly html?: string
  readonly json?: unknown
  readonly hostAdded?: readonly string[]
}

const ex = (seq: number, o: Hop) => ({
  exchangeId: `ex-${seq}`,
  seq,
  origin: APP,
  method: o.method ?? 'POST',
  path: '/settings',
  pathAndQuery: '/settings',
  query: {},
  requestHeaders: {
    origin: o.origin ?? APP,
    ...(o.method === 'GET' ? {} : { 'content-type': 'application/x-www-form-urlencoded' }),
    ...o.headers,
  },
  requestBody: o.form ?? '',
  requestJson: undefined,
  status: o.status ?? 200,
  responseHeaders: o.responseHeaders ?? {},
  responseBody: o.html ?? (o.json === undefined ? '' : JSON.stringify(o.json)),
  responseJson: o.json,
  actorPersona: 'alice',
  credentialFingerprint: 'fp-alice',
  // Broker-attested csrf:'omit' hops: only the script's own carriers (and the attested host-added names) ride the wire.
  wireRequest: { hostAddedHeaders: o.hostAdded ?? ['cookie'], csrf: 'not_bound' as const },
})

/** Issuance GET, the succeeding control, an optional same-origin omission hop, then the cross-origin probe. */
function stateOf(
  issuance: Hop,
  control: Hop,
  probe: Hop,
  omission: Hop | null = null,
): ReturnType<typeof csrfTokenStateOf> {
  const exchanges = [
    ex(1, { method: 'GET', ...issuance }),
    ex(2, control),
    ...(omission ? [ex(3, omission)] : []),
    ex(4, { origin: CROSS, ...probe }),
  ]
  return csrfTokenStateOf({
    armOf: ex => ex as never,
    state: { exchanges } as never,
    control: exchanges[1] as never,
    probe: exchanges.at(-1) as never,
    canary: CANARY,
    resourceData: [] as never,
  })
}

const dropped: Hop = { form: `theme=${CANARY}` }
const sessionIssuance: Hop = {
  responseHeaders: { 'set-cookie': `sid=${SID}; Path=/; HttpOnly; SameSite=None` },
  json: { ok: true },
}

describe('clean twin: a script-carried credential header never labels the probe missing (0.0% FP)', () => {
  it('an unissued X-User-Token on a token-less cookie app is the custody gap', () => {
    const control: Hop = { form: 'theme=dark', headers: { 'X-User-Token': 'script-made-4d2e' } }
    assert.equal(stateOf(sessionIssuance, control, dropped), null)
    // Dropping it still returns 2xx: nothing is pinned behaviorally either.
    const omission: Hop = { form: 'theme=dark' }
    assert.equal(stateOf(sessionIssuance, control, dropped, omission), null)
  })

  it('(b) a copy of the HttpOnly jar session cookie is credential custody, whatever the header name', () => {
    for (const name of ['X-User-Token', 'X-Opaque-7f', 'X-Session-Csrf']) {
      const control: Hop = { form: 'theme=dark', headers: { [name]: SID } }
      assert.equal(stateOf(sessionIssuance, control, dropped), null, name)
    }
  })

  it('(b) a copy of the control credential header value (whole or auth-scheme credentials) is custody', () => {
    const issuance: Hop = { json: { accessToken: BEARER } }
    for (const copy of [BEARER, `Bearer ${BEARER}`]) {
      const headers = { authorization: `Bearer ${BEARER}`, 'X-User-Token': copy }
      const control: Hop = { form: 'theme=dark', headers }
      const probe: Hop = { ...dropped, headers: { authorization: `Bearer ${BEARER}` } }
      assert.equal(stateOf(issuance, control, probe), null, copy)
    }
  })

  it('(a) a header under the control broker-attested custody names is never an issued token', () => {
    const issuance: Hop = { json: { key: TOKEN } }
    const control = (hostAdded: readonly string[]): Hop => ({
      form: 'theme=dark',
      headers: { 'x-persona-key': TOKEN },
      hostAdded,
    })
    assert.equal(stateOf(issuance, control(['cookie', 'x-persona-key']), dropped), null)
    // Recall twin: the same JSON-issued value with no custody attestation is an ordinary token carrier.
    assert.equal(stateOf(issuance, control(['cookie']), dropped), 'missing')
    // The forwarding vocabulary is credential-plane without any attestation.
    const apiKey: Hop = { form: 'theme=dark', headers: { 'x-api-key': TOKEN } }
    assert.equal(stateOf(issuance, apiKey, dropped), null)
  })

  it('(c) a header whose single omission drew an auth denial is never labeled mismatched', () => {
    const issuance: Hop = { json: { userToken: TOKEN } }
    const control: Hop = { form: 'theme=dark', headers: { 'X-User-Token': TOKEN } }
    const swapped: Hop = { ...dropped, headers: { 'X-User-Token': 'other-value-91c3' } }
    assert.equal(stateOf(issuance, control, swapped), 'mismatched')
    const denied: Hop = { form: 'theme=dark', status: 401 }
    assert.equal(stateOf(issuance, control, swapped, denied), 'valid')
  })
})

describe('vulnerable twin: an app-issued token in a credential-looking header carrier confirms', () => {
  it('X-Session-Csrf carrying a markup-served token: a probe that drops it is missing', () => {
    const issuance: Hop = { html: `<meta name="csrf-token" content="${TOKEN}">` }
    const control: Hop = { form: 'theme=dark', headers: { 'X-Session-Csrf': TOKEN } }
    assert.equal(stateOf(issuance, control, dropped), 'missing')
    assert.equal(stateOf(issuance, control, { ...dropped, headers: control.headers }), 'valid')
  })

  it('X-Signature carrying a script-readable double-submit cookie token: dropped is missing', () => {
    const cookie = `sid=${SID}; Path=/; HttpOnly, sig=${TOKEN}; Path=/; SameSite=None`
    const issuance: Hop = { responseHeaders: { 'set-cookie': cookie } }
    const control: Hop = { form: 'theme=dark', headers: { 'X-Signature': TOKEN } }
    assert.equal(stateOf(issuance, control, dropped), 'missing')
  })

  it('X-Session-Csrf echoing a response-header-issued token under the same name: dropped is missing', () => {
    const issuance: Hop = { responseHeaders: { 'x-session-csrf': TOKEN } }
    const control: Hop = { form: 'theme=dark', headers: { 'X-Session-Csrf': TOKEN } }
    assert.equal(stateOf(issuance, control, dropped), 'missing')
  })

  it('a kept jar credential header beside the dropped token never masks the bypass', () => {
    const issuance: Hop = {
      html: `<input type="hidden" name="t" value="${TOKEN}">`,
      json: undefined,
    }
    const headers = { 'X-Session-Csrf': TOKEN, authorization: `Bearer ${BEARER}` }
    const control: Hop = { form: 'theme=dark', headers }
    const probe: Hop = { ...dropped, headers: { authorization: `Bearer ${BEARER}` } }
    assert.equal(stateOf(issuance, control, probe), 'missing')
  })
})
