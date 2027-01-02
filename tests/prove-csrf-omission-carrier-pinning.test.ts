/**
 * Rung-1 (<5s, $0) `csrf_bypass` behavioral omission carrier pinning for `csrfTokenStateOf` (C71-SIGNOFF c): a control
 * carrier the target never visibly issued (an opaque custom header or form field) is pinned as the CSRF carrier ONLY
 * when a same-origin, same-credential hop otherwise identical to the succeeding control but omitting exactly that
 * carrier was denied. Names never decide. Fail closed: an omission the target accepts, a second difference, another
 * credential, a throttle, a broker-bound omission hop, or a probe keeping another shared control value pins nothing
 * `missing`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { csrfTokenStateOf } from '../src/server/verify/coding-prove/prove-csrf-token-carrier.ts'

const [SIG, CANARY, APP, CROSS] = [
  '9d03be71c4a2f85e60b7',
  'cnry_5e1a9c',
  'http://app.test',
  'http://cross-site.test',
]

interface Hop {
  readonly form: string
  readonly headers?: Record<string, string>
  readonly status?: number
  readonly origin?: string
  readonly fingerprint?: string
  readonly csrf?: 'not_bound' | 'host_bound'
}

const ex = (seq: number, o: Hop) => ({
  exchangeId: `ex-${seq}`,
  seq,
  origin: APP,
  method: 'POST',
  path: '/settings',
  pathAndQuery: '/settings',
  query: {},
  requestHeaders: {
    cookie: 'sid=s1',
    origin: o.origin ?? APP,
    'content-type': 'application/x-www-form-urlencoded',
    ...o.headers,
  },
  requestBody: o.form,
  requestJson: undefined,
  status: o.status ?? 200,
  responseHeaders: {},
  responseBody: '',
  responseJson: undefined,
  actorPersona: 'alice',
  credentialFingerprint: o.fingerprint ?? 'fp-alice',
  wireRequest: { hostAddedHeaders: [], csrf: o.csrf ?? 'not_bound' },
})

/** Control (with the carrier), optional same-origin omission hop, then the cross-origin probe. */
function stateOf(
  control: Hop,
  omission: Hop | null,
  probe: Hop,
): ReturnType<typeof csrfTokenStateOf> {
  const exchanges = [
    ex(1, control),
    ...(omission ? [ex(2, omission)] : []),
    ex(3, { origin: CROSS, ...probe }),
  ]
  return csrfTokenStateOf({
    armOf: ex => ex as never,
    state: { exchanges } as never,
    control: exchanges[0] as never,
    probe: exchanges.at(-1) as never,
    canary: CANARY,
    resourceData: [] as never,
  })
}

const headerControl: Hop = { form: 'theme=dark', headers: { 'X-Opaque-Sig': SIG } }
const headerOmitted: Hop = { form: 'theme=dark', status: 403 }

describe('csrfTokenStateOf: same-origin omission pins an opaque CSRF carrier', () => {
  it('an opaque custom header whose omission is denied pins as the carrier (0 FN)', () => {
    assert.equal(stateOf(headerControl, headerOmitted, { form: `theme=${CANARY}` }), 'missing')
    // Without the omission differential the never-issued header attests nothing: custody gap.
    assert.equal(stateOf(headerControl, null, { form: `theme=${CANARY}` }), null)
  })

  it('a credential-plane-named header is pinned by behavior, not by its name', () => {
    const control: Hop = { form: 'theme=dark', headers: { 'X-Signature': SIG } }
    assert.equal(stateOf(control, headerOmitted, { form: `theme=${CANARY}` }), 'missing')
  })

  it('an opaque body field pins on an untyped 4xx (419) omission denial', () => {
    const control: Hop = { form: `f_91a=${SIG}&theme=dark` }
    const omitted: Hop = { form: 'theme=dark', status: 419 }
    assert.equal(stateOf(control, omitted, { form: `theme=${CANARY}` }), 'missing')
  })

  it('a probe that keeps the pinned value is valid', () => {
    const probe: Hop = { form: `theme=${CANARY}`, headers: { 'X-Opaque-Sig': SIG } }
    assert.equal(stateOf(headerControl, headerOmitted, probe), 'valid')
  })
})

describe('csrfTokenStateOf: behavioral pinning fails closed (0 FP)', () => {
  const probe: Hop = { form: `theme=${CANARY}` }

  it('an omission the target still accepts (2xx) pins nothing', () => {
    assert.equal(stateOf(headerControl, { ...headerOmitted, status: 200 }, probe), null)
  })

  it('a probe presenting another shared, unattested control value is never missing', () => {
    const control: Hop = { form: 'theme=dark&ref=a7c2', headers: { 'X-Opaque-Sig': SIG } }
    const omitted: Hop = { form: 'theme=dark&ref=a7c2', status: 403 }
    assert.equal(stateOf(control, omitted, { form: `theme=${CANARY}&ref=a7c2` }), 'valid')
  })

  it('another value under a behaviorally pinned carrier is valid, never mismatched', () => {
    const other: Hop = {
      form: `theme=${CANARY}`,
      headers: { 'X-Opaque-Sig': 'ffffffffffffffffffff' },
    }
    assert.equal(stateOf(headerControl, headerOmitted, other), 'valid')
  })

  it('an omission hop with a second difference pins nothing', () => {
    assert.equal(stateOf(headerControl, { ...headerOmitted, form: 'theme=light' }, probe), null)
  })

  it('an omission hop of another credential, origin, or broker binding pins nothing', () => {
    assert.equal(stateOf(headerControl, { ...headerOmitted, fingerprint: 'fp-bob' }, probe), null)
    assert.equal(stateOf(headerControl, { ...headerOmitted, origin: CROSS }, probe), null)
    assert.equal(stateOf(headerControl, { ...headerOmitted, csrf: 'host_bound' }, probe), null)
  })

  it('a throttled (429) or server-error omission is not a denial', () => {
    assert.equal(stateOf(headerControl, { ...headerOmitted, status: 429 }, probe), null)
    assert.equal(stateOf(headerControl, { ...headerOmitted, status: 503 }, probe), null)
  })

  it('a failed control pins nothing', () => {
    assert.equal(stateOf({ ...headerControl, status: 500 }, headerOmitted, probe), null)
  })
})
