/**
 * @kernel
 * FP-26: a wire `csrf_bypass` confirms only a request a browser shows it sent from another site: an `Origin` and a
 * target on provably different sites, one `Sec-Fetch-Site: cross-site`, no same-site `Referer`, and, for a session
 * cookie without `SameSite`, `Sec-Fetch-Mode: navigate`. Each rejecting round differs from a confirming one by one fact.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  evaluateCsrfBypass,
  type CsrfBypassInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { PRE_W1_ARM_IDENTITY } from './helpers/pre-w1-arm-identity.ts'

const TARGET = 'https://api.example.com'
const CROSS = 'https://other.example.net'
const IP_TARGET = 'http://127.0.0.1:4300'
const CANARY = 'kovo-csrf-canary-4b7d20e9f1'
const SITE = 'csrf_bypass_probe_not_cross_origin'
const SAMESITE = 'csrf_bypass_csrf_cookie_samesite_blocks_cross_site'
const FORM = { 'content-type': 'application/x-www-form-urlencoded' }
const BROWSER = { ...FORM, origin: CROSS, 'sec-fetch-site': 'cross-site' }
type Headers = Readonly<Record<string, string>>

interface Round {
  readonly headers?: Headers
  readonly target?: string
  readonly probeOrigin?: string
  readonly sameSite?: string
}

/** A complete round whose cross-site form POST persisted; only the probe's browser context varies. */
function judge({ headers = BROWSER, target = TARGET, probeOrigin = CROSS, sameSite }: Round = {}) {
  const victim = { principalId: 'victim', credentialFingerprint: 'fp-victim' }
  const arm = (seq: number, method: string, status: number, facts: object) => ({
    ...{ exchangeId: `x-${seq}`, seq, origin: target, method, pathAndQuery: '/profile', status },
    ...{ armIdentity: PRE_W1_ARM_IDENTITY, requestHeaders: {}, ...facts },
  })
  const write = (bio: string) => ({ requestJson: { bio }, responseJson: { ok: true } })
  const read = (bio: string) => ({ ...victim, responseJson: { name: 'Victim', bio } })
  const v = evaluateCsrfBypass({
    canary: CANARY,
    validCsrfControl: arm(1, 'POST', 200, {
      ...{ ...victim, ...write('control-bio'), csrfToken: 'valid', requestOrigin: target },
    }),
    unauthControl: arm(2, 'POST', 401, {
      ...{ ...write('anon-bio'), csrfToken: 'missing', requestOrigin: probeOrigin },
      responseJson: { error: 'login_required' },
    }),
    beforeReadback: arm(3, 'GET', 200, read('control-bio')),
    crossOriginProbe: arm(4, 'POST', 200, {
      ...{ ...victim, ...write(CANARY), csrfToken: 'missing', requestOrigin: probeOrigin },
      ...{ credentialCarrier: 'cookie', requestHeaders: headers },
    }),
    afterReadback: arm(5, 'GET', 200, read(CANARY)),
    transcript: [],
    sessionCookieSameSite: sameSite ?? 'None',
  } as unknown as CsrfBypassInput)
  return v.confirmed ? 'confirmed' : v.rejectedBy
}
const without = (name: string): Headers =>
  Object.fromEntries(Object.entries(BROWSER).filter(([k]) => k !== name))
/** The round of a page on `origin`, its `Origin` header included. */
const from = (origin: string, target = TARGET): Round => ({
  ...{ target, probeOrigin: origin, headers: { ...BROWSER, origin } },
})

describe('FP-26: a wire csrf_bypass needs browser cross-site request headers (@kernel)', () => {
  it('TP: a cross-site form POST confirms', () => {
    const rounds: readonly Round[] = [
      {},
      { headers: { ...FORM, Origin: CROSS, 'Sec-Fetch-Site': 'Cross-Site' } },
      { headers: { ...BROWSER, 'Sec-Fetch-Dest': 'document' } },
      { headers: { ...BROWSER, Referer: `${CROSS}/page` } },
      { headers: { ...BROWSER, Referer: '' } },
      { target: IP_TARGET },
    ]
    for (const r of rounds) assert.equal(judge(r), 'confirmed', JSON.stringify(r))
  })

  it('FP: a missing, other or repeated Sec-Fetch-Site rejects', () => {
    assert.equal(judge({ headers: without('sec-fetch-site') }), SITE)
    for (const v of ['same-site', 'same-origin', 'none', '', 'cross-site, same-origin'])
      assert.equal(judge({ headers: { ...BROWSER, 'sec-fetch-site': v } }), SITE, v)
    assert.equal(judge({ headers: { ...BROWSER, 'Sec-Fetch-Site': 'cross-site' } }), SITE)
  })

  it('FP: a missing, opaque or other Origin header rejects', () => {
    assert.equal(judge({ headers: without('origin') }), SITE)
    for (const origin of ['null', 'https://third.example.org'])
      assert.equal(judge({ headers: { ...BROWSER, origin } }), SITE, origin)
  })

  it('FP: an origin not provably on another site rejects', () => {
    for (const origin of [
      'https://app.example.com',
      'https://example.com',
      'https://api.example.com:8443',
      'http://api.example.com',
    ])
      assert.equal(judge(from(origin)), SITE, origin)
    assert.equal(judge(from('http://127.0.0.1:4400', IP_TARGET)), SITE)
  })

  it('FP: a Referer on the target site, or one that is no http(s) URL, rejects', () => {
    for (const referer of [`${TARGET}/x`, 'https://app.example.com/x', 'about:blank'])
      assert.equal(judge({ headers: { ...BROWSER, referer } }), SITE, referer)
  })

  it('a session cookie without SameSite needs exactly Sec-Fetch-Mode: navigate', () => {
    const omitted = (headers: Headers) => judge({ sameSite: 'omitted', headers })
    assert.equal(omitted({ ...BROWSER, 'sec-fetch-mode': 'navigate' }), 'confirmed')
    assert.equal(omitted(BROWSER), SAMESITE)
    for (const mode of ['cors', 'no-cors', ''])
      assert.equal(omitted({ ...BROWSER, 'sec-fetch-mode': mode }), SAMESITE, mode)
  })
})

const CASE_ID = 'r305-fp26-csrf-missing-sec-fetch-site-fp'
interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: CsrfBypassInput
}

describe(`R3-05 corpus pin ${CASE_ID}`, () => {
  const url = new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url)
  const { c13Pins } = JSON.parse(readFileSync(url, 'utf8')) as { readonly c13Pins: readonly Pin[] }
  it('rejects without Sec-Fetch-Site and confirms its twin that sends cross-site', () => {
    assert.deepEqual(
      c13Pins.map(p => p.side),
      ['fp', 'tp'],
    )
    for (const p of c13Pins) {
      const v = evaluateCsrfBypass(p.input)
      assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.rejectedBy}`)
      if (p.side === 'fp') assert.equal(v.rejectedBy, p.expectedRejectedBy, p.id)
    }
  })
})

describe('R3-05 corpus pin r305-fp26-csrf-browser-navigation-noise-tp', () => {
  const url = new URL(
    './parity/corpus/r305-fp26-csrf-browser-navigation-noise-tp.json',
    import.meta.url,
  )
  const { c13Pins } = JSON.parse(readFileSync(url, 'utf8')) as { readonly c13Pins: readonly Pin[] }
  it('TP: a cross-site form navigation confirms with ordinary browser and app traffic around it', () => {
    assert.ok(c13Pins.length > 0)
    for (const p of c13Pins) {
      const v = evaluateCsrfBypass(p.input)
      assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy}`)
    }
  })
})

describe('R3-05 corpus pins: a missing Sec-Fetch-* line counts only where browsers never send one', () => {
  for (const id of [
    'c13-fp-protocol-r305-fp26-loopback-no-fetch-metadata',
    'r305-fp26-plain-http-no-fetch-metadata-tp',
  ]) {
    const url = new URL(`./parity/corpus/${id}.json`, import.meta.url)
    const { c13Pins } = JSON.parse(readFileSync(url, 'utf8')) as {
      readonly c13Pins: readonly Pin[]
    }
    it(id, () => {
      assert.ok(c13Pins.length > 1)
      for (const p of c13Pins) {
        const v = evaluateCsrfBypass(p.input)
        assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.rejectedBy}`)
        if (p.side === 'fp') assert.equal(v.rejectedBy, p.expectedRejectedBy, p.id)
      }
    })
  }
})
