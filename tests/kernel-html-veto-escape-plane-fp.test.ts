// @kernel
/**
 * An anonymous HTML control that serves a public copy of the victim's value only as a unicode escape (inline `<script>`)
 * or a percent escape (an `href`) must veto that value as victim-private (c60-c33d515539). TP twins: a control that
 * never shows the value, raw or escaped, keeps it private and the CORS credentialed-read oracle confirms on it. The
 * escape views stay out of `htmlVetoText`, whose other readers split it into tokens: a `%2F` or `%22` decoded there made
 * an ordinary page list a record ID it never showed, which dropped real cross-tenant reads.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { ImpactStep } from '../src/server/kernel/ir/oracle-invariants-types.ts'
import { evaluateHeaderContract } from '../src/server/kernel/oracles/header-contract.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import { controlReading, controlServes } from '../src/server/kernel/support/served-body-reading.ts'
import { htmlPrivateLeafVetoText, htmlVetoText } from '../src/server/kernel/wire-html-leaves.ts'
import {
  privateWireLeaves,
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'
import { crossTenantReadBindsVictimRecord } from '../src/server/proof-kernel/publicness.ts'

const T = 'https://app.target.test'
const C = 'https://kovo-canary-7f3a9c.invalid'
const xch = (id: string, seq: number, status: number, o: Partial<WitnessedWireExchange>) =>
  sealWitnessedWireExchange({
    hostWitness: createHostVerifiedExchangeWitness(id),
    seq,
    origin: T,
    method: 'GET',
    path: '/api/me',
    status,
    principal: 'anonymous',
    credentialFingerprint: '',
    ...o,
  })
const victim = (responseBody: string) =>
  xch('pv', 2, 200, {
    principal: 'victim',
    credentialFingerprint: 'fp',
    requestHeaders: { origin: C, authorization: 'Basic eDp5' },
    responseHeaders: {
      'content-type': 'application/json',
      'access-control-allow-origin': C,
      'access-control-allow-credentials': 'true',
    },
    responseBody,
  })
const html5Anon = (inner: string) =>
  xch('pa', 1, 200, {
    responseHeaders: { 'content-type': 'text/html' },
    responseBody: `<!doctype html><html><head><meta charset="utf-8"><link rel="icon" href="/f.ico"></head><body><br>${inner}</body></html>`,
  })
const priv = (v: WitnessedWireExchange, a: WitnessedWireExchange) =>
  privateWireLeaves(v, a).leaves.map(l => `${l.path}=${l.value}`)
const cors = (v: WitnessedWireExchange, a: WitnessedWireExchange) =>
  evaluateHeaderContract({
    mode: 'cors_credentialed_read',
    canaryOrigin: C,
    victimRead: v,
    anonControl: a,
  })

describe('HTML veto haystack covers escaped / percent planes (@kernel)', () => {
  const orgVictim = victim('{"org":"Smith & Sons"}')
  const mailVictim = victim('{"email":"alice@corp.test"}')

  it('TP twin: an HTML control that never shows the value keeps it private and CORS confirms', () => {
    const anon = html5Anon('<script>{"org":"someone else"}</script>')
    assert.deepEqual(priv(orgVictim, anon), ['json:$.org=Smith & Sons'])
    assert.equal(cors(orgVictim, anon).confirmed, true)
    const anonMail = html5Anon('<a href="/u?e=bob%40corp.test">x</a>')
    assert.deepEqual(priv(mailVictim, anonMail), ['json:$.email=alice@corp.test'])
  })

  it('a JSON \\u-escaped public copy in an inline script vetoes the private leaf (FP otherwise)', () => {
    const anon = html5Anon('<script>{"org":"Smith \\u0026 Sons"}</script>')
    assert.deepEqual(
      cors(orgVictim, anon).confirmed,
      false,
      'CORS oracle must not confirm on a public value',
    )
    assert.deepEqual(priv(orgVictim, anon), [])
  })

  it('a percent-encoded public copy in an href vetoes the private leaf (FP otherwise)', () => {
    const anon = html5Anon('<a href="/u?e=alice%40corp.test">x</a>')
    assert.deepEqual(
      cors(mailVictim, anon).confirmed,
      false,
      'CORS oracle must not confirm on a public value',
    )
    assert.deepEqual(priv(mailVictim, anon), [])
  })

  it('braced, doubled and entity-wrapped unicode escapes of a public copy veto it', () => {
    for (const inner of [
      '<script>var o="alice\\u{40}corp.test"</script>',
      '<script>var o="{\\"email\\":\\"alice\\\\u0040corp.test\\"}"</script>',
      '<div data-page="{&quot;email&quot;:&quot;alice\\u0040corp.test&quot;}"></div>',
      '<script>var u="/u?e=alice\\u002540corp.test"</script>',
      '<div data-page="alice&#92;u0040corp.test"></div>',
    ])
      assert.deepEqual(priv(mailVictim, html5Anon(inner)), [], inner)
  })

  it('malformed escapes never throw, never hide a well-formed copy and never veto an absent value', () => {
    const noise = '<p style="width:100%">10% off %zz %4 %FF \\u12 \\u{} \\u{110000} \\uZZZZ</p>'
    const shown = html5Anon(`${noise}<a href="/u?e=%FFalice%40corp.test">x</a>%`)
    assert.deepEqual(priv(mailVictim, shown), [])
    const absent = html5Anon(`${noise}<a href="/u?e=bob%40corp.test">x</a>%`)
    assert.deepEqual(priv(mailVictim, absent), ['json:$.email=alice@corp.test'])
    assert.equal(cors(mailVictim, absent).confirmed, true)
  })

  it('decodes UTF-8 percent runs and surrogate pairs, and keeps what names no character as sent', () => {
    const text = htmlPrivateLeafVetoText('<p>caf%C3%A9 \\ud83d\\ude00 100% \\u{110000} %zz</p>')
    assert.ok(text.includes('<p>café 😀 100% \\u{110000} %zz</p>'))
  })
})

describe('escape views never reach the token readers of htmlVetoText (@kernel)', () => {
  const page = (inner: string) => `<!doctype html><html><body>${inner}<br></body></html>`
  const anonPage = (body: string): ImpactStep => ({
    id: 'anon-page',
    arm: 'control',
    method: 'GET',
    pathAndQuery: '/login',
    status: 200,
    actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
    responseHeaders: { 'content-type': 'text/html' },
    body,
  })
  const reading = (body: string) => controlReading(anonPage(body))
  /** `id` standing alone between characters that are neither letters nor digits. */
  const standsAlone = (text: string, id: string) =>
    new RegExp(`(?<![A-Za-z0-9])${id}(?![A-Za-z0-9])`).test(text)
  const COUNTEREXAMPLES = (id: string): readonly (readonly [string, string])[] => [
    ['sign-in link', page(`<a href="/login?next=%2Fapi%2Frecords%2F${id}">Sign in</a>`)],
    ['SVG data URI', page(`<img src="data:image/svg+xml,%3Csvg width=%22${id}%22/%3E">`)],
    ['four backslashes', page(`<script>var p="\\\\\\\\u002f${id}"</script>`)],
  ]

  for (const id of ['7731', '24'])
    for (const [name, body] of COUNTEREXAMPLES(id))
      it(`${name}: the page does not serve ${id} as a token`, () => {
        assert.equal(standsAlone(htmlVetoText(body), id), false)
        const got = reading(body)
        assert.equal(got.kind, 'whole')
        assert.equal(controlServes(got, id), false)
      })

  it('a page that does show the ID still serves it', () => {
    assert.equal(controlServes(reading(page('<td>7731</td>')), '7731'), true)
  })

  it('unescapes two string levels and no deeper, in the private-leaf text too', () => {
    const at = (slashes: number) =>
      htmlPrivateLeafVetoText(`<script>"${'\\'.repeat(slashes)}u002f7731"</script>`)
    assert.ok(at(1).includes('"/7731"'))
    assert.ok(at(2).includes('"/7731"'))
    assert.equal(at(4).includes('/7731'), false)
    assert.equal(at(8).includes('/7731'), false)
  })

  it('a cross-tenant read by ID still binds the victim beside a page that only carries the ID escaped', () => {
    const read = (
      arm: 'control' | 'probe',
      [handle, tenant]: readonly [string, string],
      pathAndQuery: string,
      json: object,
    ): ImpactStep => ({
      id: `${arm}-${handle}`,
      arm,
      method: 'GET',
      pathAndQuery,
      status: 200,
      actor: { handle, role: 'member', tenant, auth: 'bearer', sameSite: null },
      json,
      body: JSON.stringify(json),
    })
    // The victim lists its records; the other tenant then asks for one by an ID only that listing showed.
    const binds = (id: string, body: string) => {
      const record = { id: Number(id), total: 1240 }
      const listing = read('control', ['owner_a', 'tenant-a'], '/api/records', { items: [record] })
      const probe = read('probe', ['member_b', 'tenant-b'], `/api/records/${id}`, record)
      const steps = [anonPage(body), listing, probe]
      return crossTenantReadBindsVictimRecord(probe, { steps, objectScoped: false }).bound
    }
    for (const id of ['7731', '24']) {
      for (const [name, body] of COUNTEREXAMPLES(id)) assert.equal(binds(id, body), true, name)
      assert.equal(binds(id, page(`<td>${id}</td>`)), false, 'a page that lists the record')
    }
  })
})
