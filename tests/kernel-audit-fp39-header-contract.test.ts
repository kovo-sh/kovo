/**
 * FP-39 `header_contract` / `open_redirect` delivery: a GET round must be what a followed link sends and a form POST round
 * what a cross-site HTML form submits, judged by the request headers each one really carries.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { evaluateHeaderContract } from '../src/server/kernel/oracles/header-contract.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/support/host-exchange-witness.ts'
import { sealWitnessedWireExchange } from '../src/server/kernel/wire-leaves.ts'

const CANARY = 'https://kovo-canary-3c90b1.invalid'
const HTTPS = 'https://app.target.test'
const NO_LINK_HEADER = 'redirect_navigation_header_undeliverable'
const NOT_FORM = 'redirect_unsafe_method_not_form_deliverable'
const CROSS = { origin: 'null', 'sec-fetch-site': 'cross-site' }

type Headers = Record<string, string | string[]>

/** Variant then control, equal but for `next`, which rides in the query (GET) or the form body (POST). */
const run = (method: 'GET' | 'POST', headers: Headers, origin = HTTPS) => {
  const arm = (id: string, seq: number, next: string) => {
    const pair = `next=${encodeURIComponent(next)}`
    return sealWitnessedWireExchange({
      hostWitness: createHostVerifiedExchangeWitness(id),
      seq,
      origin,
      method,
      path: method === 'GET' ? `/go?${pair}` : '/go',
      status: 302,
      principal: 'anonymous',
      credentialFingerprint: '',
      requestHeaders: headers,
      requestBody: method === 'GET' ? null : pair,
      responseHeaders: { location: next },
    })
  }
  const variantProbe = arm('v', 1, `${CANARY}/landing`)
  const benignControl = arm('c', 2, '/home')
  return evaluateHeaderContract({
    mode: 'open_redirect',
    canaryOrigin: CANARY,
    variantProbe,
    benignControl,
    transcript: [variantProbe, benignControl],
  })
}
const form = (headers: Headers, origin?: string) =>
  run('POST', { 'content-type': 'application/x-www-form-urlencoded', ...headers }, origin)

const rejects = (out: ReturnType<typeof run>, code: string, label: string) => {
  assert.equal(out.confirmed, false, label)
  assert.equal(out.rejectedBy, code, label)
}
const confirms = (out: ReturnType<typeof run>, label: string) => {
  assert.equal(out.rejectedBy, null, label)
  assert.equal(out.confirmed, true, label)
}

const DATE = 'Sat, 02 Jan 2027 00:00:00 GMT'
const GET_ONLY: Record<string, string> = {
  'if-none-match': '"v1"',
  'if-modified-since': DATE,
  'if-range': '"v1"',
  'service-worker-navigation-preload': 'true',
  purpose: 'prefetch',
  'sec-purpose': 'prefetch',
  'early-data': '1',
  upgrade: 'h2c',
  'http2-settings': 'AAMAAABkAAQAAP__',
  'available-dictionary': ':pZGm1Av0IEBKARczz7exkNYsZb8LzaMrV7J32a2fFG4=:',
  'dictionary-id': '"d1"',
}
const GET_TRANSPORT_AND_HINTS: Record<string, string> = {
  te: 'trailers',
  'keep-alive': 'timeout=5',
  'proxy-connection': 'keep-alive',
  'alt-used': 'app.target.test',
  'save-data': 'on',
  'device-memory': '8',
  dpr: '2',
  width: '1280',
  'viewport-width': '1280',
  downlink: '10',
  ect: '4g',
  rtt: '50',
}
const NO_NAVIGATION: Record<string, string> = { 'if-match': '"v1"', 'if-unmodified-since': DATE }

describe('FP-39 open_redirect GET link navigation headers', () => {
  it('rejects a header no followed link carries', () => {
    const scripted: Record<string, string> = {
      authorization: 'Bearer tok-a1',
      'x-api-key': 'key-a1',
      'x-requested-with': 'XMLHttpRequest',
      'x-csrftoken': 'tok-a1',
      'x-forwarded-host': 'app.target.test',
      ...NO_NAVIGATION,
    }
    for (const [h, v] of Object.entries(scripted))
      rejects(run('GET', { [h]: v }), NO_LINK_HEADER, h)
  })

  it('TP twin (GET): confirms with every header a browser adds itself, cookies or one ambient HTTP-auth credential', () => {
    for (const [h, v] of Object.entries({
      ...GET_TRANSPORT_AND_HINTS,
      ...GET_ONLY,
      'sec-gpc': '1',
      cookie: 'sid=s-1',
    }))
      confirms(run('GET', { [h]: v }), h)
    const digest = 'Digest username="qa", realm="r", nonce="n", uri="/go", response="0a"'
    for (const authorization of ['Basic cWE6cWE=', digest, 'Negotiate YIIB', 'NTLM TlRMTVNT'])
      confirms(run('GET', { authorization }), authorization)
  })

  it('rejects two credentials, even when each one is ambient', () => {
    const authorization = ['Basic cWE6cWE=', 'Basic cWI6cWI=']
    rejects(run('GET', { authorization }), NO_LINK_HEADER, 'two credentials')
  })
})

describe('FP-39 open_redirect form POST headers', () => {
  it('rejects a header accepted only on a GET navigation or on none', () => {
    for (const [h, v] of Object.entries({
      ...GET_TRANSPORT_AND_HINTS,
      ...GET_ONLY,
      ...NO_NAVIGATION,
    }))
      rejects(form({ ...CROSS, [h]: v }), NOT_FORM, h)
  })

  it('TP twin (form POST): confirms with the headers a browser adds to any navigation', () => {
    confirms(form(CROSS), 'bare form')
    for (const [h, v] of Object.entries({
      'sec-gpc': '1',
      dnt: '1',
      'upgrade-insecure-requests': '1',
    }))
      confirms(form({ ...CROSS, [h]: v }), h)
  })

  it('requires Sec-Fetch-Site: cross-site wherever browsers send Fetch Metadata', () => {
    const trustworthy = [
      HTTPS,
      'http://localhost',
      'http://localhost.',
      'http://app.localhost:8080',
      'http://127.0.0.1',
      'http://127.8.9.10:3000',
      'http://[::1]',
    ]
    for (const origin of trustworthy) {
      rejects(form({ origin: 'null' }, origin), NOT_FORM, origin)
      confirms(form(CROSS, origin), origin)
    }
  })

  it('keeps a plain http origin that is not loopback exempt, but never from a contradicting value', () => {
    const attacker = 'https://attacker.example'
    for (const origin of ['http://app.target.test', 'http://127.target.test', 'http://10.0.0.1']) {
      confirms(form({ origin: 'null' }, origin), origin)
      confirms(form({ origin: attacker, referer: `${attacker}/x` }, origin), origin)
      rejects(form({ origin: 'null', referer: `${origin}/x` }, origin), NOT_FORM, origin)
      rejects(form({ origin: 'null', 'sec-fetch-site': 'same-site' }, origin), NOT_FORM, origin)
    }
  })
})
