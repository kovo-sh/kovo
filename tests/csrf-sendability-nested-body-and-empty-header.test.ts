// @fixes c60-d5c3c36585
/**
 * CSRF cross-site sendability guards fail closed (c60-d5c3c36585):
 *   1. `csrfBodyTokenGuard` classifies every non-numeric body key segment (as the query guard already does), so a
 *      token-named container (`_csrf[value]` urlencoded, `text/plain` JSON `{"_csrf":{"value":..}}`) vetoes.
 *   2. `isCrossSiteSendableCsrfRequest` treats any present non-safelisted request header name as non-sendable, even
 *      with an empty value (aligned with `csrfBrowserGate` and Fetch CORS preflight rules).
 * Clean twins: token-less bodies and safelisted headers stay sendable.
 * Defensive QA framing: pure in-memory differential verification fixtures only.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { HostFactLog } from '../src/server/host-fact-log.ts'
import { isCrossSiteSendableCsrfRequest } from '../src/server/proof-receipt.ts'

const ORIGIN = 'https://app.example.invalid'
const FORM = 'application/x-www-form-urlencoded'

function sendable(probe: {
  contentType: string
  body: string
  extraHeaders?: Record<string, string>
}): { sendable: boolean; reason?: string } {
  const log = new HostFactLog()
  const base = {
    origin: ORIGIN,
    status: 200,
    actor: 'alice',
    actorRoleLabel: 'member (acme)',
    pathAndQuery: '/account/email',
  }
  log.recordExchange({
    ...base,
    seq: 1,
    exchangeId: 'pre',
    method: 'GET',
    requestHeaders: { cookie: 'sid=sess_d5' },
    responseHeaders: { 'set-cookie': 'sid=sess_d5; Path=/; SameSite=None; Secure' },
    rawResponseBody: '{"email":"old@acme.example"}',
  })
  log.recordExchange({
    ...base,
    seq: 2,
    exchangeId: 'prb',
    method: 'POST',
    requestHeaders: {
      cookie: 'sid=sess_d5',
      origin: 'https://other-site.invalid',
      'content-type': probe.contentType,
      ...probe.extraHeaders,
    },
    rawRequestBody: probe.body,
    rawResponseBody: '{"email":"new@acme.example"}',
  })
  return isCrossSiteSendableCsrfRequest(log.toImpactStep('prb', { arm: 'probe' })!, ORIGIN)
}

describe('c60-d5c3c36585 nested body anti-CSRF token container vetoes', () => {
  it('clean twin: a token-less urlencoded body (nested non-token keys) stays sendable', () => {
    assert.equal(sendable({ contentType: FORM, body: 'email=new%40acme.example' }).sendable, true)
    const nested = sendable({ contentType: FORM, body: 'profile%5Bemail%5D=new%40acme.example' })
    assert.equal(nested.sendable, true, nested.reason ?? '')
  })
  it('clean twin: a token-less text/plain JSON body with nested non-token keys stays sendable', () => {
    const r = sendable({
      contentType: 'text/plain',
      body: '{"profile":{"email":"new@acme.example"}}',
    })
    assert.equal(r.sendable, true, r.reason ?? '')
  })
  it('a urlencoded `_csrf[value]` container is never sendable', () => {
    for (const body of [
      'email=new%40acme.example&_csrf%5Bvalue%5D=tok-d5c3',
      'email=new%40acme.example&_csrf[value]=tok-d5c3',
      'email=new%40acme.example&csrf_token[0][v]=tok-d5c3',
    ]) {
      const r = sendable({ contentType: FORM, body })
      assert.equal(r.sendable, false, body)
      assert.match(r.reason ?? '', /anti-CSRF body token/, body)
    }
  })
  it('a text/plain JSON `{"_csrf":{"value":..}}` container is never sendable', () => {
    for (const body of [
      '{"email":"new@acme.example","_csrf":{"value":"tok-d5c3"}}',
      '{"email":"new@acme.example","_csrf":[{"v":"tok-d5c3"}]}',
      '{"meta":{"csrf_token":{"value":"tok-d5c3"}}}',
    ]) {
      const r = sendable({ contentType: 'text/plain', body })
      assert.equal(r.sendable, false, body)
      assert.match(r.reason ?? '', /anti-CSRF body token/, body)
    }
  })
  it('an empty-valued nested token container carries no token and stays sendable', () => {
    const r = sendable({ contentType: 'text/plain', body: '{"_csrf":{"value":""}}' })
    assert.equal(r.sendable, true, r.reason ?? '')
  })
})

describe('c60-d5c3c36585 empty-valued non-safelisted request header vetoes', () => {
  it('clean twin: empty-valued safelisted headers stay sendable', () => {
    const r = sendable({
      contentType: FORM,
      body: 'email=new%40acme.example',
      extraHeaders: { accept: '', 'sec-fetch-mode': '' },
    })
    assert.equal(r.sendable, true, r.reason ?? '')
  })
  it('an empty-valued custom header (`x-requested-with:`) is never sendable', () => {
    for (const name of ['x-requested-with', 'X-CSRF-Token', 'x-custom']) {
      for (const value of ['', '   ']) {
        const r = sendable({
          contentType: FORM,
          body: 'email=new%40acme.example',
          extraHeaders: { [name]: value },
        })
        assert.equal(r.sendable, false, `${name}: ${JSON.stringify(value)}`)
        assert.match(r.reason ?? '', /custom request header/)
      }
    }
  })
})
