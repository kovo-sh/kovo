/**
 * `isCrossSiteSendableCsrfRequest` reads request headers through the one Fetch CORS safelist (`corsUnsafeHeaderNames`
 * + `SIMPLE_MEDIA`) shared with `csrfBrowserGate`, not a private allowlist: a non-safelisted name (even one a browser
 * may add on reload, such as `Cache-Control` / `Pragma`) or a safelisted name whose value fails the Fetch byte rules
 * needs a preflight, so it is never cross-site sendable. Clean twin: browser-set names and safelisted values stay
 * sendable. Defensive QA framing: pure in-memory differential verification fixtures only.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { HostFactLog } from '../src/server/host-fact-log.ts'
import { isCrossSiteSendableCsrfRequest } from '../src/server/proof-receipt.ts'

const ORIGIN = 'https://app.example.invalid'

function sendable(extraHeaders: Record<string, string>): { sendable: boolean; reason?: string } {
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
    requestHeaders: { cookie: 'sid=sess_cs' },
    responseHeaders: { 'set-cookie': 'sid=sess_cs; Path=/; SameSite=None; Secure' },
    rawResponseBody: '{"email":"old@acme.example"}',
  })
  log.recordExchange({
    ...base,
    seq: 2,
    exchangeId: 'prb',
    method: 'POST',
    requestHeaders: {
      cookie: 'sid=sess_cs',
      origin: 'https://other-site.invalid',
      'content-type': 'application/x-www-form-urlencoded',
      ...extraHeaders,
    },
    rawRequestBody: 'email=new@acme.example',
    rawResponseBody: '{"email":"new@acme.example"}',
  })
  return isCrossSiteSendableCsrfRequest(log.toImpactStep('prb', { arm: 'probe' })!, ORIGIN)
}

describe('CSRF sendability uses the shared Fetch CORS safelist', () => {
  it('clean twin: browser-set names and safelisted values stay sendable', () => {
    for (const extra of [
      {},
      { accept: 'text/html,application/xhtml+xml', 'accept-language': 'en-US,en;q=0.9' },
      {
        'user-agent': 'Mozilla/5.0 (X11)',
        'upgrade-insecure-requests': '1',
        'content-length': '22',
      },
      { 'sec-fetch-mode': 'navigate', 'sec-fetch-site': 'cross-site', 'sec-ch-ua-mobile': '?0' },
      { 'content-type': 'text/plain;charset=UTF-8' },
    ] as Record<string, string>[]) {
      const r = sendable(extra)
      assert.equal(r.sendable, true, `${JSON.stringify(extra)}: ${r.reason ?? ''}`)
    }
  })
  it('a non-safelisted request header is never sendable', () => {
    for (const name of ['x-requested-with', 'cache-control', 'pragma', 'x-custom-guard']) {
      const r = sendable({ [name]: name === 'x-requested-with' ? 'XMLHttpRequest' : 'no-cache' })
      assert.equal(r.sendable, false, name)
      assert.match(r.reason ?? '', new RegExp(`custom request header "${name}"`), name)
    }
  })
  it('a present non-safelisted header with an empty value still vetoes', () => {
    const r = sendable({ 'x-requested-with': '' })
    assert.equal(r.sendable, false)
  })
  it('a safelisted name whose value fails the Fetch byte rules is never sendable', () => {
    for (const extra of [
      { 'accept-language': 'en(us)' },
      { 'content-language': 'en@x' },
      { 'content-type': 'text/plain; charset="utf-8"' },
      { accept: `text/html,${'a'.repeat(130)}` },
    ] as Record<string, string>[]) {
      const r = sendable(extra)
      assert.equal(r.sendable, false, JSON.stringify(extra))
    }
  })
  it('duplicate case-variant Content-Type copies fail Fetch MIME parsing and are never sendable', () => {
    const r = sendable({ 'Content-Type': 'text/plain' })
    assert.equal(r.sendable, false)
    assert.match(r.reason ?? '', /content-type/i)
    const twin = sendable({ 'Content-Type': 'application/x-www-form-urlencoded' })
    assert.equal(twin.sendable, false, 'equal duplicate copies still fail closed')
  })
  it('an empty X-CSRF-Token header still vetoes (a cross-site form cannot attach it)', () => {
    const r = sendable({ 'x-csrf-token': '' })
    assert.equal(r.sendable, false)
    assert.match(r.reason ?? '', /x-csrf-token/i)
  })
  it('an unsafe byte in an otherwise safelisted Accept value is never sendable', () => {
    const r = sendable({ accept: 'text/html"' })
    assert.equal(r.sendable, false)
    assert.match(r.reason ?? '', /accept/i)
    assert.equal(
      sendable({ accept: 'text/html' }).sendable,
      true,
      'clean twin: same Accept without the byte',
    )
  })
})
