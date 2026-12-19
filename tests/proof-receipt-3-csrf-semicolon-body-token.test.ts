// @fixes kernel-r305-fix-p0-kernel-r3-0621d67860ed-p0-ab6856ab42
/**
 * CSRF body token-absence veto reads the body under every pair-delimiter grammar the kernel already recognizes as
 * token-carrying (the query guard splits on `;` as well as `&`; text/plain form lines split on CR/LF). Read with the
 * `&`-only urlencoded grammar plus the line split, a token pair after a `;` delimiter was swallowed into the first
 * field's value, so it never reached the anti-forgery classifier and the request read as cross-site sendable.
 * Clean twins: token-less `;`-bearing bodies stay sendable.
 * Defensive QA framing: pure in-memory differential verification fixtures only.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { HostFactLog } from '../src/server/host-fact-log.ts'
import { isCrossSiteSendableCsrfRequest } from '../src/server/proof-receipt.ts'

const ORIGIN = 'https://app.example.invalid'

function sendable(
  contentType: string | null,
  body: string,
): { sendable: boolean; reason?: string } {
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
    requestHeaders: { cookie: 'sid=sess_sc' },
    responseHeaders: { 'set-cookie': 'sid=sess_sc; Path=/; SameSite=None; Secure' },
    rawResponseBody: '{"email":"old@acme.example"}',
  })
  log.recordExchange({
    ...base,
    seq: 2,
    exchangeId: 'prb',
    method: 'POST',
    requestHeaders: {
      cookie: 'sid=sess_sc',
      origin: 'https://other-site.invalid',
      ...(contentType === null ? {} : { 'content-type': contentType }),
    },
    rawRequestBody: body,
    rawResponseBody: '{"email":"new@acme.example"}',
  })
  return isCrossSiteSendableCsrfRequest(log.toImpactStep('prb', { arm: 'probe' })!, ORIGIN)
}

describe('semicolon-delimited form body anti-CSRF token veto', () => {
  it('clean twin: token-less bodies carrying `;` stay sendable', () => {
    for (const ct of ['application/x-www-form-urlencoded', 'text/plain']) {
      for (const body of ['email=new@acme.example;name=Al', 'note=a;b&email=x@acme.example']) {
        const r = sendable(ct, body)
        assert.equal(r.sendable, true, `${ct}: ${JSON.stringify(body)}: ${r.reason ?? ''}`)
      }
    }
  })
  it('a token pair after a `;` delimiter is never sendable', () => {
    for (const ct of ['application/x-www-form-urlencoded', 'text/plain', null]) {
      for (const body of [
        'email=new@acme.example;_csrf=tok-sc1',
        'email=new@acme.example;csrf_token=tok-sc1;name=Al',
        'email=new@acme.example;f%5B_csrf%5D=tok-sc1',
        'email=new@acme.example\r\nname=Al;csrfmiddlewaretoken=tok-sc1',
        'email=new@acme.example;%5Fcsrf=tok-sc1',
      ]) {
        const r = sendable(ct, body)
        assert.equal(r.sendable, false, `${ct}: ${JSON.stringify(body)}`)
        assert.match(r.reason ?? '', /anti-CSRF body token/, `${ct}: ${JSON.stringify(body)}`)
      }
    }
  })
  it('an empty-valued `;` token pair carries no token and stays sendable', () => {
    const r = sendable('application/x-www-form-urlencoded', 'email=new@acme.example;_csrf=')
    assert.equal(r.sendable, true, r.reason ?? '')
  })
})
