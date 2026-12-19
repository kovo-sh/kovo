// @fixes kernel-r305-fix-c60-csrf-rec-a36fd048e2ae-p0-3f0799cc76
/**
 * CSRF body token-absence veto decodes the HTML `text/plain` form grammar (CRLF-delimited `name=value` lines) in
 * addition to the urlencoded grammar: read as urlencoded only, the first field's value swallows every later line, so a
 * `_csrf` line never reached the anti-forgery classifier and the request read as cross-site sendable.
 * Clean twins: token-less multi-line text/plain bodies stay sendable.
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
    requestHeaders: { cookie: 'sid=sess_tp' },
    responseHeaders: { 'set-cookie': 'sid=sess_tp; Path=/; SameSite=None; Secure' },
    rawResponseBody: '{"email":"old@acme.example"}',
  })
  log.recordExchange({
    ...base,
    seq: 2,
    exchangeId: 'prb',
    method: 'POST',
    requestHeaders: {
      cookie: 'sid=sess_tp',
      origin: 'https://other-site.invalid',
      ...(contentType === null ? {} : { 'content-type': contentType }),
    },
    rawRequestBody: body,
    rawResponseBody: '{"email":"new@acme.example"}',
  })
  return isCrossSiteSendableCsrfRequest(log.toImpactStep('prb', { arm: 'probe' })!, ORIGIN)
}

describe('text/plain CRLF form body anti-CSRF token veto', () => {
  it('clean twin: token-less multi-line text/plain form bodies stay sendable', () => {
    for (const body of [
      'email=new@acme.example\r\nname=Al',
      'email=new@acme.example\nnote=a=b\r\n',
    ]) {
      const r = sendable('text/plain', body)
      assert.equal(r.sendable, true, `${JSON.stringify(body)}: ${r.reason ?? ''}`)
    }
  })
  it('a token line after the first text/plain field is never sendable', () => {
    for (const ct of ['text/plain', 'text/plain; charset=UTF-8', null]) {
      for (const body of [
        'email=new@acme.example\r\n_csrf=tok-tp1',
        'email=new@acme.example\ncsrf_token=tok-tp1\n',
        'email=new@acme.example\rcsrfmiddlewaretoken=tok-tp1',
        'email=new@acme.example\r\nf[_csrf]=tok-tp1\r\n',
        '{"email":"x"\r\n_csrf=tok-tp1',
      ]) {
        const r = sendable(ct, body)
        assert.equal(r.sendable, false, `${ct}: ${JSON.stringify(body)}`)
        assert.match(r.reason ?? '', /anti-CSRF body token/, `${ct}: ${JSON.stringify(body)}`)
      }
    }
  })
  it('an empty-valued token line carries no token and stays sendable', () => {
    const r = sendable('text/plain', 'email=new@acme.example\r\n_csrf=\r\n')
    assert.equal(r.sendable, true, r.reason ?? '')
  })
})
