// @fixes kernel-r305-fix-p0-kernel-r3-c53637461273-p0-19d70eb1b9
/**
 * CSRF body token-absence veto reads the body under each pair-delimiter grammar on its own (text/plain CR/LF lines,
 * `&` pairs, `;` pairs), never only under their union. A union split truncates a canonical token field on a non-first
 * line whose value starts with a `;` or `&` delimiter to an empty value, so the line grammar's reading (name = rest of
 * the line) was lost and the request read as cross-site sendable. Clean twins: token-less and empty-token bodies stay
 * sendable. Defensive QA framing: pure in-memory differential verification fixtures only.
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
    requestHeaders: { cookie: 'sid=sess_dl' },
    responseHeaders: { 'set-cookie': 'sid=sess_dl; Path=/; SameSite=None; Secure' },
    rawResponseBody: '{"email":"old@acme.example"}',
  })
  log.recordExchange({
    ...base,
    seq: 2,
    exchangeId: 'prb',
    method: 'POST',
    requestHeaders: {
      cookie: 'sid=sess_dl',
      origin: 'https://other-site.invalid',
      ...(contentType === null ? {} : { 'content-type': contentType }),
    },
    rawRequestBody: body,
    rawResponseBody: '{"email":"new@acme.example"}',
  })
  return isCrossSiteSendableCsrfRequest(log.toImpactStep('prb', { arm: 'probe' })!, ORIGIN)
}

describe('delimiter-led anti-CSRF token value veto', () => {
  it('a token line whose value starts with a `;` or `&` delimiter is never sendable', () => {
    for (const ct of ['text/plain', 'application/x-www-form-urlencoded', null]) {
      for (const body of [
        'email=new@acme.example\r\n_csrf=;tok-dl1',
        'email=new@acme.example\n_csrf= ;tok-dl1',
        'email=new@acme.example\r\ncsrfmiddlewaretoken=&tok-dl1',
        'email=new@acme.example\r\nauthenticity_token=\t;&tok-dl1',
        'email=new@acme.example;_csrf=&tok-dl1',
        'email=new@acme.example&_csrf=;tok-dl1',
      ]) {
        const r = sendable(ct, body)
        assert.equal(r.sendable, false, `${ct}: ${JSON.stringify(body)}`)
        assert.match(r.reason ?? '', /anti-CSRF body token/, `${ct}: ${JSON.stringify(body)}`)
      }
    }
  })
  it('clean twins: token-less and empty-token bodies stay sendable', () => {
    for (const ct of ['text/plain', 'application/x-www-form-urlencoded']) {
      for (const body of [
        'email=new@acme.example\r\nnote=;a&b',
        'email=new@acme.example\r\n_csrf=',
        'email=new@acme.example\r\n_csrf= ',
      ]) {
        const r = sendable(ct, body)
        assert.equal(r.sendable, true, `${ct}: ${JSON.stringify(body)}: ${r.reason ?? ''}`)
      }
    }
  })
})
