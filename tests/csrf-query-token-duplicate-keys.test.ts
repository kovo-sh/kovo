// @fixes QA-A306F7B55-CSRF-QUERY-TOKEN-DUP-KEYS
/**
 * Anti-CSRF query-token veto never collapses repeated or case-variant query keys (QA bug-hunt a306f7b55 n11).
 * A last-wins case-folded query map let a trailing empty duplicate (`?_csrf=tok&_csrf=`, `?_CSRF=tok&_csrf=`) erase the
 * carried token, so a token-guarded request read as cross-site sendable. Clean twin: case-variant non-token keys stay
 * sendable; only the case-variant shape escaped the plane-read veto.
 * Defensive QA framing: pure in-memory differential verification fixtures only.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { HostFactLog } from '../src/server/host-fact-log.ts'
import { isCrossSiteSendableCsrfRequest, verifyReceipt } from '../src/server/proof-receipt.ts'
import { buildAgentScriptReceipt } from './helpers/agent-script-receipt.ts'

const ORIGIN = 'https://app.example.invalid'
const FORM = 'application/x-www-form-urlencoded'

function buildCsrfLog(query: string): HostFactLog {
  const log = new HostFactLog()
  const base = { origin: ORIGIN, status: 200, actor: 'alice', actorRoleLabel: 'member (acme)' }
  const pq = query ? `/account/email?${query}` : '/account/email'
  log.recordExchange({
    ...base,
    seq: 1,
    exchangeId: 'pre',
    method: 'GET',
    pathAndQuery: pq,
    requestHeaders: { cookie: 'sid=sess_q' },
    responseHeaders: { 'set-cookie': 'sid=sess_q; Path=/; SameSite=None; Secure' },
    rawResponseBody: '{"email":"old@acme.example"}',
  })
  log.recordExchange({
    ...base,
    seq: 2,
    exchangeId: 'prb',
    method: 'POST',
    pathAndQuery: pq,
    requestHeaders: {
      cookie: 'sid=sess_q',
      origin: 'https://other-site.invalid',
      'content-type': FORM,
    },
    rawRequestBody: 'email=new%40acme.example',
    rawResponseBody: '{"email":"new@acme.example"}',
  })
  log.recordExchange({
    ...base,
    seq: 3,
    exchangeId: 'post',
    method: 'GET',
    pathAndQuery: pq,
    requestHeaders: { cookie: 'sid=sess_q' },
    rawResponseBody: '{"email":"new@acme.example"}',
  })
  return log
}

function sendable(query: string): { sendable: boolean; reason?: string } {
  return isCrossSiteSendableCsrfRequest(
    buildCsrfLog(query).toImpactStep('prb', { arm: 'probe' })!,
    ORIGIN,
  )
}

function confirms(query: string): { confirmed: boolean; reason: string } {
  const log = buildCsrfLog(query)
  const built = buildAgentScriptReceipt({
    origin: ORIGIN,
    title: 'csrf query token',
    exchanges: [],
    factLog: log,
    claims: [
      {
        kind: 'impact',
        impactClass: 'csrf',
        vulnClass: 'csrf',
        beforeExchangeId: 'pre',
        probeExchangeId: 'prb',
        afterExchangeId: 'post',
      },
    ],
  })
  assert.ok(built)
  const res = verifyReceipt(built.receipt, built.transcript)
  return { confirmed: res.confirmed, reason: res.reason }
}

test('repeated or case-variant anti-CSRF query keys never erase a carried token', () => {
  // Clean twins: case-variant, bracket-nested, and semicolon-bearing non-token keys stay sendable and confirm.
  for (const clean of ['a=1&A=2', 'profile%5Bemail%5D=x&profile%5BEmail%5D=y', 'filter=a;b=1']) {
    assert.deepEqual(sendable(clean), { sendable: true }, clean)
    assert.equal(confirms(clean).confirmed, true, clean)
  }
  for (const q of [
    '_csrf=tok&_csrf=',
    '_CSRF=tok&_csrf=',
    'Xsrf_Token=tok&xsrf_token=%20',
    '_csrf=tok',
    // R3-05 review: bracket-nested, dotted, array-bracket, and semicolon-delimited query tokens veto too.
    'profile%5B_csrf%5D=tok',
    'profile%5B_CSRF%5D=tok&profile%5B_csrf%5D=',
    '_csrf%5B%5D=tok',
    'meta._csrf=tok',
    'profile%5B0%5D%5Bauthenticity_token%5D=tok',
    '_csrf%5Bvalue%5D=tok',
    'a=1;_csrf=tok',
    'a=1;_CSRF=tok;_csrf=',
  ]) {
    const r = sendable(q)
    assert.equal(r.sendable, false, q)
    assert.match(r.reason ?? '', /anti-CSRF query token/, q)
    const v = confirms(q)
    assert.equal(v.confirmed, false, q)
    assert.match(v.reason, /anti-CSRF query token/, q)
  }
  // Route-only fallback when pathAndQuery is omitted on the ImpactStep.
  const step = buildCsrfLog('').toImpactStep('prb', { arm: 'probe' })!
  const routeOnly = isCrossSiteSendableCsrfRequest(
    { ...step, pathAndQuery: undefined, route: '/account/email?_csrf=tok' },
    ORIGIN,
  )
  assert.equal(routeOnly.sendable, false)
  assert.match(routeOnly.reason ?? '', /anti-CSRF query token/)
})
