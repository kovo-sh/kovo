// @fixes C60-52A1DF341A-CSRF-TOKEN-FIELD-SPLIT-BRAIN
// @fixes QA-A51AED10E-N4
/**
 * The kernel's anti-CSRF field-name veto covers every framework anti-forgery form field the host harvests (one shared
 * `classifyAntiForgeryFormField` in core/http/credential-headers.ts). Before the fix `_token`, `csrfmiddlewaretoken` and
 * `csrf-token` read as token-less, so a token-guarded request looked cross-site sendable and the CSRF claim confirmed.
 * Clean twins: non-token fields stay sendable and confirm.
 * Defensive QA framing: pure in-memory differential verification fixtures only.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import { extractCsrfFromBody } from '../src/server/core/http/csrf-extract.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { isCrossSiteSendableCsrfRequest, verifyReceipt } from '../src/server/proof-receipt.ts'
import { buildAgentScriptReceipt } from './helpers/agent-script-receipt.ts'

const ORIGIN = 'https://app.example.invalid'
const FORM = 'application/x-www-form-urlencoded'
const HOST_FIELD_NAMES = [
  '_csrf',
  'csrf',
  'csrf_token',
  'csrf-token',
  'csrftoken',
  'csrfmiddlewaretoken',
  '__RequestVerificationToken',
  'authenticity_token',
  '_token',
  'xsrf-token',
]

function buildCsrfLog(query: string, body: string, contentType: string = FORM): HostFactLog {
  const log = new HostFactLog()
  const base = { origin: ORIGIN, status: 200, actor: 'alice', actorRoleLabel: 'member (acme)' }
  const pq = query ? `/account/email?${query}` : '/account/email'
  log.recordExchange({
    ...base,
    seq: 1,
    exchangeId: 'pre',
    method: 'GET',
    pathAndQuery: '/account/email',
    requestHeaders: { cookie: 'sid=sess_t' },
    responseHeaders: { 'set-cookie': 'sid=sess_t; Path=/; SameSite=None; Secure' },
    rawResponseBody: '{"email":"old@acme.example"}',
  })
  log.recordExchange({
    ...base,
    seq: 2,
    exchangeId: 'prb',
    method: 'POST',
    pathAndQuery: pq,
    requestHeaders: {
      cookie: 'sid=sess_t',
      origin: 'https://other-site.invalid',
      'content-type': contentType,
    },
    rawRequestBody: body,
    rawResponseBody: '{"email":"new@acme.example"}',
  })
  log.recordExchange({
    ...base,
    seq: 3,
    exchangeId: 'post',
    method: 'GET',
    pathAndQuery: '/account/email',
    requestHeaders: { cookie: 'sid=sess_t' },
    rawResponseBody: '{"email":"new@acme.example"}',
  })
  return log
}

function verdict(
  query: string,
  body: string,
  contentType: string = FORM,
): { sendable: boolean; confirmed: boolean; reason: string } {
  const log = buildCsrfLog(query, body, contentType)
  const s = isCrossSiteSendableCsrfRequest(log.toImpactStep('prb', { arm: 'probe' })!, ORIGIN)
  const built = buildAgentScriptReceipt({
    origin: ORIGIN,
    title: 'csrf token field parity',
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
  return {
    sendable: s.sendable,
    confirmed: res.confirmed,
    reason: `${s.reason ?? ''} | ${res.reason}`,
  }
}

test('every host anti-forgery form field name vetoes CSRF sendability in body and query position', () => {
  for (const name of HOST_FIELD_NAMES) {
    const field = encodeURIComponent(name)
    for (const [query, body] of [
      ['', `email=new%40acme.example&${field}=tok123`],
      [`${field}=tok123`, 'email=new%40acme.example'],
    ] as const) {
      const v = verdict(query, body)
      assert.equal(v.sendable, false, `${name} ${query || body}`)
      assert.equal(v.confirmed, false, `${name} ${query || body}`)
      assert.match(v.reason, /anti-CSRF (?:body|query) token/, name)
    }
  }
})

test('clean twins: non-token fields stay cross-site sendable and confirm', () => {
  for (const body of [
    'email=new%40acme.example',
    'email=new%40acme.example&token_type=bearer',
    'email=new%40acme.example&csrf_note=x',
  ]) {
    const v = verdict('', body)
    assert.equal(v.sendable, true, body)
    assert.equal(v.confirmed, true, `${body}: ${v.reason}`)
  }
})

test('R3-05 near-miss: nested text/plain JSON csrfmiddlewaretoken vetoes; its token-less twin confirms', () => {
  // The parity corpus CSRF paths reject before the body scan, so the pinned case's probe body is replayed here.
  const id = 'r305-c60-52a1df341a-csrf-textplain-json-nested-middlewaretoken-fp'
  const fixture = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
  ) as {
    exchanges: { id: string; requestJson?: string; requestHeaders?: Record<string, string> }[]
  }
  const probe = fixture.exchanges.find(e => e.id === 'prb_ftok')!
  const contentType = probe.requestHeaders!['content-type']!
  assert.equal(contentType, 'text/plain')
  const body = probe.requestJson!
  const guarded = verdict('', body, contentType)
  assert.equal(guarded.sendable, false, guarded.reason)
  assert.equal(guarded.confirmed, false, guarded.reason)
  assert.ok(/anti-CSRF body token "csrfmiddlewaretoken"/.test(guarded.reason), guarded.reason)
  const parsed = JSON.parse(body) as { profile: Record<string, string> }
  delete parsed.profile['csrfmiddlewaretoken']
  const twin = verdict('', JSON.stringify(parsed), contentType)
  assert.equal(twin.sendable, true, twin.reason)
  assert.equal(twin.confirmed, true, twin.reason)
})

test('QA-A51AED10E n4: every hidden field the host harvests (generic `token` fallback included) vetoes in the kernel', () => {
  for (const name of ['form_token', 'formToken', 'user[formToken]', '_xsrf', ...HOST_FIELD_NAMES]) {
    const html = `<form method="post"><input type="hidden" name="${name}" value="f1a2b3c4"></form>`
    const harvested = extractCsrfFromBody('text/html', html)
    assert.equal(harvested?.formField?.detectedName, name, `host harvests ${name}`)
    const field = encodeURIComponent(name)
    for (const [query, body] of [
      ['', `email=new%40acme.example&${field}=f1a2b3c4`],
      [`${field}=f1a2b3c4`, 'email=new%40acme.example'],
    ] as const) {
      const v = verdict(query, body)
      assert.equal(v.sendable, false, `${name} ${query || body}`)
      assert.equal(v.confirmed, false, `${name} ${query || body}`)
    }
  }
})

test('R3-05 near-miss: an ordinal generic `token` field is not harvested yet still vetoes (numeric nonce)', () => {
  for (const name of ['form_token', 'formToken', 'page_token']) {
    const html = `<form method="post"><input type="hidden" name="${name}" value="4829174621"></form>`
    assert.equal(extractCsrfFromBody('text/html', html), null, name)
    for (const [query, body] of [
      ['', `email=new%40acme.example&${name}=4829174621`],
      [`${name}=4829174621`, 'email=new%40acme.example'],
    ] as const) {
      const v = verdict(query, body)
      assert.equal(v.sendable, false, `${name} ${query || body}`)
      assert.equal(v.confirmed, false, `${name} ${query || body}`)
    }
  }
})

test('QA-A51AED10E n4 clean twins: non-`token` generic fields are not harvested and stay sendable', () => {
  for (const [name, value] of [
    ['token_type', 'bearer'],
    ['record_id', 'f1a2b3c4'],
  ] as const) {
    const html = `<form method="post"><input type="hidden" name="${name}" value="${value}"></form>`
    assert.equal(extractCsrfFromBody('text/html', html), null, name)
    const v = verdict('', `email=new%40acme.example&${name}=${value}`)
    assert.equal(v.sendable, true, `${name}: ${v.reason}`)
    assert.equal(v.confirmed, true, `${name}: ${v.reason}`)
  }
})
