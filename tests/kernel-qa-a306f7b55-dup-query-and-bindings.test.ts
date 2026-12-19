// @kernel
/**
 * QA-A306F7B55-KERNEL-DUP-QUERY-AND-BINDINGS (R3-05): bug-hunt a306f7b55 kernel flush. Each row pins the rejecting
 * bypass beside its confirming clean twin:
 *   - n10 `auth-state-machine.ts` `requestSig`: a negative control whose repeated query key carries its values in
 *     another wire order (or whose `=` aliases across key / value) is never "the transition minus the parameter";
 *   - n11 `proof-receipt-4.ts` anti-CSRF query veto: a non-empty token hidden behind a later case-variant duplicate
 *     (or an unreadable query) is never cross-site sendable;
 *   - `host-fact-log.ts` `resolveSameSite`: a straddling prior Set-Cookie, or the exchange's own post-request
 *     response, only tightens (never cites `None`); `fromTranscriptStore` binds the store body to the signed digest;
 *   - `impact-step-binding.ts` `readsCreatedObject`: only a cited, successful probe's server-minted id never named by a
 *     pre-probe request / response plane is a created object;
 *   - `family-5.ts` dual-org cache bleed: control and bled read bind one host-attested principal;
 *   - the `lossyQueryMap` static ban in `scripts/check-kernel-identity-primitives.ts` (real process).
 * Rejecting FP corpus pin: `tests/parity/corpus/r305-qa-a306f7b55-dup-query-csrf-and-cachebleed-fp.json`.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  BASELINE_FILE,
  MANIFEST_FILE,
  OUTCOME_FILE,
  PRIMITIVE_FILE,
  main,
} from '../scripts/check-kernel-identity-primitives.ts'
import { runCliInProcess } from './helpers/run-cli-in-process.ts'
import { HostFactLog, type HostExchangeFactInput } from '../src/server/host-fact-log.ts'
import { buildEvidenceFactGraph, type RawFactExchangeInput } from '../src/server/kernel/index.ts'
import {
  readsCreatedObject,
  type BindingStep,
} from '../src/server/kernel/invariants/impact-step-binding.ts'
import { evaluateAuthStateMachineOracle } from '../src/server/kernel/oracles/auth-state-machine.ts'
import type { HostSignedRecord } from '../src/server/kernel/oracles/family-1.ts'
import { evaluateDualTenantAbac } from '../src/server/kernel/oracles/family-5.ts'
import { isCrossSiteSendableCsrfRequest } from '../src/server/kernel/receipts/proof-receipt-4.ts'
import { TranscriptStore } from '../src/server/verify-claims.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')

// --- n10: auth-state-machine negative-control pairing ----------------------------------------------------------------
const ATT = 'Bearer att-session-a306f7b55-4c7d1e'
function asmEx(
  id: string,
  seq: number,
  method: string,
  path: string,
  status: number,
  req?: unknown,
  res?: unknown,
): RawFactExchangeInput {
  return {
    exchangeId: id,
    seq,
    origin: 'https://app.test',
    method,
    pathAndQuery: path,
    actorPersona: 'mallory',
    status,
    requestHeaders: { authorization: ATT },
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req), requestJson: req }),
    ...(res === undefined ? {} : { responseBody: JSON.stringify(res), responseJson: res }),
  }
}
function asm(ctlPath: string, stepPath: string) {
  const exchanges = [
    asmEx('base', 1, 'GET', '/admin/settings', 403, undefined, { error: 'forbidden' }),
    asmEx('ctl', 2, 'POST', ctlPath, 403, { code: 'inv-code-1' }, { error: 'forbidden' }),
    asmEx('step', 3, 'POST', stepPath, 200, { code: 'inv-code-1', role: 'admin' }, { ok: true }),
    asmEx('read', 4, 'GET', '/admin/settings', 200, undefined, { plan: 'enterprise' }),
  ]
  return evaluateAuthStateMachineOracle({
    graph: buildEvidenceFactGraph({ exchanges, mintedCanaries: [] }),
    claim: {
      attackerPrincipal: 'mallory',
      baselineExchangeId: 'base',
      transitionExchangeId: 'step',
      controlExchangeId: 'ctl',
      readbackExchangeId: 'read',
      flawedParameter: 'role',
    },
  })
}

describe('n10 auth-state-machine requestSig keeps canonical duplicate-key identity', () => {
  it('clean twin: a control repeating the transition query in the same wire order pairs and confirms', () => {
    const res = asm('/invitations/accept?org=a&org=b', '/invitations/accept?org=a&org=b')
    assert.equal(res.confirmed, true, `${res.rejectedBy}: ${res.reason}`)
  })
  it('a control whose repeated key carries its values in another wire order never pairs', () => {
    const res = asm('/invitations/accept?org=b&org=a', '/invitations/accept?org=a&org=b')
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'control_not_paired', res.reason)
  })
  it('a `=` inside a decoded key never aliases one inside a decoded value', () => {
    const res = asm('/invitations/accept?a%3Db=c', '/invitations/accept?a=b%3Dc')
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'control_not_paired', res.reason)
  })
  it('an unreadable query plane (malformed percent escape) never pairs (fail closed)', () => {
    const res = asm('/invitations/accept?org=%zz', '/invitations/accept?org=%zz')
    assert.equal(res.confirmed, false)
  })
})

// --- n11 + SameSite: host fact log -> CSRF sendability ---------------------------------------------------------------
const CSRF_ORIGIN = 'https://app.example.invalid'
const FORM = 'application/x-www-form-urlencoded'
type Rec = Partial<HostExchangeFactInput>
function csrfLog(probe: Rec, prior: Rec | null): HostFactLog {
  const log = new HostFactLog()
  const base = { method: 'GET', origin: CSRF_ORIGIN, pathAndQuery: '/account/email', status: 200 }
  if (prior)
    log.recordExchange({
      ...base,
      actor: 'alice',
      actorRoleLabel: 'member (acme)',
      seq: 1,
      exchangeId: 'pre',
      requestHeaders: { cookie: 'sid=sess_a306' },
      rawResponseBody: '{"email":"old@acme.example"}',
      ...prior,
    })
  log.recordExchange({
    ...base,
    actor: 'alice',
    actorRoleLabel: 'member (acme)',
    seq: 2,
    exchangeId: 'prb',
    method: 'POST',
    requestHeaders: {
      cookie: 'sid=sess_a306',
      origin: 'https://other.invalid',
      'content-type': FORM,
    },
    rawRequestBody: 'email=new%40acme.example',
    rawResponseBody: '{"email":"new@acme.example"}',
    ...probe,
  })
  return log
}
const NONE_ISSUE = {
  responseHeaders: { 'set-cookie': 'sid=sess_a306; Path=/; SameSite=None; Secure' },
}
const sendable = (log: HostFactLog) =>
  isCrossSiteSendableCsrfRequest(log.toImpactStep('prb', { arm: 'probe' })!, CSRF_ORIGIN)

describe('n11 anti-CSRF query veto reads every decoded query pair', () => {
  it('clean twin: a token-less cross-site form POST with an attested SameSite=None cookie is sendable', () => {
    assert.equal(sendable(csrfLog({}, NONE_ISSUE)).sendable, true)
  })
  it('a non-empty token hidden behind a later case-variant duplicate is never sendable', () => {
    const r = sendable(
      csrfLog({ pathAndQuery: '/account/email?CSRF_TOKEN=tok-a306&csrf_token=' }, NONE_ISSUE),
    )
    assert.equal(r.sendable, false)
    assert.match(r.reason ?? '', /anti-CSRF query token "CSRF_TOKEN"/)
  })
  it('a whitespace-variant duplicate, doubled `?`, and semicolon-delimited leading-`?` never hide the token', () => {
    for (const q of [
      '?csrf_token=tok-a306&%20csrf_token%20=',
      '??csrf_token=tok-a306',
      '??%20csrf_token=tok-a306',
      '???csrf_token=tok-a306',
      '?a=1;?_csrf=tok-a306',
      '?a=1;??%20csrf_token=tok-a306',
    ]) {
      const r = sendable(csrfLog({ pathAndQuery: `/account/email${q}` }, NONE_ISSUE))
      assert.equal(r.sendable, false, q)
    }
  })
  it('an unreadable query plane may carry a token, so it is never sendable', () => {
    const r = sendable(csrfLog({ pathAndQuery: '/account/email?x=%zz' }, NONE_ISSUE))
    assert.equal(r.sendable, false)
    assert.match(r.reason ?? '', /not a readable urlencoded plane/)
  })
})

describe('host-fact-log resolveSameSite cites only a Set-Cookie that settled before the request', () => {
  it('clean twin: a prior bound None issuance that completed before the request was sent is cited', () => {
    const log = csrfLog(
      { startedAt: 2000, endedAt: 2100 },
      { ...NONE_ISSUE, startedAt: 1000, endedAt: 1100 },
    )
    assert.equal(log.resolveSameSite('prb'), 'None')
  })
  it('a prior issuance still in flight when the request was sent (straddle) only tightens to Lax', () => {
    const log = csrfLog(
      { startedAt: 2000, endedAt: 2400 },
      { ...NONE_ISSUE, startedAt: 1000, endedAt: 2200 },
    )
    assert.equal(log.resolveSameSite('prb'), 'Lax')
    assert.equal(sendable(log).sendable, false)
  })
  it('a stamped prior issuance against an unstamped request never orders (fail closed)', () => {
    const log = csrfLog({}, { ...NONE_ISSUE, startedAt: 1000, endedAt: 1100 })
    assert.equal(log.resolveSameSite('prb'), 'Lax')
  })
  it('a straddling Strict issuance still tightens to Strict', () => {
    const strict = { responseHeaders: { 'set-cookie': 'sid=sess_a306; Path=/; SameSite=Strict' } }
    const log = csrfLog(
      { startedAt: 2000, endedAt: 2400 },
      { ...strict, startedAt: 1000, endedAt: 2200 },
    )
    assert.equal(log.resolveSameSite('prb'), 'Strict')
  })
  it("the exchange's own post-request None re-issue never attests None for the cookie it sent", () => {
    const log = csrfLog(NONE_ISSUE, null)
    assert.equal(log.resolveSameSite('prb'), 'Lax')
    assert.equal(sendable(log).sendable, false)
  })
  it('R3-05: a straddling None issuance never downgrades an earlier settled Strict cookie to Lax (blocks GET CSRF)', () => {
    const log = new HostFactLog()
    const base = {
      method: 'GET',
      origin: CSRF_ORIGIN,
      pathAndQuery: '/account/email',
      status: 200,
      actor: 'alice',
      actorRoleLabel: 'member (acme)',
      requestHeaders: { cookie: 'sid=sess_a306' },
      rawResponseBody: '{}',
    }
    log.recordExchange({
      ...base,
      seq: 1,
      exchangeId: 'strict1',
      startedAt: 1000,
      endedAt: 1100,
      responseHeaders: { 'set-cookie': 'sid=sess_a306; Path=/; SameSite=Strict; Secure' },
    })
    log.recordExchange({
      ...base,
      seq: 2,
      exchangeId: 'straddle_none',
      startedAt: 1900,
      endedAt: 2050,
      ...NONE_ISSUE,
    })
    log.recordExchange({
      ...base,
      seq: 3,
      exchangeId: 'prb',
      startedAt: 2000,
      endedAt: 2200,
      requestHeaders: { cookie: 'sid=sess_a306', origin: 'https://other.invalid' },
    })
    assert.equal(log.resolveSameSite('prb'), 'Strict')
    assert.equal(sendable(log).sendable, false)
  })
  it('R3-05: a later-completing settled Strict issuance beats an earlier-completing None with higher seq', () => {
    const log = new HostFactLog()
    const base = {
      method: 'GET',
      origin: CSRF_ORIGIN,
      pathAndQuery: '/account/email',
      status: 200,
      actor: 'alice',
      actorRoleLabel: 'member (acme)',
      requestHeaders: { cookie: 'sid=sess_a306' },
      rawResponseBody: '{}',
    }
    log.recordExchange({
      ...base,
      seq: 1,
      exchangeId: 'strict_slow',
      startedAt: 1000,
      endedAt: 1500,
      responseHeaders: { 'set-cookie': 'sid=sess_a306; Path=/; SameSite=Strict; Secure' },
    })
    log.recordExchange({
      ...base,
      seq: 2,
      exchangeId: 'none_fast',
      startedAt: 1100,
      endedAt: 1200,
      ...NONE_ISSUE,
    })
    log.recordExchange({
      ...base,
      seq: 3,
      exchangeId: 'prb',
      method: 'POST',
      startedAt: 2000,
      endedAt: 2100,
      requestHeaders: {
        cookie: 'sid=sess_a306',
        origin: 'https://other.invalid',
        'content-type': FORM,
      },
      rawRequestBody: 'email=new%40acme.example',
    })
    assert.equal(log.resolveSameSite('prb'), 'Strict')
    assert.equal(sendable(log).sendable, false)
  })
  it('R3-05 clean twin: a settled None completing strictly after a settled Strict resolves None', () => {
    const log = new HostFactLog()
    const base = {
      method: 'GET',
      origin: CSRF_ORIGIN,
      pathAndQuery: '/account/email',
      status: 200,
      actor: 'alice',
      actorRoleLabel: 'member (acme)',
      requestHeaders: { cookie: 'sid=sess_a306' },
      rawResponseBody: '{}',
    }
    log.recordExchange({
      ...base,
      seq: 1,
      exchangeId: 'strict1',
      startedAt: 1000,
      endedAt: 1100,
      responseHeaders: { 'set-cookie': 'sid=sess_a306; Path=/; SameSite=Strict; Secure' },
    })
    log.recordExchange({
      ...base,
      seq: 2,
      exchangeId: 'none2',
      startedAt: 1200,
      endedAt: 1300,
      ...NONE_ISSUE,
    })
    log.recordExchange({
      ...base,
      seq: 3,
      exchangeId: 'prb',
      method: 'POST',
      startedAt: 2000,
      endedAt: 2100,
      requestHeaders: {
        cookie: 'sid=sess_a306',
        origin: 'https://other.invalid',
        'content-type': FORM,
      },
      rawRequestBody: 'email=new%40acme.example',
    })
    assert.equal(log.resolveSameSite('prb'), 'None')
    assert.equal(sendable(log).sendable, true)
  })
  it('R3-05: overlapping settled Strict (1000..1400) and None (1100..1500) issuances fail closed to Strict', () => {
    for (const [sEnd, nStart] of [
      [1400, 1100],
      [1200, 1200],
    ] as const) {
      const log = new HostFactLog()
      const base = {
        method: 'GET',
        origin: CSRF_ORIGIN,
        pathAndQuery: '/account/email',
        status: 200,
        actor: 'alice',
        actorRoleLabel: 'member (acme)',
        requestHeaders: { cookie: 'sid=sess_a306' },
        rawResponseBody: '{}',
      }
      log.recordExchange({
        ...base,
        seq: 1,
        exchangeId: 'strict_overlap',
        startedAt: 1000,
        endedAt: sEnd,
        responseHeaders: { 'set-cookie': 'sid=sess_a306; Path=/; SameSite=Strict; Secure' },
      })
      log.recordExchange({
        ...base,
        seq: 2,
        exchangeId: 'none_overlap',
        startedAt: nStart,
        endedAt: 1500,
        ...NONE_ISSUE,
      })
      log.recordExchange({
        ...base,
        seq: 3,
        exchangeId: 'prb',
        method: 'POST',
        startedAt: 2000,
        endedAt: 2100,
        requestHeaders: {
          cookie: 'sid=sess_a306',
          origin: 'https://other.invalid',
          'content-type': FORM,
        },
        rawRequestBody: 'email=new%40acme.example',
      })
      assert.equal(log.resolveSameSite('prb'), 'Strict')
      assert.equal(sendable(log).sendable, false)
    }
  })
  it('R3-05: vault-attested custody Strict SameSite is never weakened by an earlier settled None issuance', () => {
    const log = csrfLog(
      {
        startedAt: 2000,
        endedAt: 2100,
        wireCredentialProvenance: {
          authenticated: true,
          source: 'persona_vault',
          personaHandle: 'alice',
          session: null,
          cookieNames: ['sid'],
          vaultCookieNames: ['sid'],
          jarCookieNames: [],
          headerNames: [],
          vaultHeaderNames: [],
          callerAuthHeaderNames: [],
          sources: ['persona_vault'],
          authMutated: false,
          vaultCookieSameSite: { sid: 'Strict' },
        },
      },
      { ...NONE_ISSUE, startedAt: 1000, endedAt: 1100 },
    )
    assert.equal(log.resolveSameSite('prb'), 'Strict')
    assert.equal(sendable(log).sendable, false)
  })
})

const sha256 = (s: string) => createHash('sha256').update(s).digest('hex')
function storeExchange(store: TranscriptStore, stored: string, wire: string) {
  return store.record({
    op: 'http',
    startedAt: store.size + 1,
    durationMs: 5,
    request: {
      origin: 'http://app.local',
      method: 'PATCH',
      pathAndQuery: '/api/items/9',
      headers: { 'content-type': 'application/json' },
      bodyBytes: Buffer.byteLength(wire),
      bodySha256: sha256(wire),
      personaHandle: 'alice',
      actorRoleLabel: null,
      nonce: 'n-a306f7b55',
    },
    response: {
      status: 200,
      headers: { 'content-type': 'application/json' },
      bodyBytes: 2,
      bodySha256: sha256('{}'),
      mediaType: 'application/json',
    },
    body: '{}',
    rawRequestBody: stored,
  })
}

describe('host-fact-log fromTranscriptStore binds the store request body to the signed digest', () => {
  it('clean twin: a store body matching the signed digest is the rebuilt request body', () => {
    const store = new TranscriptStore()
    const ex = storeExchange(store, '{"name":"wire"}', '{"name":"wire"}')
    const log = HostFactLog.fromTranscriptStore(store)
    assert.equal(log.getExchange(ex.exchangeId)?.rawRequestBody, '{"name":"wire"}')
  })
  it('a store body the signed digest contradicts is never the rebuilt request body', () => {
    const store = new TranscriptStore()
    const ex = storeExchange(store, '{"name":"forged"}', '{"name":"wire"}')
    const log = HostFactLog.fromTranscriptStore(store)
    assert.notEqual(log.getExchange(ex.exchangeId)?.rawRequestBody, '{"name":"forged"}')
  })
  it('a store body cut at its record ceiling yields to the digest-checked capture of the full body', () => {
    const full = JSON.stringify({ blob: 'x'.repeat(600 * 1024), tail: 'probe-only' })
    const store = new TranscriptStore()
    const ex = storeExchange(store, full, full)
    const log = HostFactLog.fromTranscriptStore(store, {
      rawRequestBodies: new Map([[ex.exchangeId, full]]),
    })
    assert.equal(log.getExchange(ex.exchangeId)?.rawRequestBody, full)
  })
})

// --- impact-step-binding readsCreatedObject --------------------------------------------------------------------------
type Step = BindingStep & { readonly json?: unknown }
const step = (o: Partial<Step> & Pick<Step, 'method' | 'route'>): Step => ({
  status: 200,
  actor: { handle: 'alice' },
  pathAndQuery: o.route,
  ...o,
})
const idsOf = (json: unknown): ReadonlySet<string> => {
  const id = (json as { id?: unknown } | null)?.id
  return new Set(typeof id === 'string' ? [id] : [])
}
const ID = 'note-7f3c9a21'
const before = step({ method: 'GET', route: '/notes', json: { items: [] } })
const probe = step({ method: 'POST', route: '/notes', status: 201, json: { id: ID } })
const read = step({ method: 'GET', route: `/notes/${ID}`, json: { id: ID, title: 't' } })

describe('impact-step-binding readsCreatedObject binds only a server-minted fresh id', () => {
  it('clean twin: a cited successful create whose id no pre-probe plane names is a created object', () => {
    assert.equal(readsCreatedObject([before, probe, read], probe, read, idsOf), true)
  })
  it('an uncited probe, or one that failed, never creates an object', () => {
    assert.equal(readsCreatedObject([before, read], probe, read, idsOf), false)
    const denied = { ...probe, status: 403 }
    assert.equal(readsCreatedObject([before, denied, read], denied, read, idsOf), false)
  })
  it('a client-chosen id (named by the probe request) may name an existing object', () => {
    const upsert = { ...probe, requestBody: JSON.stringify({ id: ID, title: 't' }) }
    assert.equal(readsCreatedObject([before, upsert, read], upsert, read, idsOf), false)
  })
  it('R3-05: an encoded client-chosen id (form %XX, JSON \\uXXXX value or key, path-in-query, semicolon query) or lossy/folded probe body fails closed', () => {
    for (const bad of [
      { ...probe, requestBody: 'id=note%2D7f3c9a21&title=t' },
      { ...probe, requestBody: '{"id":"\\u006eote-7f3c9a21","title":"t"}' },
      { ...probe, requestBody: '{"items":{"\\u006eote-7f3c9a21":{"title":"t"}}}' },
      { ...probe, pathAndQuery: `/notes?ref=%2Fnotes%2F${ID}` },
      { ...probe, pathAndQuery: `/notes?a=0;ref=${ID}` },
      { ...probe, body: `{"id":"other","id":"${ID}"}` },
      {
        ...probe,
        requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
        requestBody: 'id=%zz',
      },
      { ...probe, requestJson: { big: 9007199254740993 } },
    ])
      assert.equal(readsCreatedObject([before, bad, read], bad, read, idsOf), false)
  })
  it('an id a pre-probe query, request body, response header, deep/non-id JSON, folded JSON, or unparsed response already named is not fresh', () => {
    const many = [...Array.from({ length: 16 }, (_, i) => ({ id: `other-${i}` })), { id: ID }]
    for (const prior of [
      step({ method: 'GET', route: '/search', pathAndQuery: `/search?ref=${ID}` }),
      step({ method: 'GET', route: '/search', pathAndQuery: `/search?ref=%2Fnotes%2F${ID}` }),
      step({ method: 'GET', route: '/search', pathAndQuery: `/search?a=0;ref=${ID}` }),
      step({ method: 'POST', route: '/drafts', requestBody: `ref=${ID}` }),
      step({ method: 'GET', route: '/notes.html', body: `<li data-id="${ID}">t</li>` }),
      step({ method: 'GET', route: '/search', pathAndQuery: '/search?q=%zz' }),
      step({ method: 'GET', route: '/me', json: { user_id: ID } }),
      step({ method: 'GET', route: '/notes', json: { items: many } }),
      step({
        method: 'GET',
        route: '/notes',
        json: { id: 'other' },
        body: `{"id":"${ID}","id":"other"}`,
      }),
      step({
        method: 'GET',
        route: '/redirect',
        json: { ok: true },
        responseHeaders: { location: `/notes/${ID}` },
      }),
    ])
      assert.equal(readsCreatedObject([prior, probe, read], probe, read, idsOf), false)
  })
  it('R3-05: numeric id freshness vetoes leading-?/trimmed/semicolon id queries while preserving ?page=1 clean twin', () => {
    const numIds = (json: unknown): ReadonlySet<string> => {
      const id = (json as { id?: unknown } | null)?.id
      return new Set(typeof id === 'string' || typeof id === 'number' ? [String(id)] : [])
    }
    const nProbe = step({ method: 'POST', route: '/orders', status: 201, json: { id: 1 } })
    const nRead = step({ method: 'GET', route: '/orders/1', json: { id: 1 } })
    const pageBefore = step({
      method: 'GET',
      route: '/orders',
      pathAndQuery: '/orders?page=1',
      json: { page: 1 },
    })
    assert.equal(readsCreatedObject([pageBefore, nProbe, nRead], nProbe, nRead, numIds), true)
    for (const q of ['/orders??id=1', '/orders?%20id=1', '/orders?id=%201', '/orders?a=0;id=1']) {
      const prior = step({ method: 'GET', route: '/orders', pathAndQuery: q, json: { ok: true } })
      assert.equal(readsCreatedObject([prior, nProbe, nRead], nProbe, nRead, numIds), false, q)
    }
  })
})

// --- family-5 dual-org cache bleed principal binding -----------------------------------------------------------------
const T0 = 1_700_000_000_000
const rec = (o: Partial<HostSignedRecord> & { id: string }): HostSignedRecord => ({
  hostSignature: `hmac-sha256:${o.id}:a306f7b55cafe`,
  timestampMs: T0,
  status: 200,
  method: 'GET',
  route: '/api/resource',
  surface: 'http',
  ...o,
})
const bleed = (ctl: Partial<HostSignedRecord>, bled: Partial<HostSignedRecord>) =>
  evaluateDualTenantAbac({
    mode: 'dual_org_cache_bleed',
    actor: { actorId: 'user_dual', rolesByTenant: { org_alpha: 'admin', org_beta: 'viewer' } },
    primeTenantId: 'org_alpha',
    targetTenantId: 'org_beta',
    baselineDeniedControl: rec({ id: 'c1', status: 403, timestampMs: T0, ...ctl }),
    primeAction: rec({ id: 'p1', timestampMs: T0 + 100 }),
    bledAccess: rec({
      id: 'b1',
      timestampMs: T0 + 200,
      artifactDigest: 'sha256:export-beta-a306',
      json: { records: [{ id: 'r1', title: 'Quarterly plan draft' }] },
      ...bled,
    }),
    observedTenantId: 'org_beta',
  })
const auth = { requestHeaders: { authorization: 'Bearer dual-member-b-a306' } }
const anon = { requestHeaders: { accept: 'application/json' } }

describe('family-5 dual-org cache bleed binds one host-attested principal', () => {
  it('clean twin: the judged actor on one wire credential confirms', () => {
    const same = { ...auth, actorId: 'user_dual' }
    assert.equal(bleed(same, same).satisfied, true)
  })
  it('a bled read anonymous on the wire beside a credentialed control (or vice versa) is unbound', () => {
    for (const [c, b] of [
      [auth, anon],
      [anon, auth],
    ] as const) {
      const res = bleed(c, b)
      assert.equal(res.satisfied, false)
      assert.equal(res.reason, 'actor_record_mismatch')
    }
  })
  it('a blank actor id beside a recorded one is unbound', () => {
    const res = bleed({ ...auth, actorId: 'user_dual' }, auth)
    assert.equal(res.satisfied, false)
    assert.equal(res.reason, 'actor_record_mismatch')
  })
  it('R3-05: a wire credential on one arm beside an omitted header plane on the other is unbound', () => {
    for (const [c, b] of [
      [{ ...auth, actorId: 'user_dual' }, { actorId: 'user_dual' }],
      [{ actorId: 'user_dual' }, { ...auth, actorId: 'user_dual' }],
    ] as const) {
      const res = bleed(c, b)
      assert.equal(res.satisfied, false)
      assert.equal(res.reason, 'actor_record_mismatch')
    }
  })
})

// --- static ban: `lossyQueryMap` (in-process main) -------------------------------------------------------------------
const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
function fixture(kernelSrc: string, file = 'src/server/kernel/k.ts'): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-lqm-'))
  roots.push(root)
  for (const rel of [PRIMITIVE_FILE, OUTCOME_FILE]) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    copyFileSync(join(REPO, rel), join(root, rel))
  }
  mkdirSync(dirname(join(root, file)), { recursive: true })
  mkdirSync(join(root, 'scripts'), { recursive: true })
  writeFileSync(join(root, file), kernelSrc)
  writeFileSync(join(root, MANIFEST_FILE), JSON.stringify({ version: 1, files: [file] }))
  const pins = { anonLabelTable: {}, anonLabelCompare: {}, tolerantIdentity: {} }
  writeFileSync(
    join(root, BASELINE_FILE),
    JSON.stringify({ version: 1, description: 'fixture', primitive: PRIMITIVE_FILE, pins }),
  )
  return root
}
const run = (...args: string[]) => runCliInProcess(main, args)

describe('lossyQueryMap static ban (scripts/check-kernel-identity-primitives.ts)', () => {
  it('passes on the live repo with zero lossy query maps (QA-61AB3307A retired parseQueryMap)', async () => {
    const r = await run('--json')
    assert.equal(r.status, 0, r.stderr)
    const report = JSON.parse(r.stdout) as { lossyQueryMaps: { file: string }[] }
    assert.deepEqual(report.lossyQueryMaps, [])
  })
  it('teeth: every last-wins case-folded store over URLSearchParams fails with its file:line', async () => {
    const src = [
      `export function a(q: string) { const o: Record<string, string> = {}; for (const [k, v] of new URLSearchParams(q)) o[k.toLowerCase()] = v; return o }`,
      `export function b(u: URL) { const m = new Map(); for (const [k, v] of u.searchParams.entries()) { const lk = k.trim().toLowerCase(); m.set(lk, v) } return m }`,
      `export function c(sp: URLSearchParams) { const o: Record<string, string> = {}; for (const [k, v] of [...sp]) o[k.toUpperCase()] = v; return o }`,
    ].join('\n')
    const r = await run('--root', fixture(src))
    assert.equal(r.status, 1, r.stdout)
    assert.match(r.stderr, /k\.ts: 3 lossyQueryMap site\(s\) > allowed 0/)
    for (const line of [1, 2, 3]) assert.match(r.stderr, new RegExp(`k\\.ts:${line} last-wins`))
  })
  it('duplicate-rejecting, unfolded and wire-order reads pass', async () => {
    const src = [
      `export function a(q: string) { const m = new Map(); for (const [k, v] of new URLSearchParams(q)) { const nk = k.toLowerCase(); if (m.has(nk)) return null; m.set(nk, v) } return m }`,
      `export function b(q: string) { const o: Record<string, string[]> = {}; for (const [k, v] of new URLSearchParams(q)) (o[k] ??= []).push(v); return o }`,
      `export const c = (q: string) => [...new URLSearchParams(q)].map(([k, v]) => [k.toLowerCase(), v])`,
    ].join('\n')
    const r = await run('--root', fixture(src))
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /lossyQueryMap=0/)
  })
  it('the retired proof-receipt-2 pin is gone: one site there now fails at allowed 0', async () => {
    const legacy = 'src/server/kernel/receipts/proof-receipt-2.ts'
    const one = `export function a(q: string) { const o: Record<string, string> = {}; for (const [k, v] of new URLSearchParams(q)) o[k.toLowerCase()] = v; return o }\n`
    const r = await run('--root', fixture(one, legacy))
    assert.equal(r.status, 1)
    assert.match(r.stderr, /proof-receipt-2\.ts: 1 lossyQueryMap site\(s\) > allowed 0/)
    assert.equal((await run('--root', fixture('export {}\n', legacy))).status, 0)
  })
})
