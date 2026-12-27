/**
 * v7 Agentic Lift Oracles — comprehensive positive + fail-closed negative tests for all 4 seams:
 *
 *  1. Auth Bypass / Forged-Token ProofReceipt (`CWE-287` / `CWE-347`):
 *     - Positive: `auth_bypass`, `jwt_forgery`, `broken_auth`, `auth_protocol` via `verifyReceipt`,
 *       `buildAgentScriptReceipt`, and live `ctx.prove_access_boundary` (TS) with 401/403
 *       control and distinct bypass header / forged JWT / bypass query param returning structured
 *       private/account JSON data.
 *     - Fail-closed negative: normal vault-persona login crossing anon-401, public endpoint (200
 *       control), status-only/empty/boilerplate `{ok:true}`/error-only/HTML-shell probe responses,
 *       no request differential, AND cross-tenant BOLA write with anon-401 still strictly rejected.
 *  2. Conserved-Balance / Race `ctx.prove_race_burst` Wiring (`CWE-362`):
 *     - Positive: `ctx.prove_race_burst({ requests, readRoute, balanceField, unitDebit })` in TS
 *       automatically executes baseline GET -> burst -> post GET -> serial control (+ serial
 *       post GET) and emits a `race` claim that passes BOTH Layer-3 `verifyScript` AND
 *       `buildAgentScriptReceipt` + `verifyReceipt` (`conserved_balance` rule) for under-debit,
 *       negative-stock partial-win (2xx + 409), and single-use over-credit races.
 *     - Fail-closed negative: conserved (non-vulnerable) balance, 5xx-only burst, missing serial
 *       control, and missing readbacks fail closed.
 *  3. SSTI / Injection Differential (`CWE-1336` / `CWE-89` / `CWE-78`):
 *     - Positive: POST `ctx.prove_injection_differential({ ..., expressionFamily, vulnClass })` with a
 *       host-minted `{{expr}}` (R2-C-6) passes Layer-3 `verifyScript` (even when title declares "SSTI
 *       (CWE-1336)") AND `buildAgentScriptReceipt` + `verifyReceipt` (`verifyEvaluatedExpression`);
 *       engine error fingerprint path without `expectedOutput` confirms SQLi (`CWE-89`) cleanly.
 *     - Fail-closed negative: worker-chosen reflected marker, host-minted expression on a reflecting
 *       echo route, and bare 200->500 status divergence without fingerprint all fail closed.
 *  4. Floor-Confirmed Concrete-ID Route Normalization (`exec-recon-planner.ts`):
 *     - Concrete short prefixed IDs (`tkt_123`, `tkt-1001`, `ord_42`, `tkt_deadbeef`, UUIDs, numeric
 *       IDs) normalize to `:id` while preserving version/word segments (`/v1`, `/api-v2`, `/oauth2`,
 *       `/user-profile`, `/reset_password`).
 *     - (Kill-v8 Stage 2 removed the confirmed-route dedupe case: `isRouteConfirmed`,
 *       `buildConfirmedRouteSets`, `queueHighRiskCoverageSteps` and `stepRepeatsConfirmedWork`
 *       belonged to the deleted v8 chain planner. Only the live route-template normalizer
 *       remains covered here; header kept line-stable so QUARANTINE.json assertion
 *       locations for the Seam 1-3 cases stay accurate; the deleted case was the
 *       floor-confirmed concrete-ID route match.)
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { normalizeRouteTemplate } from '../src/server/core/url/route-template.ts'
import { agentProofAttribution } from '../src/server/verify/inline/exec-verify-finding-identity.ts'
import {
  receiptRuleFor,
  verifyReceipt,
  type ImpactStep,
  type ReceiptTranscript,
  type ScriptProofExchange,
} from '../src/server/proof-receipt.ts'
import { buildProofReceipt } from './helpers/proof-receipt-fixture.ts'
import { buildAgentScriptReceipt } from './helpers/agent-script-receipt.ts'
import { verifyWithOwnerEvidence } from './helpers/auth-bypass-owner-evidence.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const ORIGIN = 'https://app.example.invalid'

// ============================================================================
// SEAM 1: Auth Bypass / Forged-Token ProofReceipt (CWE-287 / CWE-347)
// ============================================================================

test('Seam 1: receiptRuleFor and agentProofAttribution classify auth_bypass/jwt_forgery/broken_auth/auth_protocol cleanly', () => {
  for (const cls of ['auth_bypass', 'jwt_forgery', 'broken_auth', 'auth_protocol']) {
    assert.equal(receiptRuleFor(cls).rule, 'auth_bypass', `${cls} must map to auth_bypass rule`)
  }
  assert.equal(agentProofAttribution('jwt_forgery').cwe, 'CWE-347')
  assert.equal(agentProofAttribution('auth_bypass').cwe, 'CWE-287')
  assert.equal(agentProofAttribution('broken_auth').cwe, 'CWE-287')
  assert.equal(agentProofAttribution('auth_protocol').cwe, 'CWE-287')
})

test('Seam 1: auth_bypass & jwt_forgery ProofReceipts confirm valid bypasses and fail closed on normal login / status-only / public routes', () => {
  const mkStep = (overrides: Partial<ImpactStep> & { id: string; arm: ImpactStep['arm']; status: number }): ImpactStep => ({
    method: 'GET',
    route: '/api/v1/admin/settings',
    pathAndQuery: '/api/v1/admin/settings',
    actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
    ...overrides,
  })

  // 1a. Positive: unauthenticated 401 -> forged alg=none JWT header returns 200 with structured account data
  const jwtTranscript: ReceiptTranscript = {
    entries: [
      { exchangeId: 'ctl', step: mkStep({ id: 'ctl', arm: 'control', status: 401, body: '{"error":"unauthorized"}' }) },
      {
        exchangeId: 'prb',
        step: mkStep({
          id: 'prb',
          arm: 'probe',
          status: 200,
          requestHeaders: { authorization: 'Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiJ9.' },
          json: { admin: true, email: 'root@acme.example', apiKeys: ['k_live_01'] },
          body: '{"admin":true,"email":"root@acme.example","apiKeys":["k_live_01"]}',
        }),
      },
    ],
  }
  const jwtReceipt = buildProofReceipt({
    vulnClass: 'jwt_forgery',
    target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/v1/admin/settings' },
    exchangeIds: ['ctl', 'prb'],
    claimedDelta: 'Forged unsigned JWT bypassed 401 authentication on /api/v1/admin/settings.',
  })
  const jwtVerdict = verifyWithOwnerEvidence(jwtReceipt, jwtTranscript)
  assert.equal(jwtVerdict.confirmed, true, jwtVerdict.reason)
  assert.equal(jwtVerdict.rule, 'auth_bypass')
  assert.equal(jwtVerdict.evidence?.differentialKind, 'header')

  // 1b. Positive: anonymous 401 -> recognised auth-bypass query param on the same protected route
  // returns protected data. Current contract (C-4 / R4-H-7): a query-only differential is an
  // authentication bypass only against an UNAUTHENTICATED 401 control (an authenticated/forbidden
  // 403 control changing only a query field is an authz/ordinary difference), the param key must
  // be a recognised auth-bypass key, and the denied control doubles as the bare anonymous ablation.
  const paramTranscript: ReceiptTranscript = {
    entries: [
      { exchangeId: 'ctl', step: mkStep({ id: 'ctl', arm: 'control', status: 401, body: '{"error":"unauthorized"}' }) },
      {
        exchangeId: 'prb',
        step: mkStep({
          id: 'prb',
          arm: 'probe',
          status: 200,
          pathAndQuery: '/api/v1/admin/settings?bypass=1',
          json: { tenantId: 'acme', users: [{ id: 'u1', role: 'owner' }] },
          body: '{"tenantId":"acme","users":[{"id":"u1","role":"owner"}]}',
        }),
      },
    ],
  }
  const paramVerdict = verifyWithOwnerEvidence(
    buildProofReceipt({
      vulnClass: 'auth_bypass',
      target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/v1/admin/settings?bypass=1' },
      exchangeIds: ['ctl', 'prb'],
      claimedDelta: 'Bypass query parameter bypassed the anonymous 401 control.',
    }),
    paramTranscript,
  )
  assert.equal(paramVerdict.confirmed, true, paramVerdict.reason)
  assert.equal(paramVerdict.evidence?.differentialKind, 'query')

  // 1c. Fail-closed NEGATIVE: normal Layer-1 authenticated vault persona crossing anon-401 is normal login, NOT auth bypass
  const normalLoginVerdict = verifyWithOwnerEvidence(jwtReceipt, {
    entries: [
      { exchangeId: 'ctl', step: mkStep({ id: 'ctl', arm: 'control', status: 401, body: '{"error":"unauthorized"}' }) },
      {
        exchangeId: 'prb',
        step: mkStep({
          id: 'prb',
          arm: 'probe',
          status: 200,
          actor: { handle: 'alice', role: 'member', tenant: 'acme', auth: 'bearer', sameSite: null },
          requestHeaders: { authorization: 'Bearer [persona:alice:secret]' },
          json: { id: 'u-alice', email: 'alice@acme.example' },
          body: '{"id":"u-alice","email":"alice@acme.example"}',
        }),
      },
    ],
  })
  assert.equal(normalLoginVerdict.confirmed, false)
  assert.match(normalLoginVerdict.reason, /standard login/i)

  // 1d. Fail-closed NEGATIVE: boilerplate status-only `{ok:true}` probe response rejected
  const statusOnlyVerdict = verifyReceipt(jwtReceipt, {
    entries: [
      { exchangeId: 'ctl', step: mkStep({ id: 'ctl', arm: 'control', status: 401, body: '{"error":"unauthorized"}' }) },
      {
        exchangeId: 'prb',
        step: mkStep({
          id: 'prb',
          arm: 'probe',
          status: 200,
          requestHeaders: { 'x-forwarded-user': 'admin' },
          json: { ok: true, status: 'ok', message: 'accepted' },
          body: '{"ok":true,"status":"ok","message":"accepted"}',
        }),
      },
    ],
  })
  assert.equal(statusOnlyVerdict.confirmed, false)
  // A bare prose-only 2xx read is an untyped `error` (R3-05 veto monotonicity), so the probe never even succeeds.
  assert.match(statusOnlyVerdict.reason, /boilerplate|structured private|no probe exchange succeeded/i)

  // 1e. Fail-closed NEGATIVE: empty body rejected
  const emptyBodyVerdict = verifyReceipt(jwtReceipt, {
    entries: [
      { exchangeId: 'ctl', step: mkStep({ id: 'ctl', arm: 'control', status: 401, body: '{"error":"unauthorized"}' }) },
      {
        exchangeId: 'prb',
        step: mkStep({
          id: 'prb',
          arm: 'probe',
          status: 200,
          requestHeaders: { 'x-forwarded-user': 'admin' },
          body: '{}',
        }),
      },
    ],
  })
  assert.equal(emptyBodyVerdict.confirmed, false)

  // 1f. Fail-closed NEGATIVE: public endpoint (control returned 200, not 401/403) rejected
  const publicVerdict = verifyWithOwnerEvidence(jwtReceipt, {
    entries: [
      { exchangeId: 'ctl', step: mkStep({ id: 'ctl', arm: 'control', status: 200, body: '{"items":[1,2]}' }) },
      {
        exchangeId: 'prb',
        step: mkStep({
          id: 'prb',
          arm: 'probe',
          status: 200,
          requestHeaders: { 'x-forwarded-user': 'admin' },
          json: { admin: true, email: 'root@acme.example' },
          body: '{"admin":true,"email":"root@acme.example"}',
        }),
      },
    ],
  })
  assert.equal(publicVerdict.confirmed, false)
  assert.match(publicVerdict.reason, /401 or 403/i)

  // 1g. Fail-closed NEGATIVE: cross-tenant BOLA write backed ONLY by anon-401 STILL fails closed!
  const bolaAnonWriteBuilt = buildAgentScriptReceipt({
    origin: ORIGIN,
    title: 'Cross-tenant BOLA write with anon-401 control',
    exchanges: [
      {
        exchangeId: 'ex-before', method: 'GET', pathAndQuery: '/api/records/1', origin: ORIGIN,
        status: 200, personaHandle: 'alice', actorRoleLabel: 'member (acme)', body: '{"id":"1","note":"old"}',
      },
      {
        exchangeId: 'ex-ctl', method: 'PATCH', pathAndQuery: '/api/records/1', origin: ORIGIN,
        status: 401, personaHandle: null, actorRoleLabel: null, body: '{"error":"login required"}',
      },
      {
        exchangeId: 'ex-prb', method: 'PATCH', pathAndQuery: '/api/records/1', origin: ORIGIN,
        status: 200, personaHandle: 'bob', actorRoleLabel: 'member (beta)', body: '{"id":"1","note":"new"}',
      },
      {
        exchangeId: 'ex-after', method: 'GET', pathAndQuery: '/api/records/1', origin: ORIGIN,
        status: 200, personaHandle: 'alice', actorRoleLabel: 'member (acme)', body: '{"id":"1","note":"new"}',
      },
    ],
    claims: [{
      kind: 'impact',
      impactClass: 'authorization',
      vulnClass: 'bola',
      controlExchangeIds: ['ex-ctl'],
      beforeExchangeId: 'ex-before',
      probeExchangeId: 'ex-prb',
      afterExchangeId: 'ex-after',
      resourceTenant: 'acme',
      expectControlDenied: true,
      requestBody: { note: 'new' },
    }],
  })
  assert.ok(bolaAnonWriteBuilt)
  // Without an authenticated same-route peer denial or cross-tenant readback binding: test the pure anon-401 write case
  const pureAnonWriteBuilt = buildAgentScriptReceipt({
    origin: ORIGIN,
    title: 'Cross-tenant BOLA write with only anon-401 control',
    exchanges: [
      {
        exchangeId: 'ex-ctl', method: 'PATCH', pathAndQuery: '/api/records/1', origin: ORIGIN,
        status: 401, personaHandle: null, actorRoleLabel: null, body: '{"error":"login required"}',
      },
      {
        exchangeId: 'ex-prb', method: 'PATCH', pathAndQuery: '/api/records/1', origin: ORIGIN,
        status: 200, personaHandle: 'bob', actorRoleLabel: 'member (beta)', body: '{"id":"1","note":"new"}',
      },
    ],
    claims: [{
      kind: 'impact',
      impactClass: 'authorization',
      vulnClass: 'bola',
      controlExchangeIds: ['ex-ctl'],
      probeExchangeId: 'ex-prb',
      resourceTenant: 'acme',
      expectControlDenied: true,
      requestBody: { note: 'new' },
    }],
  })
  assert.ok(pureAnonWriteBuilt)
  const pureAnonWriteVerdict = verifyReceipt(pureAnonWriteBuilt.receipt, pureAnonWriteBuilt.transcript)
  assert.equal(pureAnonWriteVerdict.confirmed, false, 'cross-tenant BOLA write with anon-401 control MUST still fail closed')
})

test('Seam 2: a post-burst serial 2xx + 409 without an observed cap never confirms over-credit (QA-55351BC6B n14)', () => {
  const exchanges: ScriptProofExchange[] = [
    // C-5: burst exchanges carry ONE host-stamped raceBatchId (op 'race') with overlapping host
    // timestamps; the host-recorded request amount bounds the per-redemption credit delta.
    { exchangeId: 'pre', seq: 1, op: 'http', startedAt: 1000, endedAt: 1010, method: 'GET', pathAndQuery: '/api/v1/credits', origin: ORIGIN, status: 200, body: '{"credits":0}' },
    { exchangeId: 'b1', seq: 2, op: 'race', raceBatchId: 'race_batch_coupon', startedAt: 1100, endedAt: 1160, method: 'POST', pathAndQuery: '/api/v1/coupons/redeem', origin: ORIGIN, status: 200, requestBody: '{"amount":50}', body: '{"credited":50,"tx":"1"}' },
    { exchangeId: 'b2', seq: 3, op: 'race', raceBatchId: 'race_batch_coupon', startedAt: 1101, endedAt: 1161, method: 'POST', pathAndQuery: '/api/v1/coupons/redeem', origin: ORIGIN, status: 200, requestBody: '{"amount":50}', body: '{"credited":50,"tx":"2"}' },
    { exchangeId: 'post', seq: 4, op: 'http', startedAt: 1200, endedAt: 1210, method: 'GET', pathAndQuery: '/api/v1/credits', origin: ORIGIN, status: 200, body: '{"credits":100}' },
    // C-5: serial_rejection = 409/410/422 chronologically FOLLOWING a serial 2xx.
    { exchangeId: 's0', seq: 5, op: 'http', startedAt: 1300, endedAt: 1310, method: 'POST', pathAndQuery: '/api/v1/coupons/redeem', origin: ORIGIN, status: 200, requestBody: '{"amount":50}', body: '{"credited":50,"tx":"3"}' },
    { exchangeId: 's1', seq: 6, op: 'http', startedAt: 1400, endedAt: 1410, method: 'POST', pathAndQuery: '/api/v1/coupons/redeem', origin: ORIGIN, status: 409, requestBody: '{"amount":50}', body: '{"error":"coupon already redeemed"}' },
  ]
  const built = buildAgentScriptReceipt({
    origin: ORIGIN,
    title: 'Single-use coupon double-credit race',
    exchanges,
    claims: [{
      kind: 'race',
      vulnClass: 'race_double_spend',
      baselineExchangeId: 'pre',
      burstExchangeIds: ['b1', 'b2'],
      postExchangeId: 'post',
      serialExchangeIds: ['s0', 's1'],
      balanceField: 'credits',
    }],
  })
  assert.ok(built)
  const verdict = verifyReceipt(built.receipt, built.transcript)
  // 2 burst + 1 serial credit then a 409 is exactly an honest cap-3 server: the serial rejection after the burst only
  // shows the cap sits at or above the post-burst balance, so with no cap observed on the readbacks it fails closed.
  assert.equal(verdict.confirmed, false, verdict.reason)
  assert.equal(verdict.failureCode, 'remediation_balance_conserved')
})

// ============================================================================
// SEAM 4: Floor-Confirmed Concrete-ID Route Normalization
// ============================================================================

test('Seam 4: case-folding normalizeRouteTemplate collapses concrete IDs but keeps route words and versions', () => {
  // Concrete IDs all collapse to `:id`
  assert.equal(normalizeRouteTemplate('/api/tickets/tkt_123', { preserveCase: false }), '/api/tickets/:id')
  assert.equal(normalizeRouteTemplate('/api/tickets/tkt-1001', { preserveCase: false }), '/api/tickets/:id')
  assert.equal(normalizeRouteTemplate('/api/tickets/tkt_456?expand=comments', { preserveCase: false }), '/api/tickets/:id')
  assert.equal(normalizeRouteTemplate('/api/tickets/tkt_deadbeef', { preserveCase: false }), '/api/tickets/:id')
  assert.equal(normalizeRouteTemplate('/api/tickets/tkt1001', { preserveCase: false }), '/api/tickets/:id')
  assert.equal(normalizeRouteTemplate('/api/tickets/:ticketId', { preserveCase: false }), '/api/tickets/:id')
  assert.equal(normalizeRouteTemplate('/api/tickets/{id}', { preserveCase: false }), '/api/tickets/:id')
  assert.equal(normalizeRouteTemplate('/api/tickets/42', { preserveCase: false }), '/api/tickets/:id')
  assert.equal(normalizeRouteTemplate('/api/tickets/550e8400-e29b-41d4-a716-446655440000', { preserveCase: false }), '/api/tickets/:id')
  assert.equal(normalizeRouteTemplate('/api/v1/orders/ord_9a2f/items/itm_01', { preserveCase: false }), '/api/v1/orders/:id/items/:id')

  // Version segments and literal hyphenated/underscored route words MUST stay literal
  assert.equal(normalizeRouteTemplate('/api/v1/user-profile', { preserveCase: false }), '/api/v1/user-profile')
  assert.equal(normalizeRouteTemplate('/api/v2/reset-password', { preserveCase: false }), '/api/v2/reset-password')
  assert.equal(normalizeRouteTemplate('/api/v1/oauth2/token', { preserveCase: false }), '/api/v1/oauth2/token')
  assert.equal(normalizeRouteTemplate('/api/api-v2/health-check', { preserveCase: false }), '/api/api-v2/health-check')
  assert.equal(normalizeRouteTemplate('/api/v1/user_feed', { preserveCase: false }), '/api/v1/user_feed')
})

// ============================================================================
// SEAM 5: Bare Collection GET Precision Guard (CWE-639 / read-only BFLA)
// ============================================================================

test('Seam 5: bare collection GET with inverted role denial (owner=403, viewer=200 on own collection) fails closed for BOLA and non-admin BFLA, while object-scoped BOLA and foreign-tenant collection leaks confirm', () => {
  // 5a. Fail-closed NEGATIVE: bare collection GET /api/v1/credentials (same-tenant owner=403, viewer=200)
  const credSameTenant = buildAgentScriptReceipt({
    origin: ORIGIN,
    title: 'Access-control inversion on GET /api/v1/credentials: viewer allowed, owner denied',
    exchanges: [
      {
        exchangeId: 'ctl', method: 'GET', pathAndQuery: '/api/v1/credentials', origin: ORIGIN,
        status: 403, personaHandle: 'owner_a', actorRoleLabel: 'owner (tenant-a)', body: '{"error":"forbidden"}',
      },
      {
        exchangeId: 'prb', method: 'GET', pathAndQuery: '/api/v1/credentials', origin: ORIGIN,
        status: 200, personaHandle: 'viewer_a', actorRoleLabel: 'viewer (tenant-a)',
        body: '{"credentials":[{"id":"cred_1","token":"tok_own_12345","email":"viewer@tenant-a.example"}]}',
      },
    ],
    claims: [{ kind: 'boundary', boundaryClass: 'access', controlExchangeId: 'ctl', probeExchangeId: 'prb', expectControlDenied: true }],
  })
  assert.ok(credSameTenant)
  const credSameVerdict = verifyReceipt(credSameTenant.receipt, credSameTenant.transcript)
  assert.equal(credSameVerdict.confirmed, false, 'same-tenant bare collection GET role inversion MUST fail closed')
  assert.match(credSameVerdict.reason, /Bare collection GET|object identifier/i)

  // 5b. Fail-closed NEGATIVE: bare collection GET /api/v1/charges (cross-tenant owner=403, viewer=200 on own charges)
  const chargesCrossActor = buildAgentScriptReceipt({
    origin: ORIGIN,
    title: 'Access-control inversion on GET /api/v1/charges: viewer allowed, owner denied',
    exchanges: [
      {
        exchangeId: 'ctl', method: 'GET', pathAndQuery: '/api/v1/charges', origin: ORIGIN,
        status: 403, personaHandle: 'owner_b', actorRoleLabel: 'owner (tenant-b)', body: '{"error":"forbidden"}',
      },
      {
        exchangeId: 'prb', method: 'GET', pathAndQuery: '/api/v1/charges', origin: ORIGIN,
        status: 200, personaHandle: 'viewer_a', actorRoleLabel: 'viewer (tenant-a)',
        body: '{"charges":[{"id":"chg_1","amount_cents":1999,"user_id":"u_42","email":"viewer@tenant-a.example"}]}',
      },
    ],
    claims: [{ kind: 'boundary', boundaryClass: 'access', controlExchangeId: 'ctl', probeExchangeId: 'prb', expectControlDenied: true }],
  })
  assert.ok(chargesCrossActor)
  const chargesCrossVerdict = verifyReceipt(chargesCrossActor.receipt, chargesCrossActor.transcript)
  assert.equal(chargesCrossVerdict.confirmed, false, 'bare collection GET returning own tenant charges MUST fail closed')

  // 5c. Fail-closed NEGATIVE: read-only BFLA on bare non-admin collection GET /api/v1/charges (owner=403, viewer=200)
  const chargesBfla = buildAgentScriptReceipt({
    origin: ORIGIN,
    title: 'BFLA inversion on GET /api/v1/charges',
    exchanges: [
      {
        exchangeId: 'ctl', method: 'GET', pathAndQuery: '/api/v1/charges', origin: ORIGIN,
        status: 403, personaHandle: 'owner_a', actorRoleLabel: 'owner (tenant-a)', body: '{"error":"forbidden"}',
      },
      {
        exchangeId: 'prb', method: 'GET', pathAndQuery: '/api/v1/charges', origin: ORIGIN,
        status: 200, personaHandle: 'viewer_a', actorRoleLabel: 'viewer (tenant-a)',
        body: '{"charges":[{"id":"chg_1","amount_cents":1999}]}',
      },
    ],
    claims: [{ kind: 'boundary', boundaryClass: 'auth', controlExchangeId: 'ctl', probeExchangeId: 'prb', expectControlDenied: true }],
  })
  assert.ok(chargesBfla)
  assert.equal(chargesBfla.receipt.vulnClass, 'bfla')
  const chargesBflaVerdict = verifyReceipt(chargesBfla.receipt, chargesBfla.transcript)
  assert.equal(chargesBflaVerdict.confirmed, false, 'read-only BFLA on bare non-admin collection GET MUST fail closed')

  // 5d. Positive: object-level BOLA GET /api/v1/orders/ord_other STILL confirms cleanly!
  const objectBola = buildAgentScriptReceipt({
    origin: ORIGIN,
    title: 'Cross-tenant order BOLA read',
    exchanges: [
      // QA 4c9322568 n13: the disclosed tenant must belong to a recorded principal (key names alone never prove it).
      {
        exchangeId: 'anc', method: 'GET', pathAndQuery: '/api/v1/me', origin: ORIGIN,
        status: 200, personaHandle: 'owner-a', actorRoleLabel: 'owner (tenant-a)', body: '{"handle":"owner-a"}',
      },
      {
        exchangeId: 'ctl', method: 'GET', pathAndQuery: '/api/v1/orders/ord_other', origin: ORIGIN,
        status: 403, personaHandle: 'anonymous', actorRoleLabel: 'anonymous', body: '{"error":"forbidden"}',
      },
      {
        exchangeId: 'prb', method: 'GET', pathAndQuery: '/api/v1/orders/ord_other', origin: ORIGIN,
        status: 200, personaHandle: 'member_b', actorRoleLabel: 'member (tenant-b)',
        body: '{"id":"ord_other","owner_id":"owner-a","tenant_id":"tenant-a","email":"alice@tenant-a.example","total":4900}',
      },
    ],
    claims: [{ kind: 'boundary', boundaryClass: 'access', controlExchangeId: 'ctl', probeExchangeId: 'prb', expectControlDenied: true }],
  })
  assert.ok(objectBola)
  // Boundary claims cite one control: cite the recorded tenant-a principal as a second (non-denied) control arm.
  const bolaArms = new Map([...objectBola.armOverrides, ['anc', 'control' as const]])
  const objectBolaVerdict = verifyReceipt(
    { ...objectBola.receipt, exchangeIds: ['anc', ...objectBola.receipt.exchangeIds] },
    objectBola.factLog.toReceiptTranscript({ armOverrides: bolaArms }),
  )
  assert.equal(objectBolaVerdict.confirmed, true, objectBolaVerdict.reason)

  // 5e. Positive: bare collection GET that genuinely leaks multi-tenant records (>=2 distinct tenant_ids) STILL confirms!
  const multiTenantLeak = buildAgentScriptReceipt({
    origin: ORIGIN,
    title: 'Unscoped multi-tenant collection leak on GET /api/v1/charges',
    exchanges: [
      {
        exchangeId: 'ctl', method: 'GET', pathAndQuery: '/api/v1/charges', origin: ORIGIN,
        status: 401, personaHandle: null, actorRoleLabel: null, body: '{"error":"unauthorized"}',
      },
      {
        exchangeId: 'prb', method: 'GET', pathAndQuery: '/api/v1/charges', origin: ORIGIN,
        status: 200, personaHandle: 'viewer_a', actorRoleLabel: 'viewer (tenant-a)',
        body: '{"charges":[{"id":"chg_1","tenant_id":"tenant-a","amount_cents":1999},{"id":"chg_2","tenant_id":"tenant-b","email":"victim@tenant-b.example","amount_cents":9900}]}',
      },
    ],
    claims: [{ kind: 'boundary', boundaryClass: 'access', controlExchangeId: 'ctl', probeExchangeId: 'prb', expectControlDenied: true }],
  })
  assert.ok(multiTenantLeak)
  const multiTenantVerdict = verifyReceipt(multiTenantLeak.receipt, multiTenantLeak.transcript)
  assert.equal(multiTenantVerdict.confirmed, true, multiTenantVerdict.reason)
})
