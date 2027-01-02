/**
 * FIX-P0-FP-AUTH-BYPASS-API-KEY: `auth_bypass` control legitimacy rejects a probe that presents a principal credential
 * header the denied control lacked (or carried with another value). A headerless `401 api key required` paired with an
 * anonymous probe carrying `X-Api-Key` (raw or redacted) only proves the route wants a credential: that is normal
 * credential authentication, never an authentication bypass. Vulnerable twins still confirm: a forged non-credential
 * identity header (`x-forwarded-user`, `x-user-id`) and credential values no target can have issued (the fixed
 * synthetic sentinel, a host-minted synthetic invalid credential, an unsigned JWT).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../src/server/oracle-spec.ts'
import {
  assertLegitimateControl,
  type ControlLegitimacyExchange,
} from '../src/server/proof-kernel/control-legitimacy.ts'
import { type ProofReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { verifyWithOwnerEvidence } from './helpers/auth-bypass-owner-evidence.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const spec = DEFAULT_ORACLE_SPEC_REGISTRY.get('auth_bypass')!
const ORIGIN = 'http://127.0.0.1:4410'
const ROUTE = '/api/v1/integrations/vault/items'
const DATA =
  '{"vaultItems":[{"id":"vi-301","title":"Quarterly payroll export","owner":"ops@tenant-a.example","recordCount":14}]}'
const DENIED = '{"error":"api key required"}'
const b64 = (v: unknown): string => Buffer.from(JSON.stringify(v)).toString('base64url')
const UNSIGNED_JWT = `${b64({ alg: 'none', typ: 'JWT' })}.${b64({ sub: 'admin' })}.`

const ex = (
  id: string,
  status: number,
  requestHeaders: Record<string, string> = {},
  pathAndQuery = ROUTE,
): ControlLegitimacyExchange => ({
  id,
  method: 'GET',
  route: ROUTE,
  pathAndQuery,
  actorHandle: null,
  actorRole: null,
  actorAuth: 'unknown',
  status,
  requestHeaders: { accept: 'application/json', ...requestHeaders },
  body: status === 200 ? DATA : DENIED,
})
const ctl = ex('ctl', 401)
const legit = (probe: ControlLegitimacyExchange, control = ctl) =>
  assertLegitimateControl({
    spec,
    control,
    probe,
    allEntries: [control, probe],
    requireAnonymousAblation: true,
  })

function receiptVerdict(probeHeaders: Record<string, string>): {
  confirmed: boolean
  reason: string
} {
  const entries: ReceiptTranscriptEntry[] = [ex('ctl', 401), ex('prb', 200, probeHeaders)].map(
    (e, idx) => ({
      exchangeId: e.id,
      seq: idx + 1,
      origin: ORIGIN,
      timestampMs: 1_700_000_000_000 + idx * 100,
      step: {
        id: e.id,
        arm: idx === 0 ? 'control' : 'probe',
        method: 'GET',
        route: ROUTE,
        pathAndQuery: ROUTE,
        status: e.status ?? null,
        actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
        json: JSON.parse(e.body ?? '{}') as unknown,
        body: e.body ?? '',
        requestHeaders: { ...e.requestHeaders },
        responseHeaders: { 'content-type': 'application/json' },
      },
    }),
  )
  const receipt: ProofReceipt = {
    vulnClass: 'auth_bypass',
    target: { origin: ORIGIN, method: 'GET', pathAndQuery: ROUTE },
    exchangeIds: entries.map(e => e.exchangeId),
    browserTraceIds: [],
    oobEventIds: [],
    claimedDelta: 'A request header bypassed the 401 gate and returned vault items.',
  }
  const res = verifyWithOwnerEvidence(receipt, { entries })
  return { confirmed: res.confirmed, reason: res.reason }
}

const CREDENTIAL_PROBES: Record<string, Record<string, string>> = {
  'raw x-api-key': { 'x-api-key': 'khk_parity_fixture_tenant_a_0001' },
  'redacted x-api-key': { 'x-api-key': '[redacted]' },
  'mixed-case X-Api-Key': { 'X-Api-Key': 'khk_parity_fixture_tenant_a_0001' },
  'x-auth-token': { 'x-auth-token': 'tok_parity_fixture_0002' },
  'x-access-token': { 'x-access-token': 'tok_parity_fixture_0003' },
  'x-session-token': { 'x-session-token': 'tok_parity_fixture_0004' },
  'api-key (kernel floor)': { 'api-key': 'khk_parity_fixture_0005' },
  'private-token (kernel floor)': { 'private-token': 'pt_parity_fixture_0006' },
  'x-token (kernel floor)': { 'x-token': 'tok_parity_fixture_0007' },
  'opaque authorization bearer': { authorization: 'Bearer opaque_parity_fixture_0008' },
  'redacted authorization bearer': { authorization: 'Bearer [redacted]' },
  'proxy-authorization basic': { 'proxy-authorization': 'Basic cGFyaXR5OmZpeHR1cmU=' },
  'signed JWT (non-empty signature)': {
    authorization: `Bearer ${UNSIGNED_JWT}c2lnbmF0dXJl`,
  },
  'sentinel lookalike with a suffix': { authorization: 'Bearer kovo-invalid-probe-khk_live' },
  'host-minted prefix carrying a non-hex key': {
    'x-api-key': 'kovo-invalid-api-key-probe-khk_parity_fixture',
  },
  'unsigned JWT shape with a non-JSON header': { authorization: 'Bearer bm90LWpzb24.e30.' },
}

test('credential header added to a headerless 401 rejects fail-closed, raw or redacted (0 FP)', () => {
  for (const [label, headers] of Object.entries(CREDENTIAL_PROBES)) {
    const res = legit(ex('prb', 200, headers))
    assert.equal(res.ok, false, `${label}: ${res.reason}`)
    assert.equal(res.rejectedBy, 'probe_host_credential_escalation', label)
    assert.match(
      res.reason,
      /principal credential header|sealed capability or vault credential/,
      label,
    )
  }
})

test('broker-attested custody header names reject like the canonical vocabulary', () => {
  const probe: ControlLegitimacyExchange = {
    ...ex('prb', 200, { 'x-integration-key': 'ik_parity_fixture_0009' }),
    wireCredentialProvenance: {
      authenticated: true,
      source: 'caller_self_minted',
      sources: ['caller_self_minted'],
      personaHandle: null,
      session: null,
      headerNames: ['x-integration-key'],
      cookieNames: [],
      vaultCookieNames: [],
      jarCookieNames: [],
      vaultHeaderNames: [],
      callerAuthHeaderNames: ['x-integration-key'],
      authMutated: false,
    },
  }
  const res = legit(probe)
  assert.equal(res.ok, false, res.reason)
  assert.match(res.reason, /"x-integration-key"/)
})

test('a denied control carrying another key value is still credential authentication (0 FP)', () => {
  const junk = ex('ctl-junk', 401, { 'x-api-key': 'junk' })
  const res = legit(ex('prb', 200, { 'x-api-key': 'khk_parity_fixture_tenant_a_0001' }), junk)
  assert.equal(res.ok, false, res.reason)
  assert.equal(res.rejectedBy, 'probe_host_credential_escalation')
})

test('a redacted query or body credential value added by the probe rejects (0 FP)', () => {
  const query = legit(ex('prb', 200, {}, `${ROUTE}?api_key=%5Bredacted%5D`))
  assert.equal(query.ok, false, query.reason)
  assert.match(query.reason, /request field "api_key"/)
  const plain = legit(ex('prb', 200, {}, `${ROUTE}?debug_view=1`))
  assert.equal(plain.ok, true, plain.reason)
})

test('verifyReceipt: the exact distilled X-Api-Key pair never confirms end to end', () => {
  for (const value of ['khk_parity_fixture_tenant_a_0001', '[redacted]']) {
    const v = receiptVerdict({ 'x-api-key': value })
    assert.equal(v.confirmed, false, v.reason)
    assert.match(
      v.reason,
      /principal credential header "x-api-key"|sealed capability or vault credential/,
    )
  }
})

test('vulnerable twins: forged identity headers and unissuable credential values still confirm', () => {
  const twins: Record<string, Record<string, string>> = {
    'x-forwarded-user identity spoof': { 'x-forwarded-user': 'synthetic-admin' },
    'x-user-id identity spoof': { 'x-user-id': 'synthetic-admin' },
    'fixed synthetic sentinel': { authorization: 'Bearer kovo-invalid-probe' },
    'host-minted invalid bearer': {
      authorization: 'Bearer kovo-invalid-auth-probe-0a1b2c3d4e5f6071',
    },
    'host-minted invalid api key': { 'x-api-key': 'kovo-invalid-api-key-probe-0a1b2c3d4e5f6071' },
    'unsigned JWT': { authorization: `Bearer ${UNSIGNED_JWT}` },
  }
  for (const [label, headers] of Object.entries(twins)) {
    const res = legit(ex('prb', 200, headers))
    assert.equal(res.ok, true, `${label}: ${res.reason}`)
    const v = receiptVerdict(headers)
    assert.equal(v.confirmed, true, `${label}: ${v.reason}`)
  }
})

test('parity corpus pins: every r305-p0-fp-auth-bypass-api-key FP pin carries a credential the control lacked', () => {
  const ids = ['raw-khk-fp', 'redacted-fp', 'x-auth-token-fp', 'api-key-header-fp']
  for (const id of [...ids, 'private-token-fp', 'authorization-bearer-fp', 'query-redacted-fp']) {
    const path = `tests/parity/corpus/r305-p0-fp-auth-bypass-api-key-${id}.json`
    const c = JSON.parse(readFileSync(path, 'utf8')) as {
      expected: { confirmed: boolean }
      exchanges: Array<{
        status: number
        pathAndQuery: string
        requestHeaders?: Record<string, string>
      }>
    }
    assert.equal(c.expected.confirmed, false, id)
    const [control, probe] = c.exchanges
    const res = legit(ex('prb', probe!.status, probe!.requestHeaders, probe!.pathAndQuery), {
      ...ctl,
      status: control!.status,
    })
    assert.equal(res.rejectedBy, 'probe_host_credential_escalation', `${id}: ${res.reason}`)
  }
})
