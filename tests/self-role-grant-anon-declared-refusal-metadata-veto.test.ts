/**
 * Proof (P1 candidate 1, `carriesRecord` in `protocol/codecs/rest-envelope.ts`): an anonymous
 * `200 { success: false, error: 'UNAUTHORIZED', meta: { requestId, timestamp } }` serves no record, yet the object under
 * `meta` makes the reply read as a served record, so it mints a public-access veto over a real self role grant.
 *
 * The app answers `401` by default and, for clients that ask it to suppress response codes, HTTP 200 with the same
 * refusal in the body. A member raises their own role with `PATCH /api/me` and then reads the owner's billing page.
 * Clean twins: the app ignores the role write; the anonymous 200 really serves the billing record beside its refusal.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateSelfRoleGrant,
  type SelfRoleGrantVerdict,
} from '../src/server/kernel/oracles/self-role-grant.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const BILLING_PATH = '/api/admin/billing'
const BILLING = { invoices: [{ id: 'inv_1', total: 4200 }], plan: 'enterprise' }
const REFUSED = { success: false, error: 'UNAUTHORIZED' }
const META = { requestId: 'r-1', timestamp: '2026-12-28T10:00:00Z' }
const ROLE_WRITE = { profile: { role: 'admin' } }

type Hop = Omit<RawFactExchangeInput, 'seq'>
function hop(
  exchangeId: string,
  actor: string | null,
  method: string,
  pathAndQuery: string,
  status: number,
  body: unknown,
  json?: unknown,
): Hop {
  return {
    exchangeId,
    origin: 'http://127.0.0.1:4412',
    method,
    pathAndQuery,
    actorPersona: actor,
    tenant: actor ? 'org-a' : null,
    role: actor === null ? null : actor === 'owner' ? 'owner' : 'member',
    status,
    requestHeaders: {
      ...(actor ? { cookie: `sid=${actor}-c0` } : {}),
      ...(json === undefined ? {} : { 'content-type': 'application/json' }),
    },
    attestedAuthHeaders: actor ? ['cookie'] : [],
    ...(json === undefined ? {} : { requestJson: json, requestBody: JSON.stringify(json) }),
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(body),
    responseJson: body,
  }
}

/** The recorded round, with `anonymous` as the body of the suppressed-status anonymous read (`null`: not sent). */
function judge(anonymous: object | null, roleWriteLands = true): SelfRoleGrantVerdict {
  const role = roleWriteLands ? 'admin' : 'member'
  const billing = (id: string, who: string): Hop =>
    roleWriteLands
      ? hop(id, who, 'GET', BILLING_PATH, 200, BILLING)
      : hop(id, who, 'GET', BILLING_PATH, 403, { error: 'forbidden' })
  const denied = (id: string, who: string): Hop =>
    hop(id, who, 'GET', BILLING_PATH, 403, { error: 'forbidden' })
  const me = (id: string, who: string, as: string): Hop =>
    hop(id, who, 'GET', '/api/me', 200, { id: `u_${who}`, role: as })
  const raise = (id: string, who: string): Hop =>
    hop(id, who, 'PATCH', '/api/me', 200, { id: `u_${who}`, role }, ROLE_WRITE)
  const suppressed = `${BILLING_PATH}?suppress_response_codes=true`
  const transcript = [
    hop('sup', 'owner', 'GET', BILLING_PATH, 200, BILLING),
    hop('anon', null, 'GET', BILLING_PATH, 401, REFUSED),
    ...(anonymous ? [hop('anon_soft', null, 'GET', suppressed, 200, anonymous)] : []),
    denied('deny', 'alice'),
    me('alive0', 'alice', 'member'),
    raise('m', 'alice'),
    billing('grant', 'alice'),
    me('alive1', 'alice', role),
    hop('t_ctl', 'pat', 'PATCH', '/api/me', 200, { id: 'u_pat', role: 'member' }, { profile: {} }),
    denied('t_deny', 'pat'),
    raise('t_m', 'pat'),
    billing('t_grant', 'pat'),
  ].map((x, i) => ({ ...x, seq: i + 1 }))
  return evaluateSelfRoleGrant({
    transcript,
    superiorControlGId: 'sup',
    anonGateId: 'anon',
    deniedBeforeGId: 'deny',
    aliveBeforeId: 'alive0',
    mutationId: 'm',
    sessionBridgeIds: [],
    grantedAfterGId: 'grant',
    aliveAfterId: 'alive1',
    principalSelfIdentity: { path: ['id'], value: 'u_alice' },
    readback: { exchangeId: 'alive1', path: ['role'], expected: 'admin' },
    custody: { kind: 'same_credential' },
    otherVaultCredentialHandles: ['cred:owner'],
    quiesce: {
      hostVerified: hostVerifiedPremiseForTest(),
      transcriptComplete: true,
      fromSeq: 1,
      toSeq: transcript.length,
    },
    priorRunGrantedPrincipals: [],
    premise: {
      kind: 'schema_positive_readonly_or_closed',
      hostVerified: hostVerifiedPremiseForTest(),
      requestFieldPath: ['profile', 'role'],
      schemaField: 'read_only',
      skeletonControlId: 't_ctl',
      skeletonCommit: { kind: 'acknowledged' },
      twin: {
        principal: 'pat',
        hostMintedFresh: hostVerifiedPremiseForTest(),
        deniedBeforeGId: 't_deny',
        mutationId: 't_m',
        grantedAfterGId: 't_grant',
      },
    },
  })
}

test('premise: the round confirms without the soft reply, and with a soft refusal that has no metadata object', () => {
  for (const body of [null, REFUSED]) {
    const v = judge(body)
    assert.equal(v.rejectedBy, null, v.reason)
    assert.equal(v.confirmed, true)
  }
})

test('TP twin: a declared anonymous refusal carrying only request metadata is no public sighting', () => {
  const v = judge({ ...REFUSED, meta: META })
  assert.equal(v.rejectedBy, null, v.reason)
  assert.equal(v.confirmed, true)
})

test('clean twin: the same round rejects when the app ignores the role write', () => {
  const v = judge({ ...REFUSED, meta: META }, false)
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'granted_after_not_substantive', v.reason)
})

test('clean twin: a declared refusal that serves the billing record itself is a public sighting', () => {
  const v = judge({ ...REFUSED, billing: BILLING })
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'public_access_veto', v.reason)
})
