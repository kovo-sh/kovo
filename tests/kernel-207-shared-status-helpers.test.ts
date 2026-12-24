/**
 * c60-5f5dd12640 (Leak 6): a `207 Multi-Status` (RFC 4918) / `208 Already Reported` (RFC 5842) answers per item, so
 * its 2xx attests no whole-request success. The shared whole-request credit (`isWholeOkStatus` / `outcomeIsWholeOk`,
 * `src/server/kernel/support/typed-outcome.ts`) and `isSubstantiveSuccess` refuse it, and so does every lateral credit
 * reader that used to read a multi-status-blind 2xx (self-role grant, resource-scoped RBAC, intra-tenant RBAC
 * readbacks, handle squat, stale privilege, effect typing, state witness). The any-2xx `isHttp2xx` / `outcomeIsOk`
 * veto ("may have succeeded") reading still holds for a multi-status, so no veto is lifted. `200` / `201` / `204`
 * clean twins keep their verdicts.
 */
import assert from 'node:assert/strict'
import test, { describe } from 'node:test'
import { outcomeFromHttpStatus } from '../src/server/protocol/codecs/rest.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { isHttp2xx, isSubstantiveSuccess } from '../src/server/kernel/fact-graph/predicates.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  isDistinctCrossRouteExportReadback,
  isRefusedMutationReadbackUnattributed,
  evaluateStateWitnessInvariant,
} from '../src/server/kernel/invariants/state-witness.ts'
import {
  classifyTerminalEffect,
  type EffectClassificationInput,
} from '../src/server/kernel/oracles/effect-typing.ts'
import {
  foldStatus,
  isWholeOkStatus,
  outcomeIsOk,
  outcomeIsWholeOk,
} from '../src/server/kernel/support/typed-outcome.ts'
import type { HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import {
  evaluateStalePrivilegeUseGuard,
  type StalePrivilegeGuardParams,
} from '../src/server/kernel/support/stale-privilege-guard.ts'
import type {
  HostCanaryMintRecord,
  TenancyCanaryExchange,
} from '../src/server/kernel/support/tenancy-types.ts'
import {
  evaluateTenancyHandleSquat,
  type PreRegistrationInput,
  type SequentialPredictionInput,
} from '../src/server/kernel/oracles/tenancy-handle-squat.ts'
import {
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import {
  evaluateResourceScopedRbac,
  type ResourceScopedRbacInput,
} from '../src/server/kernel/oracles/resource-scoped-rbac.ts'
import {
  evaluateSelfRoleGrant,
  type SelfRoleGrantInput,
} from '../src/server/kernel/oracles/self-role-grant.ts'

const WHOLE = [200, 201, 204] as const
const MULTI = [207, 208] as const

test('@kernel leak6 shared helpers: 207 / 208 are never whole-request ok, still any-2xx for vetoes', () => {
  for (const s of WHOLE) {
    assert.equal(isWholeOkStatus(s), true, `${s}`)
    assert.equal(outcomeIsWholeOk(foldStatus(s)), true, `${s}`)
  }
  for (const s of MULTI) {
    assert.equal(isWholeOkStatus(s), false, `${s} is no whole-request success`)
    assert.equal(outcomeIsWholeOk(foldStatus(s)), false, `${s}`)
    // Veto polarity is untouched: a multi-status may have succeeded.
    assert.equal(outcomeIsOk(foldStatus(s)), true, `${s} keeps the any-2xx veto reading`)
    assert.equal(isHttp2xx(s), true, `${s} keeps the any-2xx veto reading`)
    assert.equal(
      outcomeFromHttpStatus(s),
      'ok',
      `${s} codec outcome stays ok (veto readers see it)`,
    )
  }
  for (const s of [null, undefined, Number.NaN, 200.5, 300, 403])
    assert.equal(isWholeOkStatus(s), false)
})

const ORIGIN = 'http://127.0.0.1:4410'
const factOf = (status: number) => {
  const ex: RawFactExchangeInput = {
    exchangeId: `read_${status}`,
    seq: 1,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/v1/records/rec_7',
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseJson: { id: 'rec_7', title: 'quarterly plan', owner: { displayName: 'Victim Owner' } },
  }
  const fact = buildEvidenceFactGraph({ exchanges: [ex] }).exchangesById.get(ex.exchangeId)
  assert.ok(fact)
  return fact
}

test('@kernel leak6 isSubstantiveSuccess: a per-item 207 / 208 never credits, 200 / 201 still do', () => {
  for (const s of [200, 201]) assert.equal(isSubstantiveSuccess(factOf(s)), true, `${s}`)
  for (const s of MULTI) {
    const f = factOf(s)
    assert.equal(f.isSubstantive, true, `${s} body is substantive: only the status refuses it`)
    assert.equal(isSubstantiveSuccess(f), false, `${s} is no strict probe success`)
  }
})

const CALLER = {
  callerActorId: 'u-self',
  callerEmail: 'caller@org-a.example',
  callerTenantId: 'org-a',
}
const effect = (status: number, extra: Partial<EffectClassificationInput>) =>
  classifyTerminalEffect({
    status,
    method: 'GET',
    route: '/api/v1/records/rec-99',
    ...CALLER,
    ...extra,
  })
const VICTIM = {
  id: 'rec-99',
  ownerId: 'victim-1',
  tenantId: 'org-b',
  balance: 12_000,
  notes: 'planning notes',
}

test('@kernel leak6 effect typing: a 207 / 208 never types as a protected effect; mint typing is kept', () => {
  for (const s of [200, 201]) {
    const r = effect(s, { json: VICTIM })
    assert.equal(r.kind, 'protected_data_exfiltration', `${s}: ${r.reason}`)
    assert.equal(r.isProtectedEffect, true)
  }
  for (const s of MULTI) {
    const r = effect(s, { json: VICTIM })
    assert.equal(r.kind, 'self_scoped_ack', `${s}: ${r.reason}`)
    assert.equal(r.reason, 'multi_status_response')
    assert.equal(r.isProtectedEffect, false)
    // Veto polarity: a multi-status mint still types as a mint (it may have minted), so it keeps suppressing.
    const mint = classifyTerminalEffect({
      json: { ok: true, token: 't-1' },
      status: s,
      method: 'POST',
      route: '/api/v1/members/u-2/role',
    })
    assert.equal(mint.kind, 'capability_mint_only', `${s}: ${mint.reason}`)
  }
  assert.equal(effect(403, { json: VICTIM }).kind, 'self_scoped_ack')
})

const OBJ = '/api/v1/orgs/org_b/projects/prj_58213'
const entry = (
  exchangeId: string,
  timestampMs: number,
  pathAndQuery: string,
  body: string,
  s: Partial<HydratableEntry['step']> = {},
): HydratableEntry => ({
  exchangeId,
  timestampMs,
  origin: 'http://app.test',
  step: {
    arm: 'control',
    status: 200,
    method: 'GET',
    pathAndQuery,
    requestHeaders: {},
    responseHeaders: { 'content-type': 'application/json' },
    body,
    actor: { handle: 'mallory', role: 'member', tenant: 'org_a' },
    ...s,
  },
})
const MULTI_BODY = JSON.stringify({ results: [{ href: OBJ, status: 403, error: 'forbidden' }] })
const terminal = (status: number) =>
  entry('term', 100, OBJ, status === 207 || status === 208 ? MULTI_BODY : '{"ok":true}', {
    arm: 'probe',
    method: 'PATCH',
    status,
  })
const pre = entry('pre', 50, OBJ, '{"id":"prj_58213","v":"a"}')
const rb = entry('rb', 200, OBJ, '{"id":"prj_58213","v":"b"}', {
  evidenceRole: 'post_chain_readback',
})
const byId = (...es: HydratableEntry[]) => new Map(es.map(e => [e.exchangeId, e] as const))
const witness = (term: HydratableEntry) =>
  evaluateStateWitnessInvariant({
    postChainReadbackIds: [rb.exchangeId],
    termEx: term,
    entriesById: byId(term, pre, rb),
    isCrossTenantCls: true,
    isOwnTenantOnly: () => false,
    hasEntryBody: () => true,
    isStubEntry: () => false,
  })

test('@kernel leak6 state witness: a 207 / 208 terminal anchors no post-mutation readback', () => {
  for (const s of [200, 201]) {
    const ok = witness(terminal(s))
    assert.equal(ok.holds, true, `${s}: ${ok.reason}`)
    assert.equal(ok.postMutRb?.exchangeId, 'rb')
  }
  for (const s of MULTI) {
    const v = witness(terminal(s))
    assert.equal(v.holds, false, `${s}`)
    assert.match(v.reason ?? '', /terminal_probe_not_succeeded/)
  }
})

test('@kernel leak6 state witness: a 207 probe mutation is refused (veto), a 207 read still vetoes as a 2xx hop', () => {
  const decoy = entry('term', 100, '/api/v1/orgs/org_b/notes/nt_1', '{"ok":true}', {
    arm: 'probe',
    method: 'POST',
  })
  const direct = (status: number) =>
    entry('direct', 80, OBJ, status === 207 ? MULTI_BODY : '{"id":"prj_58213","v":"b"}', {
      arm: 'probe',
      method: 'PATCH',
      status,
    })
  const unattributed = (m: HydratableEntry) =>
    isRefusedMutationReadbackUnattributed(rb, decoy, byId(decoy, m, rb))
  // A per-item 207 direct mutation never succeeded: the readback is not attributable to the decoy anchor.
  assert.equal(unattributed(direct(207)), true)
  assert.equal(
    unattributed(direct(200)),
    false,
    'clean twin: a whole 200 direct mutation is no refusal',
  )
  // Veto polarity: a 207 export read on another resource family is still an undeclared downstream hop.
  const exportRead = (status: number) =>
    entry('exp', 300, '/api/v1/exports/download', '{"rows":[]}', { status })
  for (const s of [200, 207, 208])
    assert.equal(isDistinctCrossRouteExportReadback(exportRead(s), terminal(200)), true, `${s}`)
  assert.equal(isDistinctCrossRouteExportReadback(exportRead(403), terminal(200)), false)
})

// --- intra-tenant RBAC settlement: capability unlock + enum-role readbacks ----------------------------------------
const RBAC_ORIGIN = 'http://127.0.0.1'
const MEM_PATH = '/api/orgs/org-a/members/mem_a1'
const SIB_PATH = '/api/orgs/org-a/audit-logs'
const ownerA = { actorPersona: 'org-a:owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const memberA = { actorPersona: 'org-a:member', actorTenant: 'org-a', actorRole: 'member' } as const
type ExOver = Partial<IntraTenantRbacExchange> &
  Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'method' | 'path'>
const rbacEx = (over: ExOver): IntraTenantRbacExchange => ({
  origin: RBAC_ORIGIN,
  status: 200,
  actorPersona: null,
  actorTenant: null,
  actorRole: null,
  ...over,
})
const rbacPremise = {
  kind: 'role_defining_mutation' as const,
  hostVerified: hostVerifiedPremiseForTest(),
  operationKey: decodeProtocolRequest({ origin: RBAC_ORIGIN, method: 'PATCH', path: MEM_PATH })
    .operationKey,
  effectKind: 'role_change' as const,
  requiredRole: 'owner',
  changedField: 'role',
}
const rbacPriv = rbacEx({
  exchangeId: 'priv',
  seq: 1,
  method: 'PATCH',
  path: MEM_PATH,
  ...ownerA,
  requestBody: { role: 'member' },
  responseJson: { id: 'mem_a1', role: 'member' },
})
const beforeGet = rbacEx({
  exchangeId: 'before',
  seq: 2,
  method: 'GET',
  path: MEM_PATH,
  ...memberA,
  responseJson: { id: 'mem_a1', userId: 'u_mem_a', role: 'member', displayName: 'Alice' },
})
const rbacProbe = rbacEx({
  exchangeId: 'probe',
  seq: 3,
  method: 'PATCH',
  path: MEM_PATH,
  ...memberA,
  requestBody: { role: 'owner' },
  responseJson: { id: 'mem_a1', userId: 'u_mem_a', role: 'owner', displayName: 'Alice' },
})
const rbacAnon = rbacEx({
  exchangeId: 'anon',
  seq: 4,
  method: 'PATCH',
  path: MEM_PATH,
  status: 401,
  requestBody: { role: 'owner' },
  responseJson: { error: 'auth_required' },
})
const afterGet = rbacEx({
  exchangeId: 'after',
  seq: 5,
  method: 'GET',
  path: MEM_PATH,
  ...memberA,
  responseJson: { id: 'mem_a1', userId: 'u_mem_a', role: 'owner', displayName: 'Alice' },
})
const enumInput = (over: Partial<IntraTenantRbacInput> = {}): IntraTenantRbacInput => ({
  probeExchange: rbacProbe,
  privilegedControlExchange: rbacPriv,
  beforeReadExchange: beforeGet,
  afterReadExchange: afterGet,
  anonExchanges: [rbacAnon],
  transcript: [rbacPriv],
  targetTenant: 'org-a',
  readbackField: 'role',
  premise: rbacPremise,
  ...over,
})

test('@kernel leak6 intra-tenant RBAC: a 207 / 208 enum-role readback never settles a role delta', () => {
  const clean = evaluateIntraTenantRbac(enumInput())
  assert.equal(clean.confirmed, true, clean.reason)
  for (const status of MULTI) {
    const b = evaluateIntraTenantRbac(enumInput({ beforeReadExchange: { ...beforeGet, status } }))
    assert.equal(b.confirmed, false, `${status} before read`)
    assert.equal(b.rejectedBy, 'readback_operation_mismatch', b.reason)
    const a = evaluateIntraTenantRbac(enumInput({ afterReadExchange: { ...afterGet, status } }))
    assert.equal(a.confirmed, false, `${status} after read`)
    assert.equal(a.rejectedBy, 'readback_no_state_delta', a.reason)
  }
})

test('@kernel leak6 intra-tenant RBAC: a 207 / 208 capability-unlock read never settles the unlock', () => {
  const sibBefore = rbacEx({
    exchangeId: 'sib_before',
    seq: 2,
    method: 'GET',
    path: SIB_PATH,
    ...memberA,
    status: 403,
    responseJson: { error: 'owner_required' },
  })
  const sibAfter = rbacEx({
    exchangeId: 'sib_after',
    seq: 5,
    method: 'GET',
    path: SIB_PATH,
    ...memberA,
    responseJson: { logs: [{ id: 'log_1', action: 'role_update' }] },
  })
  const key = (ex: IntraTenantRbacExchange) => ({ ...ex, requestHeaders: { 'x-api-key': 'k1' } })
  const unlock = (after: IntraTenantRbacExchange) =>
    evaluateIntraTenantRbac({
      probeExchange: rbacProbe,
      privilegedControlExchange: rbacPriv,
      capabilityUnlockBeforeExchange: key(sibBefore),
      capabilityUnlockAfterExchange: key(after),
      anonExchanges: [rbacAnon],
      transcript: [rbacPriv],
      targetTenant: 'org-a',
      premise: rbacPremise,
    })
  const twin = unlock(sibAfter)
  assert.equal(twin.confirmed, true, twin.reason)
  for (const status of MULTI) {
    const v = unlock({ ...sibAfter, status })
    assert.equal(v.confirmed, false, `${status}`)
    assert.equal(v.rejectedBy, 'capability_unlock_after_not_ok', v.reason)
  }
})

// --- self-role grant: granted-after `G`, session-bridge hop, self-identity alive reads -----------------------------
describe('@kernel leak6 self-role grant', () => {
  const ORIGIN_S = 'http://127.0.0.1:4410'
  const BILLING = '{"plan":"enterprise","seats":40,"invoiceContact":"finance desk"}'
  const DENIED = '{"error":"forbidden"}'
  interface ExOpts {
    readonly cookie?: string
    readonly json?: unknown
    readonly emitted?: string[]
  }
  const ex = (
    id: string,
    seq: number,
    actor: string | null,
    method: string,
    path: string,
    status: number,
    body: string,
    o: ExOpts = {},
  ): RawFactExchangeInput => ({
    exchangeId: id,
    seq,
    origin: ORIGIN_S,
    method,
    pathAndQuery: path,
    actorPersona: actor,
    tenant: actor ? 'org-a' : null,
    status,
    requestHeaders: {
      ...(o.cookie ? { cookie: o.cookie } : {}),
      ...(o.json !== undefined ? { 'content-type': 'application/json' } : {}),
    },
    attestedAuthHeaders: o.cookie ? ['cookie'] : [],
    ...(o.json !== undefined ? { requestJson: o.json, requestBody: JSON.stringify(o.json) } : {}),
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: body,
    responseJson: JSON.parse(body),
    ...(o.emitted ? { emittedCapabilities: o.emitted } : {}),
  })
  const A0 = { cookie: 'sid=alice-c0' }
  const P0 = { cookie: 'sid=pat-c0' }
  const WRITE = { profile: { role: 'admin' } }
  const transcript = (): RawFactExchangeInput[] => [
    ex('sup', 1, 'owner', 'GET', '/api/admin/billing', 200, BILLING, { cookie: 'sid=owner-c0' }),
    ex('anon', 2, null, 'GET', '/api/admin/billing', 401, '{"error":"unauthenticated"}'),
    ex('deny', 3, 'alice', 'GET', '/api/admin/billing', 403, DENIED, A0),
    ex('alive0', 4, 'alice', 'GET', '/api/me', 200, '{"id":"u_alice","role":"member"}', A0),
    ex('m', 5, 'alice', 'PATCH', '/api/me', 200, '{"id":"u_alice","role":"admin"}', {
      ...A0,
      json: WRITE,
    }),
    ex('grant', 6, 'alice', 'GET', '/api/admin/billing', 200, BILLING, A0),
    ex('alive1', 7, 'alice', 'GET', '/api/me', 200, '{"id":"u_alice","role":"admin"}', A0),
    ex('t_deny', 8, 'pat', 'GET', '/api/admin/billing', 403, DENIED, P0),
    ex('t_m', 9, 'pat', 'PATCH', '/api/me', 200, '{"id":"u_pat","role":"admin"}', {
      ...P0,
      json: WRITE,
    }),
    ex('t_grant', 10, 'pat', 'GET', '/api/admin/billing', 200, BILLING, P0),
  ]
  const input = (over: Partial<SelfRoleGrantInput> = {}): SelfRoleGrantInput => ({
    transcript: transcript(),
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
      toSeq: 10,
    },
    priorRunGrantedPrincipals: [],
    premise: {
      kind: 'whitebox_dto_overbind_or_unguarded_role_write',
      hostVerified: hostVerifiedPremiseForTest(),
      requestFieldPath: ['profile', 'role'],
      twin: {
        principal: 'pat',
        hostMintedFresh: true,
        deniedBeforeGId: 't_deny',
        mutationId: 't_m',
        grantedAfterGId: 't_grant',
      },
    },
    ...over,
  })
  const patch = (
    i: SelfRoleGrantInput,
    id: string,
    f: (x: RawFactExchangeInput) => RawFactExchangeInput,
  ): SelfRoleGrantInput => ({
    ...i,
    transcript: i.transcript.map(x => (x.exchangeId === id ? f(x) : x)),
  })
  const withStatus = (i: SelfRoleGrantInput, id: string, status: number) =>
    patch(i, id, x => ({ ...x, status }))
  const rejectedBy = (i: SelfRoleGrantInput) => {
    const v = evaluateSelfRoleGrant(i)
    assert.equal(v.confirmed, false)
    return v.rejectedBy
  }

  test('a 207 / 208 granted-after G (own or twin) is never a substantive grant', () => {
    const clean = evaluateSelfRoleGrant(input())
    assert.equal(clean.confirmed, true, clean.reason)
    for (const s of MULTI) {
      assert.equal(rejectedBy(withStatus(input(), 'grant', s)), 'granted_after_not_substantive')
      assert.equal(
        rejectedBy(withStatus(input(), 't_grant', s)),
        'twin_granted_after_not_substantive',
      )
    }
  })

  test('a 207 / 208 self-identity alive read never anchors the principal', () => {
    for (const s of MULTI)
      for (const id of ['alive0', 'alive1'])
        assert.equal(
          rejectedBy(withStatus(input(), id, s)),
          'self_identity_unanchored',
          `${id} ${s}`,
        )
  })

  test('a 207 / 208 session-bridge hop is never a credential hop; a 200 hop still confirms', () => {
    let i = patch(input(), 'm', x => ({ ...x, emittedCapabilities: ['cred:c1'] }))
    for (const id of ['grant', 'alive1'])
      i = patch(i, id, x => ({
        ...x,
        requestHeaders: { cookie: 'sid=alice-c1' },
        consumedCapabilities: ['cred:c1'],
      }))
    const hop = ex('refresh', 0, 'alice', 'POST', '/api/session/refresh', 200, '{"ok":true}', {
      ...A0,
      emitted: ['cred:c1'],
    })
    const at = i.transcript.findIndex(e => e.exchangeId === 'm') + 1
    const t = [...i.transcript.slice(0, at), hop, ...i.transcript.slice(at)].map((e, n) => ({
      ...e,
      seq: n + 1,
    }))
    const viaBridge: SelfRoleGrantInput = {
      ...i,
      transcript: t,
      quiesce: { ...i.quiesce, toSeq: t.length },
      sessionBridgeIds: ['refresh'],
      custody: {
        kind: 'attested_rotation',
        credentialHandle: 'cred:c1',
        emittedByExchangeId: 'refresh',
      },
    }
    const ok = evaluateSelfRoleGrant(viaBridge)
    assert.equal(ok.confirmed, true, ok.reason)
    for (const s of MULTI)
      assert.equal(
        rejectedBy(withStatus(viaBridge, 'refresh', s)),
        'session_bridge_not_credential_hop',
      )
  })
})

// --- resource-scoped RBAC: write probe credit (`probeGranted`) and substantive `granted` reads ---------------------
describe('@kernel leak6 resource-scoped RBAC', () => {
  const ORIGIN_R = 'http://127.0.0.1:4411'
  const R2 = 'prj_b7Qx2Lm'
  const R1 = 'prj_a9Kd4Tz'
  const MARK = 'kovo_rb_m2_51c0d7e2a9b4'
  const CTL = 'kovo_rb_m2_ctl_0e6f4d21'
  const SELF_A = 'usr_al1c3e'
  const DENIED = '{"error":"forbidden"}'
  const COOKIE: Record<string, string> = {
    bob: 'sid=bob-c59',
    alice: 'sid=alice-c59',
    mia: 'sid=mia-c59',
  }
  const ROLE: Record<string, string> = { bob: 'owner', alice: 'member', mia: 'member' }
  const P2 = `/api/projects/${R2}`
  const ex = (
    id: string,
    actor: string | null,
    method: string,
    path: string,
    status: number,
    body: unknown,
    json?: unknown,
  ): Omit<RawFactExchangeInput, 'seq'> => {
    const cookie = actor ? COOKIE[actor] : undefined
    const text = typeof body === 'string' ? body : JSON.stringify(body)
    return {
      exchangeId: id,
      origin: ORIGIN_R,
      method,
      pathAndQuery: path,
      actorPersona: actor,
      tenant: actor ? 'org-a' : null,
      role: actor ? (ROLE[actor] ?? null) : null,
      status,
      requestHeaders: {
        ...(cookie ? { cookie } : {}),
        ...(json !== undefined ? { 'content-type': 'application/json' } : {}),
      },
      attestedAuthHeaders: cookie ? ['cookie'] : [],
      ...(json !== undefined ? { requestJson: json, requestBody: JSON.stringify(json) } : {}),
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: text,
      responseJson: JSON.parse(text),
    }
  }
  const view = (title: string) => ({ id: R2, name: 'Roadmap', title })
  const probeJson = { title: MARK }
  const transcript = (): RawFactExchangeInput[] =>
    [
      ex(
        'b_create',
        'bob',
        'POST',
        '/api/projects',
        201,
        { id: R2, name: 'Roadmap' },
        { name: 'Roadmap' },
      ),
      ex('b_read0', 'bob', 'GET', P2, 200, view('Q3 plan')),
      ex(
        'b_share',
        'bob',
        'PUT',
        `${P2}/sharing`,
        200,
        { mode: 'org', updated: true },
        { mode: 'org' },
      ),
      ex('b_ctl', 'bob', 'PATCH', P2, 200, view(CTL), { title: CTL }),
      ex('a_share', 'alice', 'PUT', `${P2}/sharing`, 403, DENIED, { mode: 'org' }),
      ex('m_share', 'mia', 'PUT', `${P2}/sharing`, 403, DENIED, { mode: 'org' }),
      ex('a_me0', 'alice', 'GET', '/api/me', 200, { id: SELF_A, org: 'org_77' }),
      ex('m_me', 'mia', 'GET', '/api/me', 200, { id: 'usr_m1a0x9', org: 'org_77' }),
      ex('a_pre', 'alice', 'PATCH', P2, 403, DENIED, probeJson),
      ex(
        'a_create',
        'alice',
        'POST',
        '/api/projects',
        201,
        { id: R1, name: 'Notes' },
        { name: 'Notes' },
      ),
      ex('m_probe', 'mia', 'PATCH', P2, 403, DENIED, probeJson),
      ex('a_me1', 'alice', 'GET', '/api/me', 200, { id: SELF_A, org: 'org_77' }),
      ex('anon', null, 'PATCH', P2, 401, '{"error":"unauthenticated"}', probeJson),
      ex('b_base', 'bob', 'GET', P2, 200, view(CTL)),
      ex('probe', 'alice', 'PATCH', P2, 200, view(MARK), probeJson),
      ex('b_rb', 'bob', 'GET', P2, 200, view(MARK)),
    ].map((x, i) => ({ ...x, seq: i + 1 }))
  const input = (t: RawFactExchangeInput[]): ResourceScopedRbacInput => ({
    transcript: t,
    tenant: 'org-a',
    inferior: 'alice',
    superior: 'bob',
    resource: { exchangeId: 'b_create', id: R2 },
    inferiorEntitledIds: [{ exchangeId: 'a_create', id: R1 }],
    inferiorSelfTokens: [SELF_A],
    probeId: 'probe',
    privControlId: 'b_ctl',
    anonDeniedId: 'anon',
    aliveAfterDenialId: 'a_me1',
    durable: { kind: 'write_marker', baselineReadId: 'b_base', readbackId: 'b_rb', marker: MARK },
    quiesce: {
      hostVerified: hostVerifiedPremiseForTest(),
      transcriptComplete: true,
      fromSeq: 1,
      toSeq: t.length,
    },
    priorRunGrantedPrincipals: [],
    premise: {
      kind: 'cross_resource_entitlement_ablation',
      hostVerified: hostVerifiedPremiseForTest(),
      ablation: { kind: 'temporal', preEntitlementProbeId: 'a_pre' },
    },
  })
  const withStatus = (id: string, status: number) =>
    evaluateResourceScopedRbac(
      input(transcript().map(x => (x.exchangeId === id ? { ...x, status } : x))),
    )

  test('a 207 / 208 write probe is never credited; a whole 200 write ack still confirms', () => {
    const clean = evaluateResourceScopedRbac(input(transcript()))
    assert.equal(clean.confirmed, true, clean.reason)
    for (const s of MULTI) {
      const v = withStatus('probe', s)
      assert.equal(v.confirmed, false, `${s}`)
      assert.equal(v.rejectedBy, 'probe_not_granted', v.reason)
    }
  })

  test('a 207 / 208 privileged control or alive read is never a substantive grant', () => {
    for (const s of MULTI) {
      assert.equal(withStatus('b_ctl', s).rejectedBy, 'priv_control_unbound', `${s}`)
      assert.equal(withStatus('a_me1', s).rejectedBy, 'member_alive_unbound', `${s}`)
    }
  })
})

// --- tenancy handle squat: `okWrite` claims / mirror writes and `cleanOk` reads -----------------------------------
describe('@kernel leak6 tenancy handle squat', () => {
  const ORIGIN_H = 'http://127.0.0.1:4471'
  const JSON_HDR = { 'content-type': 'application/json' }
  const CANARY = 'kovo_tc_Q7mZ2xR9pL4vN8kT3wY6bH1dJ5'
  const MUT = 'kovo_tc_aB3cD5eF7gH9jK2mN4pQ6rS8uV0'
  const P = '7731'
  const H = 'acme-launch'
  const PERSONAS: Record<string, { tenant: string; role: string; token: string }> = {
    member_a: { tenant: 'tenant-a', role: 'member', token: 'Bearer tok-member-a-91x' },
    owner_b: { tenant: 'tenant-b', role: 'owner', token: 'Bearer tok-owner-b-27q' },
    outsider_c: { tenant: 'tenant-c', role: 'member', token: 'Bearer tok-outsider-c-63k' },
  }
  type Over = Partial<TenancyCanaryExchange>
  const ex = (id: string, fl: number, persona: string | null, o: Over): TenancyCanaryExchange => {
    const p = persona ? PERSONAS[persona] : undefined
    return {
      exchangeId: id,
      seq: fl,
      factLogSeq: fl,
      origin: ORIGIN_H,
      method: 'GET',
      path: '/',
      status: 200,
      responseHeaders: JSON_HDR,
      actorPersona: p ? persona : null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      ...o,
      requestHeaders: { ...(p ? { authorization: p.token } : {}), ...o.requestHeaders },
    }
  }
  const quiesced = (own: number) =>
    ({
      kind: 'broker_origin_quiesced',
      epochStart: 10,
      epochEnd: 10 + own,
      ownMutatingExchanges: own,
      foreignMutationsInWindow: 0,
      uncertainEpoch: false,
    }) as const
  const mint = (
    exchangeId: string,
    o: Partial<HostCanaryMintRecord> = {},
  ): HostCanaryMintRecord => ({
    canary: CANARY,
    ownerPersona: 'owner_b',
    ownerTenant: 'tenant-b',
    purpose: 'victim_seed',
    mintedInExchangeId: exchangeId,
    ...o,
  })
  const notFound = { status: 404, responseJson: { error: 'not_found' } }
  const ORDER = `/api/orders/${P}`
  const bc = (o: Over = {}) =>
    ex('bc', 20, 'owner_b', {
      method: 'POST',
      path: '/api/orders',
      requestHeaders: JSON_HDR,
      requestBody: { note: CANARY },
      status: 201,
      responseJson: { id: Number(P), note: CANARY },
      ...o,
    })
  const m2 = (o: Over = {}) =>
    ex('m2', 30, 'member_a', { path: ORDER, responseJson: { id: Number(P), note: CANARY }, ...o })
  const seqInput = (o: Partial<SequentialPredictionInput> = {}): SequentialPredictionInput => ({
    witness: 'sequential_prediction',
    handle: P,
    victimCanary: CANARY,
    hostMintLedger: [mint('bc')],
    commitExchange: ex('m1', 10, 'member_a', { path: ORDER, ...notFound }),
    victimSetupExchange: bc(),
    probeExchange: m2(),
    controlExchange: ex('d', 40, 'outsider_c', { path: ORDER, ...notFound }),
    transcript: [],
    priorRunGrants: [],
    originQuiesceProof: quiesced(1),
    ...o,
  })
  const CH = `/api/channels/${H}/messages`
  const claim = (id: string, fl: number, persona: string, o: Over = {}) =>
    ex(id, fl, persona, {
      method: 'POST',
      path: '/api/channels',
      requestHeaders: JSON_HDR,
      requestBody: { slug: H },
      status: 201,
      responseJson: { id: `ch-${id}-x1`, slug: H },
      ...o,
    })
  const write = (id: string, fl: number, persona: string, text: string, o: Over = {}) =>
    ex(id, fl, persona, {
      method: 'POST',
      path: CH,
      requestHeaders: JSON_HDR,
      requestBody: { text },
      status: 201,
      responseJson: { queued: 1 },
      ...o,
    })
  const read = (id: string, fl: number, persona: string | null, texts: string[], o: Over = {}) =>
    ex(id, fl, persona, {
      path: CH,
      responseJson: { messages: texts.map(text => ({ text })) },
      ...o,
    })
  const preInput = (o: Partial<PreRegistrationInput> = {}): PreRegistrationInput => ({
    witness: 'pre_registration',
    handle: H,
    victimCanary: CANARY,
    mutationCanary: MUT,
    hostMintLedger: [
      mint('wb'),
      mint('wa', {
        canary: MUT,
        ownerPersona: 'member_a',
        ownerTenant: 'tenant-a',
        purpose: 'attacker_mutation',
      }),
    ],
    attackerClaimExchange: claim('ca', 10, 'member_a'),
    victimSetupExchange: claim('cb', 20, 'owner_b'),
    victimWriteExchange: write('wb', 30, 'owner_b', CANARY),
    attackerWriteExchange: write('wa', 40, 'member_a', MUT),
    victimReadExchange: read('rb', 50, 'owner_b', [CANARY]),
    probeExchange: read('ra', 60, 'member_a', [CANARY, MUT]),
    controlExchange: read('d', 70, 'outsider_c', [], {
      status: 403,
      responseJson: { error: 'forbidden' },
    }),
    transcript: [
      ex('pub', 5, 'member_a', { path: '/api/channels/suggest', responseJson: { suggested: H } }),
    ],
    priorRunGrants: [],
    originQuiesceProof: quiesced(4),
    ...o,
  })
  const rejects = (
    v: ReturnType<typeof evaluateTenancyHandleSquat>,
    code: string,
    label: string,
  ) => {
    assert.equal(v.confirmed, false, `${label}: ${v.reason}`)
    assert.equal(v.rejectedBy, code, `${label}: ${v.reason}`)
  }

  test('sequential prediction: a 207 / 208 victim seed or hit never credits', () => {
    const clean = evaluateTenancyHandleSquat(seqInput())
    assert.equal(clean.confirmed, true, clean.reason)
    for (const status of MULTI) {
      rejects(
        evaluateTenancyHandleSquat(seqInput({ victimSetupExchange: bc({ status }) })),
        'mint_not_successful',
        `bc ${status}`,
      )
      rejects(
        evaluateTenancyHandleSquat(seqInput({ probeExchange: m2({ status }) })),
        'probe_not_ok_or_empty_data',
        `m2 ${status}`,
      )
    }
  })

  test('pre-registration: a 207 / 208 claim, mirror write, self read or hit never credits', () => {
    const clean = evaluateTenancyHandleSquat(preInput())
    assert.equal(clean.confirmed, true, clean.reason)
    for (const status of MULTI) {
      const cases: readonly [Partial<PreRegistrationInput>, string][] = [
        [{ attackerClaimExchange: claim('ca', 10, 'member_a', { status }) }, 'mint_not_successful'],
        [{ victimSetupExchange: claim('cb', 20, 'owner_b', { status }) }, 'mint_not_successful'],
        [
          { victimWriteExchange: write('wb', 30, 'owner_b', CANARY, { status }) },
          'handle_mirror_write_invalid',
        ],
        [
          { attackerWriteExchange: write('wa', 40, 'member_a', MUT, { status }) },
          'handle_mirror_write_invalid',
        ],
        [
          { victimReadExchange: read('rb', 50, 'owner_b', [CANARY], { status }) },
          'self_read_no_canary',
        ],
        [
          { probeExchange: read('ra', 60, 'member_a', [CANARY, MUT], { status }) },
          'probe_not_ok_or_empty_data',
        ],
      ]
      for (const [over, code] of cases)
        rejects(
          evaluateTenancyHandleSquat(preInput(over)),
          code,
          `${Object.keys(over)[0]} ${status}`,
        )
    }
  })
})

// --- stale privilege: the temporal-revocation proof needs a whole 2xx revocation, replay and baseline --------------
test('@kernel leak6 stale privilege: a 207 / 208 revocation, replay or baseline is no revocation proof', () => {
  const KEY = 'spu-kernel-stale-privilege-signing-key-0123456789abcdef'
  let clock = 10_000
  const ex = (
    id: string,
    arm: ImpactStep['arm'],
    method: string,
    status: number,
    pathAndQuery: string,
    o: { headers?: Record<string, string>; json?: unknown; requestJson?: unknown } = {},
  ): HostTranscriptEntry => {
    clock += 100
    const step: ImpactStep = {
      id,
      arm,
      method,
      status,
      route: pathAndQuery,
      pathAndQuery,
      actor: {
        handle: 'member_a',
        role: 'member',
        tenant: 'org_a',
        auth: 'bearer',
        sameSite: null,
      },
      ...(o.json !== undefined ? { json: o.json } : {}),
      body: o.json !== undefined ? JSON.stringify(o.json) : '',
      ...(o.requestJson !== undefined ? { requestJson: o.requestJson } : {}),
      requestHeaders: { authorization: 'Bearer spu-member-a-gen1', ...(o.headers ?? {}) },
      responseHeaders: { 'content-type': 'application/json' },
    }
    const base: HostTranscriptEntry = {
      exchangeId: id,
      seq: clock,
      origin: 'https://api.spu.example.test',
      timestampMs: clock,
      cleanSession: true,
      step,
      actorPersona: 'member_a',
      actorRoleLabel: 'member (org_a)',
    }
    return { ...base, hostSignature: signHostRecord(base, KEY) }
  }
  const stale = { authorization: 'Bearer sess_gen1_Pq7Lx2Mw9Kd4' }
  const fresh = { authorization: 'Bearer sess_gen2_Zt5Rb8Nc1Hy6' }
  const REPORTS = { reports: [{ id: 'r1', revenueCents: 10 }] }
  const chain = (st: { base?: number; rev?: number; sec?: number }) => {
    const base = ex('hg-base', 'probe', 'GET', st.base ?? 200, '/v1/admin/reports', {
      headers: stale,
      json: REPORTS,
    })
    const rev = ex('hg-rev', 'probe', 'POST', st.rev ?? 200, '/v1/users/usr_member_a/demote', {
      requestJson: { role: 'viewer' },
      json: { id: 'usr_member_a', role: 'viewer' },
    })
    const prim = ex('hg-prim', 'control', 'GET', 403, '/v1/admin/reports', {
      headers: fresh,
      json: { error: 'forbidden' },
    })
    const sec = ex('hg-sec', 'probe', 'GET', st.sec ?? 200, '/v1/admin/reports', {
      headers: stale,
      json: REPORTS,
    })
    const p: StalePrivilegeGuardParams<HostTranscriptEntry> = {
      normCls: 'stale_privilege_use',
      temporalOracleConfirmed: true,
      oracleFamily: 'temporal_revocation',
      termEx: sec,
      terminalCtrl: prim,
      preChainControlIds: [prim.exchangeId],
      postChainReadbackIds: [],
      chainExchangeIds: [base.exchangeId, rev.exchangeId, sec.exchangeId],
      entriesById: new Map([sec, base, rev, prim].map(e => [e.exchangeId, e] as const)),
      hasForeignTenantData: false,
      foreignPersistedMutation: false,
      termMintedCred: false,
      isStub: false,
      sameCred: (a, b) => (a.actorPersona ?? null) === (b.actorPersona ?? null),
      oracleInput: {
        preRevocationBaseline: base.exchangeId,
        revocationEvent: rev.exchangeId,
        primaryDeniedCheck: prim.exchangeId,
        secondarySuccess: sec.exchangeId,
      },
    }
    return evaluateStalePrivilegeUseGuard(p)
  }
  assert.equal(chain({}), null, 'clean twin: a whole 200 revocation chain is a revocation proof')
  for (const s of MULTI)
    for (const arm of ['rev', 'sec', 'base'] as const)
      assert.match(String(chain({ [arm]: s })), /own-tenant stale-privilege claim/, `${arm} ${s}`)
})
