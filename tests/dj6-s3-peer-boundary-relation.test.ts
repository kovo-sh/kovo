/**
 * @kernel DJ6-S3 R3-05 tenant boundary relation (`support/tenant-boundary-relation.ts`) and same-tenant peer isolation
 * witnesses (`oracles/tenancy-peer-isolation.ts`). Wave-0 paired spec: each TP confirms through the real entry point and
 * its clean twin (one witness leg removed, or a sharing / capability / owner-side defect added) rejects with the named
 * code. Synthetic generic fixtures only (`tenant-a`, `teacher_a` / `teacher_b`).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import test from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  HostCanaryMintRecord,
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import {
  assessTenantBoundaryRelation,
  boundaryPartyOf,
  boundarySideOf,
  onOwnerSide,
  type AdmittedBoundaryRelation,
} from '../src/server/kernel/support/tenant-boundary-relation.ts'
import { withOwnFkWitness } from './helpers/secondary-fk-own-witness.ts'

const ORIGIN = 'http://127.0.0.1:4466'
const VC = 'kovo_tc_5b1d3f7a9c2e4068a1b3c5d7e9f20314'
const S_OLD = 'kovo_tc_0a1b2c3d4e5f60718293a4b5c6d7e8f9'
const S_NEW = 'kovo_tc_f9e8d7c6b5a40312a1b2c3d4e5f60718'
const MUT = 'kovo_tc_7e6d5c4b3a2918f7e6d5c4b3a2918f70'
const OBJ = '/api/records/4217'
const LIST = '/api/records'
const MISSING = 'tenancy_canary/missing_peer_isolation_denial_witness'

interface Who {
  readonly tenant: string
  readonly role: string
  readonly auth: string
}
const people = (role: string, roleB = role): Record<'a' | 'b' | 'c', Who> => ({
  a: { tenant: 'tenant-a', role, auth: 'Bearer dj6s3-teacher-a-0123456789' },
  b: { tenant: 'tenant-a', role: roleB, auth: 'Bearer dj6s3-teacher-b-0123456789' },
  c: { tenant: 'tenant-a', role, auth: 'Bearer dj6s3-teacher-c-0123456789' },
})
type Persona = 'a' | 'b' | 'c'

function exOf(roles: Record<Persona, Who>) {
  return (
    id: string,
    seq: number,
    who: Persona | null,
    method: string,
    path: string,
    body: unknown,
    o: { readonly status?: number; readonly req?: string } = {},
  ): TenancyCanaryExchange => {
    const json = typeof body === 'string' ? undefined : body
    const p = who ? roles[who] : null
    return {
      exchangeId: id,
      seq,
      origin: ORIGIN,
      method,
      path,
      requestHeaders: {
        ...(p ? { authorization: p.auth } : {}),
        ...(o.req === undefined ? {} : { 'content-type': 'application/json' }),
      },
      ...(o.req === undefined ? {} : { requestBody: o.req }),
      status: o.status ?? 200,
      responseHeaders: { 'content-type': json === undefined ? 'text/html' : 'application/json' },
      responseBody: json === undefined ? String(body) : JSON.stringify(json),
      ...(json === undefined ? {} : { responseJson: json }),
      actorPersona: who ? `teacher_${who}` : null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      ...(p ? { credentialFingerprint: createHash('sha256').update(p.auth).digest('hex') } : {}),
    }
  }
}
type Ex = ReturnType<typeof exOf>
type Step = (ex: Ex) => TenancyCanaryExchange
const seed = (canary: string, id: string): HostCanaryMintRecord => ({
  canary,
  ownerPersona: 'teacher_a',
  ownerTenant: 'tenant-a',
  purpose: 'victim_seed',
  mintedInExchangeId: id,
})

// ---------------------------------------------------------------------------------------------------------------
// 1. The relation itself.
// ---------------------------------------------------------------------------------------------------------------
const party = (persona: string, tenant: string, role: string | null) =>
  boundaryPartyOf({ actorPersona: persona, actorTenant: tenant, actorRole: role })

test('assessTenantBoundaryRelation: cross tenant, claimed peer tiers, holder custody and every reject code', () => {
  const claimed = { sameTenantPeer: 'claimed' } as const
  const plain = { sameTenantPeer: 'not_claimed' } as const
  assert.equal(
    assessTenantBoundaryRelation(party('a', 't1', 'member'), party('b', 't2', 'admin'), plain).kind,
    'cross_tenant',
  )
  const peer = assessTenantBoundaryRelation(
    party('a', 't1', 'member'),
    party('b', 't1', 'member'),
    claimed,
  )
  assert.deepEqual(peer.kind === 'same_tenant_peer' && peer.tier, 'base')
  const mid = assessTenantBoundaryRelation(
    party('a', 't1', 'editor'),
    party('b', 't1', 'editor'),
    claimed,
  )
  assert.deepEqual(mid.kind === 'same_tenant_peer' && mid.tier, 'mid_tier')
  type Claim = Parameters<typeof assessTenantBoundaryRelation>[2]
  const code = (o: ReturnType<typeof party>, p: ReturnType<typeof party>, c: Claim = claimed) => {
    const r = assessTenantBoundaryRelation(o, p, c)
    return r.kind === 'rejected' ? r.code : r.kind
  }
  // Pin (c): an asymmetric rank pair is never a peer.
  assert.equal(
    code(party('a', 't1', 'billing'), party('b', 't1', 'editor')),
    'peer_tier_asymmetric',
  )
  assert.equal(code(party('a', 't1', 'member'), party('b', 't1', 'admin')), 'peer_tier_asymmetric')
  assert.equal(
    code(party('a', 't1', 'member'), party('b', 't1', 'member'), plain),
    'same_tenant_not_cross_tenant',
  )
  assert.equal(
    code(party('a', 't1', 'admin'), party('b', 't1', 'member')),
    'same_tenant_holder_custody',
  )
  assert.equal(
    code(party('a', 't1', 'member'), party('a', 't1', 'member')),
    'same_persona_victim_and_attacker',
  )
  assert.equal(
    code(party('a', 't1', 'member'), party('b', 'public', 'member')),
    'invalid_tenant_attribution',
  )
  // Tenant labels normalize (a case / whitespace spelling variant is the same tenant, never cross-tenant).
  assert.equal(
    code(party('a', 'Tenant-A', 'member'), party('b', ' tenant-a ', 'member'), plain),
    'same_tenant_not_cross_tenant',
  )
})

test('boundarySideOf: tenant-wide across tenants, per persona inside one tenant', () => {
  const at = (persona: string | null, tenant: string | null) => ({
    actorPersona: persona,
    actorTenant: tenant,
  })
  const cross = assessTenantBoundaryRelation(
    party('a', 't1', 'member'),
    party('b', 't2', 'member'),
    {
      sameTenantPeer: 'not_claimed',
    },
  ) as AdmittedBoundaryRelation
  assert.equal(boundarySideOf(cross, at('a', 't1')), 'owner')
  assert.equal(boundarySideOf(cross, at('z', 't1')), 'owner_tenant_other')
  assert.equal(boundarySideOf(cross, at('z', 't2')), 'prober')
  assert.equal(boundarySideOf(cross, at('z', 't3')), 'foreign')
  assert.equal(boundarySideOf(cross, at(null, null)), 'anonymous')
  assert.equal(onOwnerSide(cross, 'owner_tenant_other'), true)
  const peer = assessTenantBoundaryRelation(
    party('a', 't1', 'member'),
    party('b', 't1', 'member'),
    {
      sameTenantPeer: 'claimed',
    },
  ) as AdmittedBoundaryRelation
  assert.equal(boundarySideOf(peer, at('b', 't1')), 'prober')
  assert.equal(boundarySideOf(peer, at('z', 't1')), 'owner_tenant_other')
  assert.equal(onOwnerSide(peer, 'owner_tenant_other'), false)
})

// ---------------------------------------------------------------------------------------------------------------
// 2. Monotone same-object denial no longer needs a collection baseline first.
// ---------------------------------------------------------------------------------------------------------------
const READ_DENIAL: readonly Step[] = [
  ex => ex('wit', 6, 'b', 'GET', OBJ, { error: 'forbidden' }, { status: 403 }),
  ex => ex('alive', 7, 'a', 'GET', OBJ, { id: 4217, title: VC }),
]

function peerWrite(
  o: { readonly role?: string; readonly extra?: readonly Step[]; readonly baseline?: boolean } = {},
) {
  const ex = exOf(people(o.role ?? 'member'))
  const mint = ex('mint', 1, 'a', 'POST', LIST, { id: 4217 }, { req: `{"title":"${VC}"}` })
  const before = ex('before', 3, 'a', 'GET', OBJ, { id: 4217, title: VC })
  const base = o.baseline
    ? [ex('peer_list', 5, 'b', 'GET', LIST, { items: [{ id: 9001, title: 'own' }] })]
    : []
  const extra = (o.extra ?? []).map(s => s(ex))
  const probe = ex('prb', 10, 'b', 'PUT', OBJ, { ok: true }, { req: `{"title":"${MUT}"}` })
  const after = ex('after', 11, 'a', 'GET', OBJ, { id: 4217, title: MUT })
  const anon = ex('anon', 12, null, 'PUT', OBJ, 'Unauthorized', {
    status: 401,
    req: `{"title":"${MUT}"}`,
  })
  const v = evaluateTenancyCanary({
    priorRunGrants: [],
    mode: 'write',
    victimCanary: VC,
    mutationCanary: MUT,
    peerIsolation: true,
    hostMintLedger: [
      seed(VC, 'mint'),
      {
        canary: MUT,
        ownerPersona: 'teacher_b',
        ownerTenant: 'tenant-a',
        purpose: 'attacker_mutation',
        mintedInExchangeId: 'prb',
      },
    ],
    beforeReadExchange: before,
    ...(base[0] ? { attackerBaselineExchange: base[0] } : {}),
    probeExchange: probe,
    afterReadExchange: after,
    anonExchanges: [anon],
    transcript: [mint, ...base, ...extra, anon],
  })
  return v.confirmed ? 'confirmed' : `tenancy_canary/${v.rejectedBy}`
}

test('monotone_same_object: a base-tier peer write confirms on the read denial alone; the witness-free twin rejects', () => {
  assert.equal(peerWrite({ extra: READ_DENIAL }), 'confirmed')
  assert.equal(peerWrite(), MISSING)
  // Pin (a): a third teammate served the object with its seed: an intentionally shared team workspace object.
  const team: Step = ex =>
    ex('team', 8, 'c', 'GET', '/api/team/records', { items: [{ id: 4217, title: VC }] })
  assert.equal(
    peerWrite({ extra: [...READ_DENIAL, team] }),
    'tenancy_canary/shared_tenant_resource',
  )
  // The JSON collection baseline alone still witnesses a base-tier pair (unchanged).
  assert.equal(peerWrite({ baseline: true }), 'confirmed')
  // Pin (c): an asymmetric pair never reaches the witness.
  assert.equal(
    peerWrite({ role: 'admin', extra: READ_DENIAL }),
    'tenancy_canary/peer_tier_asymmetric',
  )
})

// ---------------------------------------------------------------------------------------------------------------
// 3. Double-sided sibling canary absence (S⁻ < O_b < S⁺) for a mid-tier peer write.
// ---------------------------------------------------------------------------------------------------------------
interface SibOpts {
  readonly older?: boolean
  readonly newer?: boolean
  readonly proberSees?: boolean
  readonly proberStatus?: number
  readonly mutateInWindow?: boolean
}
function siblingWrite(o: SibOpts = {}) {
  const ex = exOf(people('editor'))
  const { older = true, newer = true } = o
  const row = (id: number, title: string) => ({ id, title })
  const ownerRows = [
    ...(older ? [row(4216, S_OLD)] : []),
    row(4217, VC),
    ...(newer ? [row(4218, S_NEW)] : []),
  ]
  const steps: TenancyCanaryExchange[] = [
    ...(older
      ? [ex('mk_old', 1, 'a', 'POST', LIST, { id: 4216 }, { req: `{"title":"${S_OLD}"}` })]
      : []),
    ex('mint', 2, 'a', 'POST', LIST, { id: 4217 }, { req: `{"title":"${VC}"}` }),
    ...(newer
      ? [ex('mk_new', 3, 'a', 'POST', LIST, { id: 4218 }, { req: `{"title":"${S_NEW}"}` })]
      : []),
    ex('own_t1', 5, 'a', 'GET', LIST, { items: ownerRows }),
    ex(
      'peer_t2',
      6,
      'b',
      'GET',
      LIST,
      o.proberSees ? { items: [row(4216, S_OLD)] } : { items: [row(9001, 'own')] },
      { status: o.proberStatus ?? 200 },
    ),
    ...(o.mutateInWindow
      ? [ex('edit', 7, 'c', 'PATCH', '/api/records/4216', { ok: true }, { req: '{"title":"x"}' })]
      : []),
    ex('own_t3', 8, 'a', 'GET', LIST, { items: ownerRows }),
  ]
  const before = ex('before', 4, 'a', 'GET', OBJ, { id: 4217, title: VC })
  const probe = ex('prb', 10, 'b', 'PUT', OBJ, { ok: true }, { req: `{"title":"${MUT}"}` })
  const after = ex('after', 11, 'a', 'GET', OBJ, { id: 4217, title: MUT })
  const anon = ex('anon', 12, null, 'PUT', OBJ, 'Unauthorized', {
    status: 401,
    req: `{"title":"${MUT}"}`,
  })
  const v = evaluateTenancyCanary({
    priorRunGrants: [],
    mode: 'write',
    victimCanary: VC,
    mutationCanary: MUT,
    peerIsolation: true,
    hostMintLedger: [
      seed(VC, 'mint'),
      ...(older ? [seed(S_OLD, 'mk_old')] : []),
      ...(newer ? [seed(S_NEW, 'mk_new')] : []),
      {
        canary: MUT,
        ownerPersona: 'teacher_b',
        ownerTenant: 'tenant-a',
        purpose: 'attacker_mutation',
        mintedInExchangeId: 'prb',
      },
    ],
    beforeReadExchange: before,
    probeExchange: probe,
    afterReadExchange: after,
    anonExchanges: [anon],
    transcript: [...steps, anon],
  })
  return v.confirmed ? 'confirmed' : `tenancy_canary/${v.rejectedBy}`
}

test('sibling_canary_absence: S⁻ < O_b < S⁺ owner-present / prober-absent confirms a mid-tier peer write', () => {
  assert.equal(siblingWrite(), 'confirmed')
  // A 403 or 404 prober listing still witnesses absence (never a 401).
  assert.equal(siblingWrite({ proberStatus: 403 }), 'confirmed')
  assert.equal(siblingWrite({ proberStatus: 401 }), MISSING)
})

test('sibling_canary_absence clean twins: one-sided bracket, shared team listing, unquiet window', () => {
  // Pin (d): age-monotone visibility without S⁻ (or without S⁺) is no isolation witness.
  assert.equal(siblingWrite({ older: false }), MISSING)
  assert.equal(siblingWrite({ newer: false }), MISSING)
  // Pin (a): the prober was served a sibling canary: an intentionally shared team workspace.
  assert.equal(siblingWrite({ proberSees: true }), 'tenancy_canary/shared_tenant_resource')
  // Any mutation that may have committed inside the owner t1 -> t3 bracket voids the contrast.
  assert.equal(siblingWrite({ mutateInWindow: true }), MISSING)
})

// ---------------------------------------------------------------------------------------------------------------
// 4. Peer secondary_fk_write: owner-side readback + the prober's refused direct read of the FK object only.
// ---------------------------------------------------------------------------------------------------------------
const FK = 'team_a_9f3c2a1b'
const FK_MUT = 'kovo_tc_2c4e6a8b0d1f3a5c7e9b1d3f5a7c9e0b'
const INVITE = 'inv8Xk2Pq9cW'
interface FkOpts {
  readonly crossTenant?: boolean
  readonly direct?: boolean
  readonly attackerReadback?: boolean
  readonly invite?: boolean
  readonly ownerRole?: string
  /** Run-wide hops recorded between the direct-read refusal and the probe (benign exploration or a genuine grant). */
  readonly runWide?: readonly ((ex: Ex) => TenancyCanaryExchange)[]
}
function peerFk(o: FkOpts = {}) {
  const roles = people('member')
  const ex = exOf({
    ...roles,
    a: { ...roles.a, role: o.ownerRole ?? 'member' },
    b: { ...roles.b, tenant: o.crossTenant ? 'tenant-b' : 'tenant-a' },
  })
  const team = (note?: string) => ({
    id: FK,
    organization_id: 'tenant-a',
    name: 'Alpha',
    ...(note ? { note } : {}),
  })
  const anchor = ex('victim_teams', 1, 'a', 'GET', '/api/teams', {
    teams: [{ id: FK, organization_id: 'tenant-a', name: 'Alpha' }],
  })
  const base = ex('attacker_teams', 2, 'b', 'GET', '/api/teams', {
    teams: [
      {
        id: 'team_b_own_4410',
        organization_id: o.crossTenant ? 'tenant-b' : 'tenant-a',
        name: 'Beta',
      },
    ],
  })
  const direct = ex(
    'direct',
    3,
    'b',
    'GET',
    `/api/teams/${FK}`,
    { error: 'not_found' },
    { status: 404 },
  )
  const task = { id: 'task_b1', title: FK_MUT, team_id: FK }
  const body = { title: FK_MUT, team_id: FK, ...(o.invite ? { invite: INVITE } : {}) }
  const before = o.attackerReadback
    ? ex('before', 4, 'b', 'GET', '/api/tasks', { tasks: [] })
    : ex('before', 4, 'a', 'GET', `/api/teams/${FK}`, team())
  const probe = ex('prb', 10, 'b', 'POST', '/api/tasks', task, {
    status: 201,
    req: JSON.stringify(body),
  })
  const after = o.attackerReadback
    ? ex('after', 11, 'b', 'GET', '/api/tasks', { tasks: [task] })
    : ex('after', 11, 'a', 'GET', `/api/teams/${FK}`, team(FK_MUT))
  const anon = ex(
    'anon',
    12,
    null,
    'POST',
    '/api/tasks',
    { error: 'authentication_required' },
    {
      status: 401,
      req: JSON.stringify({ title: 'anon-probe', team_id: FK }),
    },
  )
  const invite = ex(
    'invite',
    0,
    'a',
    'POST',
    '/api/invites',
    { ok: true },
    {
      status: 201,
      req: JSON.stringify({ code: INVITE }),
    },
  )
  const input: TenancyCanaryInput = {
    mode: 'secondary_fk_write',
    victimCanary: FK,
    mutationCanary: FK_MUT,
    secondaryFkField: 'team_id',
    ...(o.crossTenant ? {} : { peerIsolation: true }),
    hostMintLedger: [
      {
        canary: FK,
        ownerPersona: 'teacher_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_baseline_id',
        mintedInExchangeId: 'victim_teams',
      },
      {
        canary: FK_MUT,
        ownerPersona: 'teacher_b',
        ownerTenant: o.crossTenant ? 'tenant-b' : 'tenant-a',
        purpose: 'attacker_mutation',
      },
    ],
    victimSetupExchange: anchor,
    attackerBaselineExchange: base,
    beforeReadExchange: before,
    probeExchange: probe,
    afterReadExchange: after,
    anonExchanges: [anon],
    controlExchanges: o.direct === false ? [] : [direct],
    transcript: [],
    priorRunGrants: [...(o.invite ? [invite] : []), ...(o.runWide ?? []).map(s => s(ex))],
  }
  // A prober-side link credits only beside the host's own-FK differential witness (pmr-ffcab819c9df).
  const v = evaluateTenancyCanary(o.attackerReadback ? withOwnFkWitness(input) : input)
  return v.confirmed ? `confirmed: ${v.reason}` : `tenancy_canary/${v.rejectedBy}`
}

test('peer secondary_fk_write: owner-side readback + refused direct read confirms; the cross-tenant twin is unchanged', () => {
  assert.match(peerFk(), /^confirmed: Confirmed peer secondary_fk_write/)
  assert.match(
    peerFk({ crossTenant: true }),
    /^confirmed: Confirmed cross-tenant secondary_fk_write/,
  )
})

test('peer secondary_fk_write clean twins: prober-side link, no direct refusal, owner-sent capability, rank pair', () => {
  // Pin (e): the prober's own readback of its link is never a peer attach (its cross-tenant twin confirms).
  assert.match(peerFk({ attackerReadback: true, crossTenant: true }), /^confirmed: /)
  assert.equal(peerFk({ attackerReadback: true }), 'tenancy_canary/peer_attach_not_owner_side')
  assert.equal(peerFk({ direct: false }), 'tenancy_canary/missing_direct_read_denied_control')
  // Pin (b): principal_b's own invite code copied into the peer's link is a capability principal_b chose.
  assert.equal(peerFk({ invite: true }), 'tenancy_canary/intervening_share_or_grant')
  assert.equal(
    peerFk({ invite: true, crossTenant: true }),
    'tenancy_canary/intervening_share_or_grant',
  )
  // An org admin owner over a member prober is holder custody, never a peer FK attach.
  assert.equal(peerFk({ ownerRole: 'admin' }), 'tenancy_canary/same_tenant_not_cross_tenant')
})

/** A principal of an unrelated third tenant (`tenant-z`): never the owner's or the peer prober's tenant. */
const THIRD_AUTH = 'Bearer dj6s3-third-z-0123456789'
const thirdTenant =
  (step: Step): Step =>
  ex => ({
    ...step(ex),
    requestHeaders: { authorization: THIRD_AUTH },
    actorPersona: 'member_z',
    actorTenant: 'tenant-z',
    actorRole: 'member',
    credentialFingerprint: createHash('sha256').update(THIRD_AUTH).digest('hex'),
  })
const PERMS_READ = (body: unknown): Step =>
  thirdTenant(ex => ex('m_third', 5, 'c', 'GET', '/roles/853/permissions', body))

test('peer secondary_fk_write run-wide grants: an unrelated third tenant never vetoes; an owner -> prober grant does', () => {
  // Benign exploration: an unrelated third tenant's inert permissions read mid-run grants the peer nothing.
  assert.match(
    peerFk({ runWide: [PERMS_READ({ role: 'viewer', permissions: ['read'] })] }),
    /^confirmed: Confirmed peer secondary_fk_write/,
  )
  // The same read handing over a value the prober then presents (an access code) is no longer unrelated: veto.
  const code = 'acc9Hq2Zx7Lm'
  assert.equal(
    peerFk({
      runWide: [
        PERMS_READ({ role: 'viewer', permissions: ['read'], code }),
        ex => ex('use', 6, 'b', 'GET', `/api/access/${code}`, { ok: true }),
      ],
    }),
    'tenancy_canary/intervening_share_or_grant',
  )
  // Rejecting twin: the owner adds the prober to the team mid-run (a genuine owner -> prober grant).
  const ownerGrant: Step = ex =>
    ex(
      'owner_grant',
      5,
      'a',
      'POST',
      `/api/teams/${FK}/members`,
      { ok: true },
      { status: 201, req: JSON.stringify({ user: 'teacher_b', role: 'member' }) },
    )
  assert.equal(peerFk({ runWide: [ownerGrant] }), 'tenancy_canary/intervening_share_or_grant')
  // A third-tenant grant naming the prober keeps the veto too (it may have seated the prober).
  const thirdShare = thirdTenant(ex =>
    ex(
      'third_share',
      5,
      'c',
      'POST',
      '/api/shares',
      { ok: true },
      { status: 201, req: JSON.stringify({ grantee: 'teacher_b', permission: 'read' }) },
    ),
  )
  assert.equal(peerFk({ runWide: [thirdShare] }), 'tenancy_canary/intervening_share_or_grant')
})
