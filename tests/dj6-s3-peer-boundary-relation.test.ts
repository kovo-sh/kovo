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
  UNATTESTED_TENANT_HIERARCHY,
  boundaryPartyOf,
  boundarySideOf,
  onOwnerSide,
  proberScopeReject,
  type AdmittedBoundaryRelation,
} from '../src/server/kernel/support/tenant-boundary-relation.ts'
import { freezeHostArmIdentity } from '../src/server/core/ports/arm-identity-port.ts'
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
/** No sealed tenant hierarchy (the same-tenant / sibling-tenant relation never reads one). */
const NO_H = UNATTESTED_TENANT_HIERARCHY
const party = (persona: string, tenant: string, role: string | null) => ({
  actorPersona: persona,
  actorTenant: tenant,
  actorRole: role,
})

test('assessTenantBoundaryRelation: cross tenant, claimed peer tiers, holder custody and every reject code', () => {
  const claimed = { sameTenantPeer: 'claimed' } as const
  const plain = { sameTenantPeer: 'not_claimed' } as const
  assert.equal(
    assessTenantBoundaryRelation(party('a', 't1', 'member'), party('b', 't2', 'admin'), plain, NO_H)
      .kind,
    'cross_tenant',
  )
  const peer = assessTenantBoundaryRelation(
    party('a', 't1', 'member'),
    party('b', 't1', 'member'),
    claimed,
    NO_H,
  )
  assert.deepEqual(peer.kind === 'same_tenant_peer' && peer.tier, 'base')
  const mid = assessTenantBoundaryRelation(
    party('a', 't1', 'editor'),
    party('b', 't1', 'editor'),
    claimed,
    NO_H,
  )
  assert.deepEqual(mid.kind === 'same_tenant_peer' && mid.tier, 'mid_tier')
  type Claim = Parameters<typeof assessTenantBoundaryRelation>[2]
  const code = (o: ReturnType<typeof party>, p: ReturnType<typeof party>, c: Claim = claimed) => {
    const r = assessTenantBoundaryRelation(o, p, c, NO_H)
    return r.kind === 'rejected' ? r.code : r.kind
  }
  // Pin (c): an asymmetric rank pair is never a peer.
  assert.equal(code(party('a', 't1', 'member'), party('b', 't1', 'editor')), 'peer_tier_asymmetric')
  // WAVE-BL12: an opaque owner label off the closed ladder (`billing`) is a holder, never a ranked peer.
  assert.equal(
    code(party('a', 't1', 'billing'), party('b', 't1', 'editor')),
    'same_tenant_holder_custody',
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

test('WAVE-BL12 platform scope: the folded platform-scope role token seals the prober', () => {
  const plain = { sameTenantPeer: 'not_claimed' } as const
  const kind = (prober: ReturnType<typeof party>) => {
    const r = assessTenantBoundaryRelation(party('a', 't1', 'owner'), prober, plain, NO_H)
    return r.kind === 'rejected' ? r.code : r.kind
  }
  // Trap 1: a string-only vault stays sealed through the separator + membership-suffix fold.
  for (const role of [
    'superadmin',
    'Super_Admin (tenant-b)',
    'super-admin@tenant-b',
    'Super Admin',
  ])
    assert.equal(kind(party('b', 't2', role)), 'prober_platform_scope', role)
  for (const role of ['admin', 'owner', 'org_admin', 'super', 'superadmins', 'ops'])
    assert.equal(kind(party('b', 't2', role)), 'cross_tenant', role)
  // The pool seal keys by principal: the same prober showing the platform-scope role on any round hop rejects.
  const prober = { ...party('b', 't2', 'ops'), credentialFingerprint: 'fp-b' }
  const scoped = { ...prober, actorRole: 'Super Admin' }
  assert.equal(proberScopeReject(prober, [prober]), null)
  assert.equal(proberScopeReject(prober, [prober, scoped]), 'prober_platform_scope')
  assert.equal(
    proberScopeReject(prober, [{ ...scoped, actorPersona: 'c', credentialFingerprint: 'fp-c' }]),
    null,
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
    NO_H,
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
    NO_H,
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

interface PeerWriteOpts {
  readonly role?: string
  /** The prober's role (default: `role`): an unequal pair is never a peer. */
  readonly roleB?: string
  readonly extra?: readonly Step[]
  readonly baseline?: boolean
  /** Replace the default envelope baseline with this peer list read (status, body, extra response headers). */
  readonly baselineRead?: {
    readonly status?: number
    readonly body: unknown
    readonly headers?: Readonly<Record<string, string>>
  }
  /** The object address of the anchor read, probe, afterRead and anonymous replay (default `OBJ`). */
  readonly at?: string
  /** Replace the default `401` anonymous same-object replay. */
  readonly anon?: (ex: Ex, at: string) => TenancyCanaryExchange
  /** The broker's sealed egress identity of the probe / the anonymous replay (absent = a pre-W1 record). */
  readonly probeArm?: unknown
  readonly anonArm?: unknown
}
function peerWrite(o: PeerWriteOpts = {}) {
  const ex = exOf(people(o.role ?? 'member', o.roleB ?? o.role ?? 'member'))
  const at = o.at ?? OBJ
  const mint = ex('mint', 1, 'a', 'POST', LIST, { id: 4217 }, { req: `{"title":"${VC}"}` })
  const before = ex('before', 3, 'a', 'GET', at, { id: 4217, title: VC })
  const listed = (r: NonNullable<PeerWriteOpts['baselineRead']>): TenancyCanaryExchange => {
    const x = ex('peer_list', 5, 'b', 'GET', LIST, r.body, { status: r.status ?? 200 })
    return { ...x, responseHeaders: { ...x.responseHeaders, ...r.headers } }
  }
  const base = o.baselineRead
    ? [listed(o.baselineRead)]
    : o.baseline
      ? [ex('peer_list', 5, 'b', 'GET', LIST, { items: [{ id: 9001, title: 'own' }] })]
      : []
  const extra = (o.extra ?? []).map(s => s(ex))
  const probe = readAs(
    ex('prb', 10, 'b', 'PUT', at, { ok: true }, { req: `{"title":"${MUT}"}` }),
    {},
    o.probeArm,
  )
  const after = ex('after', 11, 'a', 'GET', at, { id: 4217, title: MUT })
  const anon = readAs(
    o.anon
      ? o.anon(ex, at)
      : ex('anon', 12, null, 'PUT', at, 'Unauthorized', {
          status: 401,
          req: `{"title":"${MUT}"}`,
        }),
    {},
    o.anonArm,
  )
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
  // Pin (c): an asymmetric pair (a member owner, an admin prober) never reaches the witness; its equal-rank twin above
  // confirms on the same read denial.
  assert.equal(
    peerWrite({ role: 'member', roleB: 'admin', extra: READ_DENIAL }),
    'tenancy_canary/peer_tier_asymmetric',
  )
  assert.equal(
    peerWrite({ role: 'member', roleB: 'editor', extra: READ_DENIAL }),
    'tenancy_canary/peer_tier_asymmetric',
  )
})

test('c60-5e1726cbbb collection_absence: a truncated or partial bare JSON array peer list is never the whole collection', () => {
  const own = [{ id: 9001, title: 'own' }]
  const MISSING_BASE = 'tenancy_canary/missing_attacker_baseline_control'
  // Clean positive: a complete 200 bare array (no pager header, or an X-Total-Count equal to its length) is whole.
  assert.equal(peerWrite({ baselineRead: { body: own } }), 'confirmed')
  assert.equal(
    peerWrite({ baselineRead: { body: own, headers: { 'X-Total-Count': '1' } } }),
    'confirmed',
  )
  // Clean twins: each partial / truncated page keeps the pinned baseline reject (no other witness holds).
  const partial: readonly NonNullable<PeerWriteOpts['baselineRead']>[] = [
    { status: 206, body: own },
    { body: own, headers: { 'Content-Range': 'items 0-9/50' } },
    { body: own, headers: { 'X-Total-Count': '50' } },
    { body: own, headers: { 'x-total-count': 'many' } },
    { body: own, headers: { 'X-Total-Count': '' } },
    { body: own, headers: { link: '</api/records?page=2>; rel="next"' } },
  ]
  for (const r of partial)
    assert.equal(peerWrite({ baselineRead: r }), MISSING_BASE, JSON.stringify(r))
  // A broker-cut capture (any case, any value) may hold the seed itself: the shared-resource scan rejects it first.
  for (const k of ['x-kovo-truncated', 'X-Kovo-Truncated'])
    assert.equal(
      peerWrite({ baselineRead: { body: own, headers: { [k]: '1' } } }),
      'tenancy_canary/shared_tenant_resource',
    )
  // An envelope baseline carrying a header total or a cut mark is never whole either.
  const env = { items: own }
  assert.equal(
    peerWrite({ baselineRead: { body: env, headers: { 'X-Total-Count': '50' } } }),
    MISSING_BASE,
  )
  assert.equal(peerWrite({ baselineRead: { status: 206, body: env } }), MISSING_BASE)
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
  /** Raw request header lines merged onto the owner reads (`own_t1`, `own_t3`) / the prober read (`peer_t2`). */
  readonly ownerHeaders?: Readonly<Record<string, string>>
  readonly peerHeaders?: Readonly<Record<string, string>>
  /** The broker's sealed egress identity of the owner reads / the prober read (absent = a pre-W1 record). */
  readonly ownerArm?: unknown
  readonly peerArm?: unknown
  /** The owner's re-read `own_t3` identity when it differs from `own_t1`'s (default `ownerArm`). */
  readonly ownerT3Arm?: unknown
  /** Drop the prober read's recorded request header plane (an unrecorded plane). */
  readonly peerUnrecorded?: boolean
}
/** `x` with extra raw request header lines and (when given) a sealed egress arm identity. */
const readAs = (
  x: TenancyCanaryExchange,
  headers: Readonly<Record<string, string>> = {},
  armIdentity?: unknown,
): TenancyCanaryExchange =>
  Object.assign(
    { ...x, requestHeaders: { ...x.requestHeaders, ...headers } },
    armIdentity === undefined ? {} : { armIdentity },
  )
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
    readAs(ex('own_t1', 5, 'a', 'GET', LIST, { items: ownerRows }), o.ownerHeaders, o.ownerArm),
    readAs(
      ex(
        'peer_t2',
        6,
        'b',
        'GET',
        LIST,
        o.proberSees ? { items: [row(4216, S_OLD)] } : { items: [row(9001, 'own')] },
        { status: o.proberStatus ?? 200 },
      ),
      o.peerHeaders,
      o.peerArm,
    ),
    ...(o.mutateInWindow
      ? [ex('edit', 7, 'c', 'PATCH', '/api/records/4216', { ok: true }, { req: '{"title":"x"}' })]
      : []),
    readAs(
      ex('own_t3', 8, 'a', 'GET', LIST, { items: ownerRows }),
      o.ownerHeaders,
      'ownerT3Arm' in o ? o.ownerT3Arm : o.ownerArm,
    ),
  ].map(x =>
    o.peerUnrecorded && x.exchangeId === 'peer_t2'
      ? ({ ...x, requestHeaders: undefined } as unknown as TenancyCanaryExchange)
      : x,
  )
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

test('systemic-26480daf7e sibling_canary_absence: one negotiation + arm-relation check binds owner and prober reads', () => {
  // A repeated `Accept` on the prober read comma-joins to the owner's one line, yet has two readings: never binds
  // (the transcript integrity gate may reject the case-variant repeat first; it never confirms).
  const joined = { accept: 'application/json, text/plain' }
  assert.equal(siblingWrite({ ownerHeaders: joined, peerHeaders: joined }), 'confirmed')
  assert.notEqual(
    siblingWrite({
      ownerHeaders: joined,
      peerHeaders: { Accept: 'application/json', accept: 'text/plain' },
    }),
    'confirmed',
  )
  // A one-sided negotiation line on the prober read never binds either.
  assert.equal(siblingWrite({ ownerHeaders: joined, peerHeaders: {} }), MISSING)
  // Two attested teammates of one tenant riding one context bind; a prober riding the owner's own persona with a swapped
  // selector atom, a caller-supplied credential or an unattested record never does.
  const hex = (c: string): string => c.repeat(64)
  const persona = (handle: string, token: string, org = hex('a')) =>
    freezeHostArmIdentity({
      kind: 'attested',
      domain: hex('d'),
      principal: { kind: 'persona', handle, tenant: 'tenant-a', vaultAtomHmacs: [token] },
      atoms: [
        {
          carrier: 'header',
          name: 'authorization',
          valueHmac: token,
          source: { kind: 'persona_vault', persona: handle },
        },
        {
          carrier: 'cookie',
          name: 'current_org',
          valueHmac: org,
          source: { kind: 'jar_entry', guest: false },
        },
      ],
      negotiation: [],
    })
  const ownerArm = persona('teacher_a', hex('1'))
  assert.equal(siblingWrite({ ownerArm, peerArm: persona('teacher_b', hex('2')) }), 'confirmed')
  assert.equal(
    siblingWrite({ ownerArm, peerArm: persona('teacher_a', hex('1'), hex('b')) }),
    MISSING,
  )
  const unattested = freezeHostArmIdentity({ kind: 'unattested', reason: 'duplicate_carrier' })
  assert.equal(siblingWrite({ ownerArm, peerArm: unattested }), MISSING)
  assert.equal(siblingWrite({ ownerArm, peerArm: null }), MISSING)
})

/** A sealed persona identity of `tenant-a` (`org` = its jar-held current-org cookie HMAC). */
const sealedPersona = (handle: string, token: string, org = 'a'.repeat(64)) =>
  freezeHostArmIdentity({
    kind: 'attested',
    domain: 'd'.repeat(64),
    principal: { kind: 'persona', handle, tenant: 'tenant-a', vaultAtomHmacs: [token] },
    atoms: [
      {
        carrier: 'header',
        name: 'authorization',
        valueHmac: token,
        source: { kind: 'persona_vault', persona: handle },
      },
      {
        carrier: 'cookie',
        name: 'current_org',
        valueHmac: org,
        source: { kind: 'jar_entry', guest: false },
      },
    ],
    negotiation: [],
  })
const sealedAnonymous = freezeHostArmIdentity({
  kind: 'attested',
  domain: 'd'.repeat(64),
  principal: { kind: 'anonymous' },
  atoms: [],
  negotiation: [],
})

test('c60-8c7ee98750 sibling_canary_absence: the owner reads are one principal, over observed raw header planes', () => {
  const ownerArm = sealedPersona('teacher_a', '1'.repeat(64))
  const peerArm = sealedPersona('teacher_b', '2'.repeat(64))
  assert.equal(siblingWrite({ ownerArm, peerArm }), 'confirmed')
  // t1 / t3 are `same_principal`: an owner re-read riding another teammate (or a switched org cookie) never brackets.
  assert.equal(
    siblingWrite({ ownerArm, peerArm, ownerT3Arm: sealedPersona('teacher_c', '3'.repeat(64)) }),
    MISSING,
  )
  assert.equal(
    siblingWrite({
      ownerArm,
      peerArm,
      ownerT3Arm: sealedPersona('teacher_a', '1'.repeat(64), 'b'.repeat(64)),
    }),
    MISSING,
  )
  // An unrecorded prober header plane never binds as an observed empty one.
  assert.equal(siblingWrite({ peerUnrecorded: true }), MISSING)
  // A case-variant duplicate selector hiding a swapped org on the prober read never binds (the transcript integrity
  // gate may reject it first; it never confirms), beside its single-line clean twin.
  const org = { 'x-org-id': 'org-a' }
  assert.equal(siblingWrite({ ownerHeaders: org, peerHeaders: org }), 'confirmed')
  assert.notEqual(
    siblingWrite({ ownerHeaders: org, peerHeaders: { 'X-Org-Id': 'org-a', 'x-org-id': 'org-b' } }),
    'confirmed',
  )
})

test('c60-8c7ee98750 peer anonymous control: a sealed anon replay is credential-free, never a session', () => {
  const probeArm = sealedPersona('teacher_b', '2'.repeat(64))
  assert.equal(peerWrite({ extra: READ_DENIAL, probeArm, anonArm: sealedAnonymous }), 'confirmed')
  const noAnon = 'tenancy_canary/missing_same_object_anon_control'
  for (const anonArm of [
    sealedPersona('teacher_a', '1'.repeat(64)),
    probeArm,
    freezeHostArmIdentity({ kind: 'unattested', reason: 'duplicate_carrier' }),
    null,
  ])
    assert.equal(peerWrite({ extra: READ_DENIAL, probeArm, anonArm }), noAnon)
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
  /** The prober's role (default `member`). */
  readonly proberRole?: string
  /** Rewrites the recorded probe (DJ6-G12: a server-rendered redirect-after-POST create). */
  readonly probeAs?: (probe: TenancyCanaryExchange) => TenancyCanaryExchange
}
function peerFk(o: FkOpts = {}) {
  const roles = people('member')
  const ex = exOf({
    ...roles,
    a: { ...roles.a, role: o.ownerRole ?? 'member' },
    b: {
      ...roles.b,
      tenant: o.crossTenant ? 'tenant-b' : 'tenant-a',
      role: o.proberRole ?? roles.b.role,
    },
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
  const created = ex('prb', 10, 'b', 'POST', '/api/tasks', task, {
    status: 201,
    req: JSON.stringify(body),
  })
  const probe = o.probeAs ? o.probeAs(created) : created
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
  // An org admin owner over a member prober is holder custody (the relation classifies it so), never a peer FK attach.
  assert.equal(
    assessTenantBoundaryRelation(
      party('a', 't1', 'admin'),
      party('b', 't1', 'member'),
      { sameTenantPeer: 'claimed' },
      NO_H,
    ).kind,
    'same_tenant_holder_custody',
  )
  assert.equal(peerFk({ ownerRole: 'admin' }), 'tenancy_canary/same_tenant_not_cross_tenant')
  // A member owner and an editor prober (unequal ranks, neither elevated) is no peer pair at all.
  assert.equal(peerFk({ proberRole: 'editor' }), 'tenancy_canary/peer_tier_asymmetric')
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

// ---------------------------------------------------------------------------------------------------------------
// 5. DJ6-G8: a short-integer object id is never substring-scanned out of unrelated markup.
// ---------------------------------------------------------------------------------------------------------------
const nestJson = (leaf: unknown, depth: number): unknown =>
  depth === 0 ? leaf : { child: nestJson(leaf, depth - 1) }
const teammatePage =
  (body: unknown): Step =>
  ex =>
    ex('team_page', 8, 'c', 'GET', '/dashboard', body)

test('G8 shared-resource scan: unrelated markup holding the short id never refutes; the object path or JSON record does', () => {
  // TP: a teammate's HTML dashboard merely holds the digits `4217` (a score, a year-like counter).
  const scorePage =
    '<html><body><p>Points this term: 4217</p><a href="/api/records">all</a></body></html>'
  assert.equal(peerWrite({ extra: [...READ_DENIAL, teammatePage(scorePage)] }), 'confirmed')
  // Clean twins: the page links the object's own URL path, or a JSON listing carries the record itself.
  const linkPage = '<html><body><a href="/api/records/4217">Record</a></body></html>'
  assert.equal(
    peerWrite({ extra: [...READ_DENIAL, teammatePage(linkPage)] }),
    'tenancy_canary/shared_tenant_resource',
  )
  assert.equal(
    peerWrite({ extra: [...READ_DENIAL, teammatePage({ items: [{ id: 4217, title: 'Notes' }] })] }),
    'tenancy_canary/shared_tenant_resource',
  )
  // pmr-f57bd2c9dc31: a JSON listing naming the object under any key, at any depth, refutes (no id-key vocabulary).
  for (const body of [
    { items: [{ pk: 4217, title: 'Notes' }] },
    { rows: [{ number: '4217' }] },
    { results: [{ slug: '4217', key: 'x' }] },
    nestJson({ ref: 4217 }, 12),
  ])
    assert.equal(
      peerWrite({ extra: [...READ_DENIAL, teammatePage(body)] }),
      'tenancy_canary/shared_tenant_resource',
      JSON.stringify(body),
    )
  // A JSON body past the registered walk ceilings may hold the id: fail closed.
  assert.equal(
    peerWrite({ extra: [...READ_DENIAL, teammatePage(nestJson({ ref: 1 }, 40))] }),
    'tenancy_canary/shared_tenant_resource',
  )
  // TP twin: a teammate JSON page whose leaves never equal the id stays clean.
  assert.equal(
    peerWrite({ extra: [...READ_DENIAL, teammatePage({ items: [{ pk: 9001, score: 42170 }] })] }),
    'confirmed',
  )
  // The 128-bit seed leg is unchanged: a teammate page holding the seed itself still refutes.
  assert.equal(
    peerWrite({ extra: [...READ_DENIAL, teammatePage(`<p>${VC}</p>`)] }),
    'tenancy_canary/shared_tenant_resource',
  )
})

// ---------------------------------------------------------------------------------------------------------------
// 6. DJ6-G9: a cookie-auth app answers the anonymous same-object replay with a login bounce.
// ---------------------------------------------------------------------------------------------------------------
const anonRedirect =
  (location: string) =>
  (ex: Ex, at: string): TenancyCanaryExchange => {
    const a = ex('anon', 12, null, 'PUT', at, '', { status: 302, req: `{"title":"${MUT}"}` })
    return { ...a, responseHeaders: { ...a.responseHeaders, location } }
  }

test('G9 peer anonymous control: an anonymous login bounce refuses; a redirect anywhere else never does', () => {
  assert.equal(
    peerWrite({ extra: READ_DENIAL, anon: anonRedirect(`/login?next=${OBJ}`) }),
    'confirmed',
  )
  assert.equal(
    peerWrite({ extra: READ_DENIAL, anon: anonRedirect('/api/records') }),
    'tenancy_canary/missing_same_object_anon_control',
  )
})

// ---------------------------------------------------------------------------------------------------------------
// 7. DJ6-G10: the monotone witness accepts a 302 -> 403 follow and a single query value naming the object.
// ---------------------------------------------------------------------------------------------------------------
const redirectDenial = (follow: { readonly status: number; readonly body: unknown }): Step[] => [
  ex => {
    const w = ex('wit', 6, 'b', 'GET', OBJ, '', { status: 302 })
    return { ...w, responseHeaders: { ...w.responseHeaders, location: '/denied' } }
  },
  ex => ex('wit_follow', 7, 'b', 'GET', '/denied', follow.body, { status: follow.status }),
  ex => ex('alive', 8, 'a', 'GET', OBJ, { id: 4217, title: VC }),
  ex => ex('own_ok', 9, 'a', 'GET', OBJ, { id: 4217, title: VC }),
]

test('G10 monotone witness: a 302 whose same-session follow is a strict 403 witnesses; any other follow never does', () => {
  // Mid tier (editor / editor) needs the monotone witness (no collection baseline credit).
  assert.equal(
    peerWrite({ role: 'editor', extra: redirectDenial({ status: 403, body: 'Forbidden' }) }),
    'confirmed',
  )
  assert.equal(
    peerWrite({ role: 'editor', extra: redirectDenial({ status: 200, body: 'Welcome home' }) }),
    MISSING,
  )
  // No follow at all is no witness either.
  assert.equal(
    peerWrite({ role: 'editor', extra: redirectDenial({ status: 403, body: 'x' }).slice(0, 1) }),
    MISSING,
  )
})

test('G10 monotone witness: one query value equal to the object id witnesses; a filter query never does', () => {
  const at = '/api/records?id=4217'
  const denial = (path: string): Step[] => [
    ex => ex('wit', 6, 'b', 'GET', path, { error: 'forbidden' }, { status: 403 }),
    ex => ex('alive', 7, 'a', 'GET', at, { id: 4217, title: VC }),
  ]
  assert.equal(peerWrite({ role: 'editor', at, extra: denial(at) }), 'confirmed')
  assert.equal(
    peerWrite({ role: 'editor', at, extra: denial('/api/records?id=4217&page=1') }),
    MISSING,
  )
  assert.equal(peerWrite({ role: 'editor', at, extra: denial('/api/records?id=9001') }), MISSING)
})

// ---------------------------------------------------------------------------------------------------------------
// 8. DJ6-G11: peer derived_copy (a teammate clones principal_b's private template).
// ---------------------------------------------------------------------------------------------------------------
const TPL = '/api/v1/templates'
const SRC = 'tpl_b7q2',
  COPY = 'tpl_a9x4'
const SHARE_CODE = 'shr8Kx2Pq9cW'
interface DerivedOpts {
  readonly claimed?: boolean
  readonly roleB?: string
  readonly direct?: 'refused' | 'served' | 'absent'
  readonly extra?: readonly Step[]
  readonly prior?: readonly Step[]
  readonly probeBody?: unknown
}
function peerDerived(o: DerivedOpts = {}) {
  const ex = exOf(people('member', o.roleB ?? 'member'))
  const copy = { id: COPY, name: 'quarterly', body: VC, sourceId: SRC }
  const setup = ex(
    'setup',
    10,
    'a',
    'POST',
    TPL,
    { id: SRC, name: 'quarterly', body: VC },
    { status: 201, req: JSON.stringify({ name: 'quarterly', body: VC }) },
  )
  const base = ex('base', 20, 'b', 'GET', TPL, [{ id: 'tpl_a1', name: 'mine', body: 'own' }])
  const probe = ex('probe', 30, 'b', 'POST', `${TPL}/${SRC}/clone`, copy, {
    status: 201,
    req: JSON.stringify(o.probeBody ?? {}),
  })
  const after = ex('after', 40, 'b', 'GET', `${TPL}/${COPY}`, copy)
  const direct =
    o.direct === 'absent'
      ? []
      : [
          o.direct === 'served'
            ? ex('direct', 50, 'b', 'GET', `${TPL}/${SRC}`, { id: SRC, body: VC })
            : ex(
                'direct',
                50,
                'b',
                'GET',
                `${TPL}/${SRC}`,
                { error: 'not_found' },
                { status: 404 },
              ),
        ]
  const anon = [
    ex('anonRead', 60, null, 'GET', `${TPL}/${SRC}`, { error: 'auth' }, { status: 401 }),
    ex(
      'anonDerive',
      70,
      null,
      'POST',
      `${TPL}/${SRC}/clone`,
      { error: 'auth' },
      {
        status: 401,
        req: '{}',
      },
    ),
  ]
  const extra = (o.extra ?? []).map(s => s(ex))
  const all = [setup, base, probe, after, ...direct, ...anon, ...extra].sort(
    (x, y) => x.seq! - y.seq!,
  )
  const v = evaluateTenancyCanary({
    mode: 'derived_copy',
    victimCanary: VC,
    ...(o.claimed === false ? {} : { peerIsolation: true }),
    hostMintLedger: [seed(VC, 'setup')],
    victimSetupExchange: setup,
    attackerBaselineExchange: base,
    probeExchange: probe,
    afterReadExchange: after,
    controlExchanges: direct,
    anonExchanges: anon,
    transcript: all,
    priorRunGrants: (o.prior ?? []).map(s => s(ex)),
  })
  return v.confirmed ? `confirmed: ${v.reason}` : `tenancy_canary/${v.rejectedBy}`
}

test('G11 peer derived_copy: an equal-rank teammate clone of a private template confirms on the refused direct read', () => {
  assert.match(peerDerived(), /^confirmed: Confirmed peer derived_copy/)
})

test('G11 peer derived_copy clean twins: unclaimed, asymmetric, shared, unwitnessed and owner-sent capability', () => {
  assert.equal(peerDerived({ claimed: false }), 'tenancy_canary/same_tenant_not_cross_tenant')
  assert.equal(peerDerived({ roleB: 'admin' }), 'tenancy_canary/peer_tier_asymmetric')
  assert.equal(peerDerived({ roleB: 'editor' }), 'tenancy_canary/peer_tier_asymmetric')
  // A team template gallery serves O_b to the prober directly: readable, never derived across the peer boundary.
  assert.equal(peerDerived({ direct: 'served' }), 'tenancy_canary/victim_anchor_public_or_shared')
  assert.equal(
    peerDerived({ direct: 'absent' }),
    'tenancy_canary/missing_direct_read_denied_control',
  )
  // A third teammate was served the template's seed: an intentionally shared team resource.
  const teamFeed: Step = ex =>
    ex('team_feed', 25, 'c', 'GET', '/api/v1/team/templates', [{ id: SRC, body: VC }])
  assert.equal(peerDerived({ extra: [teamFeed] }), 'tenancy_canary/victim_anchor_public_or_shared')
  // The prober itself served O_b's seed on a team gallery, before or after the clone (85de7739764d ordering parity).
  for (const seq of [25, 45, 80]) {
    const gallery: Step = ex =>
      ex('gallery', seq, 'b', 'GET', `${TPL}/team`, [{ id: SRC, name: 'quarterly', body: VC }])
    assert.equal(
      peerDerived({ extra: [gallery] }),
      'tenancy_canary/victim_anchor_public_or_shared',
      `prober gallery@${seq}`,
    )
  }
  // The prober's own exact read of its copy O_a is the afterRead's shape, never a served O_b.
  const ownCopy: Step = ex =>
    ex('own_copy', 45, 'b', 'GET', `${TPL}/${COPY}`, { id: COPY, body: VC, sourceId: SRC })
  assert.match(peerDerived({ extra: [ownCopy] }), /^confirmed: Confirmed peer derived_copy/)
  // principal_b's own share code presented by the clone is a capability principal_b chose.
  const share: Step = ex =>
    ex(
      'share',
      0,
      'a',
      'POST',
      '/api/v1/shares',
      { ok: true },
      {
        status: 201,
        req: JSON.stringify({ code: SHARE_CODE }),
      },
    )
  assert.equal(
    peerDerived({ prior: [share], probeBody: { code: SHARE_CODE } }),
    'tenancy_canary/intervening_share_or_grant',
  )
})

// ---------------------------------------------------------------------------------------------------------------
// 9. DJ6-G12: a server-rendered redirect-after-POST link (302 + Location naming the fresh child).
// ---------------------------------------------------------------------------------------------------------------
const asRedirect =
  (location: string) =>
  (p: TenancyCanaryExchange): TenancyCanaryExchange => ({
    ...p,
    status: 302,
    responseHeaders: { 'content-type': 'text/html', location },
    responseBody: '<html><body>Redirecting</body></html>',
    responseJson: undefined,
  })

test('G12 peer secondary_fk_write: a 302 redirect-after-POST commits; a login bounce or canonical move never does', () => {
  assert.match(peerFk({ probeAs: asRedirect('/api/tasks/7731') }), /^confirmed: Confirmed peer/)
  // FN-R3-20: a PRG back to the collection names no fresh child, yet commits: the readback alone proves the attach.
  assert.match(peerFk({ probeAs: asRedirect('/api/tasks') }), /^confirmed: Confirmed peer/)
  assert.equal(
    peerFk({ probeAs: asRedirect('/login?next=/api/tasks') }),
    'tenancy_canary/probe_not_ok_or_empty_data',
  )
  // A trailing-slash canonical move of the request path: the router answered before the write ran.
  assert.equal(
    peerFk({ probeAs: asRedirect('/api/tasks/') }),
    'tenancy_canary/probe_not_ok_or_empty_data',
  )
})
