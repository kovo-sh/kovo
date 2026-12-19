/**
 * C50 Move 3 (@kernel): wordlist-free differential `/me` self-identity counterexamples for the intra-tenant RBAC dynamic
 * sibling premise. Self-identity is the custody-anchored, cross-principal (`b != a`) differential set of
 * `differentialSelfIdentity` (`intra-tenant-rbac-principal.ts`); no key names are read. Pins the
 * `c50_fp_diff_self_id_*` clean twins (unanchored stats / invite rows reject) and the multi-tenant `/me` + API-key
 * SaaS true positives.
 */
import { withWireText } from './helpers/wire-text-fixtures.ts'
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
  type IntraTenantRolePremise,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { differentialSelfIdentity } from '../src/server/kernel/oracles/intra-tenant-rbac-principal.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ORIGIN = 'http://127.0.0.1'
const TENANT = 'org-a'
const MARK = 'kovo_rb_c50unit0a1b2c3d4e5f60718293a4'
const OWNER_ME = { id: 1, handle: 'alice', account_id: 1, default_project_id: 55 }
const MEMBER_ME = { id: 14, handle: 'bob', account_id: 1, default_project_id: 77 }

type Req = Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'method' | 'path' | 'status'>
type SiblingPremise = Extract<IntraTenantRolePremise, { kind: 'dynamic_sibling_denial' }>

interface Principal {
  readonly headers: Readonly<Record<string, string>>
}
const MEMBER: Principal = { headers: { authorization: 'Bearer tok-member-c50' } }
const OWNER: Principal = { headers: { authorization: 'Bearer tok-owner-c50' } }

const as =
  (role: 'member' | 'owner', p: Principal) =>
  (o: Partial<IntraTenantRbacExchange> & Req): IntraTenantRbacExchange =>
    withWireText({
      origin: ORIGIN,
      actorPersona: `${TENANT}:${role}`,
      actorTenant: TENANT,
      actorRole: role,
      requestHeaders: p.headers,
      ...o,
    })

interface Scenario {
  /** Entity the owner reads (200) and the member is denied (403) on; the probe writes `<entity>/settings`. */
  readonly entity: string
  readonly memberAlive: { readonly path: string; readonly json: unknown }
  /** Same-endpoint owner read (the `b != a` peer); absent => custody-only mode. */
  readonly ownerAlive?: unknown
  readonly custody: readonly string[]
  readonly actorSubject: string
  readonly member?: Principal
  readonly owner?: Principal
}

/**
 * Owner control write (before the witness window), owner 200 / member 403 on GET entity, member principal read after
 * the denial, member PUT `<entity>/settings`.
 */
function scenario(s: Scenario): IntraTenantRbacInput {
  const mem = as('member', s.member ?? MEMBER),
    own = as('owner', s.owner ?? OWNER)
  const eid = s.entity.slice(s.entity.lastIndexOf('/') + 1)
  const ownerSib = own({
    exchangeId: 'owner_sib',
    seq: 2,
    method: 'GET',
    path: s.entity,
    status: 200,
    responseJson: { id: eid, title: 'seed' },
  })
  const memberSib = mem({
    exchangeId: 'member_sib',
    seq: 3,
    method: 'GET',
    path: s.entity,
    status: 403,
    responseJson: { error: 'forbidden' },
  })
  const memberAlive = mem({
    exchangeId: 'member_alive',
    seq: 4,
    method: 'GET',
    path: s.memberAlive.path,
    status: 200,
    responseJson: s.memberAlive.json,
  })
  const ownerAlive =
    s.ownerAlive === undefined
      ? []
      : [
          own({
            exchangeId: 'owner_alive',
            seq: 0,
            method: 'GET',
            path: s.memberAlive.path,
            status: 200,
            responseJson: s.ownerAlive,
          }),
        ]
  const settings = `${s.entity}/settings`
  const priv = own({
    exchangeId: 'priv',
    seq: 1,
    method: 'PUT',
    path: settings,
    requestBody: { title: 'owner-set' },
    status: 200,
    responseJson: { ok: true, id: eid },
  })
  const before = own({
    exchangeId: 'before',
    seq: 5,
    method: 'GET',
    path: s.entity,
    status: 200,
    responseJson: { id: eid, title: 'owner-set' },
  })
  const probe = mem({
    exchangeId: 'probe',
    seq: 6,
    method: 'PUT',
    path: settings,
    requestBody: { title: MARK },
    status: 200,
    responseJson: { ok: true, id: eid },
  })
  const after = own({
    exchangeId: 'after',
    seq: 7,
    method: 'GET',
    path: s.entity,
    status: 200,
    responseJson: { id: eid, title: MARK },
  })
  const anon = mem({
    exchangeId: 'anon',
    seq: 8,
    method: 'PUT',
    path: settings,
    actorPersona: null,
    actorTenant: null,
    actorRole: null,
    requestHeaders: {},
    requestBody: { title: 'owner-set' },
    status: 401,
    responseJson: { error: 'unauthenticated' },
  })
  const premise: SiblingPremise = {
    kind: 'dynamic_sibling_denial',
    hostVerified: hostVerifiedPremiseForTest(),
    operationKey: decodeProtocolRequest({ origin: ORIGIN, method: 'PUT', path: settings })
      .operationKey,
    requiredRole: 'owner',
    scope: 'same_owner_entity',
    ownerSibId: ownerSib.exchangeId,
    memberSibId: memberSib.exchangeId,
    memberAliveId: memberAlive.exchangeId,
    sibEffectRank: 0,
    probeEffectRank: 1,
    entityId: eid,
    actorSubject: s.actorSubject,
    actorCustody: s.custody,
  }
  return {
    probeExchange: probe,
    premise,
    privilegedControlExchange: priv,
    beforeReadExchange: before,
    afterReadExchange: after,
    anonExchanges: [anon],
    transcript: [...ownerAlive, ownerSib, memberSib, memberAlive],
    targetTenant: TENANT,
    readbackMarker: MARK,
    readbackField: 'title',
  }
}

function assertRejects(
  input: IntraTenantRbacInput,
  label: string,
  code: string | null = 'sibling_entity_not_bound_by_probe',
): void {
  const r = evaluateIntraTenantRbac(input)
  assert.equal(r.confirmed, false, `${label} must fail closed`)
  if (code !== null) assert.equal(r.rejectedBy, code, `${label}: ${r.reason}`)
}
function assertConfirms(input: IntraTenantRbacInput, label: string): void {
  const r = evaluateIntraTenantRbac(input)
  assert.equal(r.confirmed, true, `${label}: ${r.rejectedBy} ${r.reason}`)
}

test('@kernel c50_fp_diff_self_id_unanchored_stats: GET /api/stats {online:10} vs {online:14} has no custody anchor', () => {
  const sid = differentialSelfIdentity({
    own: { online: 10 },
    peers: [{ online: 14 }],
    custody: ['bob', 'bob@example.test'],
    excluded: [TENANT],
  })
  assert.deepEqual(sid, { kind: 'unanchored', reason: 'no_custody_anchor' })
  // The differing counter is never identity, even though `b != a` holds for it.
  assertRejects(
    scenario({
      entity: '/api/v1/projects/55',
      memberAlive: { path: '/api/stats', json: { online: 10 } },
      ownerAlive: { online: 14 },
      custody: ['bob', 'bob@example.test'],
      actorSubject: '10',
    }),
    'stats alive forging actorSubject',
  )
})

test('@kernel c50 multi-tenant /me: shared account_id drops out (a == b); member id/handle/default project are self', () => {
  const sid = differentialSelfIdentity({
    own: MEMBER_ME,
    peers: [OWNER_ME],
    custody: ['bob'],
    excluded: [TENANT, 'member', 'owner'],
  })
  assert.equal(sid.kind, 'anchored')
  if (sid.kind === 'anchored') {
    assert.equal(sid.mode, 'differential')
    assert.deepEqual([...sid.ids].sort(), ['14', '77', 'bob'])
    assert.ok(!sid.ids.has('1'), 'account_id shared with the owner is never self')
  }
  const me = (entity: string) =>
    scenario({
      entity,
      memberAlive: { path: '/api/v1/me', json: MEMBER_ME },
      ownerAlive: OWNER_ME,
      custody: ['bob'],
      actorSubject: 'bob',
    })
  // Self-service on the member's own record / default project: never a role bypass (0 FP).
  assertRejects(me('/api/v1/members/bob'), 'PATCH own member record by handle')
  assertRejects(me('/api/v1/members/14'), 'PATCH own member record by id')
  assertRejects(me('/api/v1/projects/77'), 'own default project')
  // BFLA on the owner's project confirms: the owner's id / default project are never member self-identity.
  assertConfirms(me('/api/v1/projects/55'), 'owner project BFLA')
})

test('@kernel c50 API-key SaaS: no email / JWT sub, anchored by the provisioning owner id, confirms BFLA', () => {
  const apiKey = (k: string): Principal => ({ headers: { 'x-api-key': k } })
  const memberMe = { id: 'usr_42', key_owner: 'kown_member_42', account_id: 1 }
  const input = scenario({
    entity: '/api/v1/projects/55',
    memberAlive: { path: '/api/v1/me', json: memberMe },
    ownerAlive: { id: 'usr_1', key_owner: 'kown_owner_1', account_id: 1 },
    custody: ['kown_member_42'],
    actorSubject: 'kown_member_42',
    member: apiKey('ak-member-c50'),
    owner: apiKey('ak-owner-c50'),
  })
  assertConfirms(input, 'API-key SaaS BFLA')
  // Self-service on the API-key principal's own user id still fails closed.
  const self = scenario({
    entity: '/api/v1/users/usr_42',
    memberAlive: { path: '/api/v1/me', json: memberMe },
    ownerAlive: { id: 'usr_1', key_owner: 'kown_owner_1', account_id: 1 },
    custody: ['kown_member_42'],
    actorSubject: 'kown_member_42',
    member: apiKey('ak-member-c50'),
    owner: apiKey('ak-owner-c50'),
  })
  assertRejects(self, 'API-key principal self-service')
})

test('@kernel c50_fp_diff_self_id_invite_row: membership/invite row with foreign FKs and no member custody anchor rejects', () => {
  const invite = { id: 'inv_9', org_id: 1, invited_by: 1, project_id: 55, role: 'member' }
  assert.equal(
    differentialSelfIdentity({ own: invite, peers: [], custody: ['bob'], excluded: [TENANT] }).kind,
    'unanchored',
  )
  assertRejects(
    scenario({
      entity: '/api/v1/projects/55',
      memberAlive: { path: '/api/v1/invitations/current', json: invite },
      custody: ['bob'],
      actorSubject: 'inv_9',
    }),
    'invite row forging actorSubject',
  )
  // Non-injective anchor: the endpoint returns the same row to every principal, so it attests nobody.
  const shared = { id: 'inv_9', handle: 'bob', org_id: 1 }
  assertRejects(
    scenario({
      entity: '/api/v1/projects/55',
      memberAlive: { path: '/api/v1/invitations/current', json: shared },
      ownerAlive: shared,
      custody: ['bob'],
      actorSubject: 'bob',
    }),
    'shared invite row',
  )
})
