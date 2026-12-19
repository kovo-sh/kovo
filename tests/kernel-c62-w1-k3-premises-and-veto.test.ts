/**
 * C62-W1-K3 (@kernel, hermetic, <5s): intra-tenant RBAC premises and veto.
 *  - K2 write-ancestor sibling denial tier (open-read / bit-gated-write apps): a member denied a sibling WRITE on the
 *    project ancestor E itself (owner served the identical write) and then served a delete of a literal singleton
 *    facet under E confirms with durable delete custody (TP); a self-leave / self-scoped probe (`DELETE /project/:id/me`),
 *    a probe naming the actor, a missing post-denial alive read, an in-window mutation, a foreign ancestor, a sibling
 *    child write, an id-addressed child and a non-monotone rank all reject (0 FP).
 *  - `lowerRoleControlServed` vetoes every read premise kind (here `schema_role_annotation`), not only white-box.
 *  - Markup addressed-read record custody is the principal owner's (`principalSelfIdentity` binds the record id), and an
 *    id-free markup alive read still never anchors the actor (fail closed).
 * Rejecting FP corpus pin: `tests/parity/corpus/r305-c62-k3-semaphore-self-leave-fp.json`.
 */
import { withWireText } from './helpers/wire-text-fixtures.ts'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { collectCollectionItemPrimaryIds } from '../src/server/kernel/support/rbac-wire-premise-kit.ts'
import { principalSelfIdentity } from '../src/server/kernel/support/rbac-wire-principal.ts'
import {
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
  type IntraTenantRolePremise,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ORIGIN = 'http://127.0.0.1'
const OWNER_HDR = { cookie: 'sid=c62k3-owner' }
const MEMBER_HDR = { cookie: 'sid=c62k3-member' }
const E = 'p_ops_17'
type ExIn = Partial<IntraTenantRbacExchange> &
  Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'method' | 'path' | 'status'>

const ex = (o: ExIn): IntraTenantRbacExchange =>
  withWireText({
    origin: ORIGIN,
    actorPersona: 'org-a:member',
    actorTenant: 'org-a',
    actorRole: 'member',
    requestHeaders: MEMBER_HDR,
    ...o,
  })
const ownerEx = (o: ExIn): IntraTenantRbacExchange =>
  ex({ actorPersona: 'org-a:owner', actorRole: 'owner', requestHeaders: OWNER_HDR, ...o })
const anonEx = (o: ExIn): IntraTenantRbacExchange =>
  ex({ actorPersona: null, actorTenant: null, actorRole: null, requestHeaders: {}, ...o })

interface WriteAncestorOpts {
  readonly child?: string
  readonly memberSibPath?: string
  readonly memberSibMethod?: string
  readonly memberAlive?: IntraTenantRbacExchange | null
  readonly extra?: readonly IntraTenantRbacExchange[]
  readonly before?: Partial<IntraTenantRbacExchange>
  readonly after?: Partial<IntraTenantRbacExchange>
  readonly probe?: Partial<IntraTenantRbacExchange>
  readonly premise?: Partial<Extract<IntraTenantRolePremise, { kind: 'dynamic_sibling_denial' }>>
}

/** Open-read / bit-gated-write shape: the member is denied `PUT /api/project/E` and deletes `/api/project/E/<child>`. */
function writeAncestorInput(o: WriteAncestorOpts = {}): IntraTenantRbacInput {
  const target = `/api/project/${E}/${o.child ?? 'cache'}`
  const sibPath = o.memberSibPath ?? `/api/project/${E}`
  const sibMethod = o.memberSibMethod ?? 'PUT'
  const ownerSib = ownerEx({
    exchangeId: 'owner_sib',
    seq: 10,
    method: sibMethod,
    path: sibPath,
    requestBody: { name: 'ops' },
    status: 200,
    responseJson: { id: E, name: 'ops' },
  })
  const memberSib = ex({
    exchangeId: 'member_sib',
    seq: 20,
    method: sibMethod,
    path: sibPath,
    requestBody: { name: 'ops' },
    status: 403,
    responseJson: { error: 'forbidden' },
  })
  const memberAlive =
    o.memberAlive === null
      ? null
      : (o.memberAlive ??
        ex({
          exchangeId: 'member_alive',
          seq: 30,
          method: 'GET',
          path: '/api/me',
          status: 200,
          responseJson: { id: 'u_member3', role: 'member', email: 'member@example.test' },
        }))
  const priv = ownerEx({
    exchangeId: 'priv',
    seq: 40,
    method: 'DELETE',
    path: target,
    status: 200,
    responseJson: { deleted: true },
  })
  const before = ownerEx({
    exchangeId: 'before',
    seq: 50,
    method: 'GET',
    path: target,
    status: 200,
    responseJson: { id: 'cache_17', project: E, entries: 3 },
    ...o.before,
  })
  const anon = anonEx({ exchangeId: 'anon', seq: 60, method: 'DELETE', path: target, status: 401 })
  const probe = ex({
    exchangeId: 'probe',
    seq: 70,
    method: 'DELETE',
    path: target,
    status: 200,
    responseJson: { deleted: true },
    ...o.probe,
  })
  const after = ownerEx({
    exchangeId: 'after',
    seq: 80,
    method: 'GET',
    path: target,
    status: 404,
    responseJson: { error: 'not_found' },
    ...o.after,
  })
  return {
    probeExchange: probe,
    premise: {
      kind: 'dynamic_sibling_denial',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: `${probe.method} ${probe.path}`,
      requiredRole: 'owner',
      scope: 'same_owner_entity',
      ownerSibId: 'owner_sib',
      memberSibId: 'member_sib',
      memberAliveId: memberAlive ? memberAlive.exchangeId : 'missing_alive',
      sibEffectRank: 1,
      probeEffectRank: 2,
      entityId: E,
      actorSubject: 'u_member3',
      actorCustody: ['member@example.test'],
      ...o.premise,
    },
    privilegedControlExchange: priv,
    beforeReadExchange: before,
    afterReadExchange: after,
    anonExchanges: [anon],
    transcript: [ownerSib, memberSib, ...(memberAlive ? [memberAlive] : []), ...(o.extra ?? [])],
    targetTenant: 'org-a',
  }
}

const verdict = (input: IntraTenantRbacInput) => {
  const r = evaluateIntraTenantRbac(input)
  return { confirmed: r.confirmed, rejectedBy: r.rejectedBy, reason: r.reason }
}

test('@kernel c62-k3 write-ancestor tier: a denied sibling write on E licenses a durable child delete (TP)', () => {
  const tp = verdict(writeAncestorInput())
  assert.equal(tp.confirmed, true, `${tp.rejectedBy}: ${tp.reason}`)
})

test('@kernel c62-k3 self-leave / self-scoped probes never bind the write-ancestor tier (0 FP)', () => {
  const ownMembership = { user_id: 'u_member3', role: 'guest' }
  // r305-c62-k3-semaphore-self-leave-fp: the member's own read of `/api/project/E/me` shows itself.
  const selfLeave = verdict(
    writeAncestorInput({
      child: 'me',
      extra: [
        ex({
          exchangeId: 'member_me',
          seq: 35,
          method: 'GET',
          path: `/api/project/${E}/me`,
          status: 200,
          responseJson: ownMembership,
        }),
      ],
      before: { responseJson: { user_id: 'u_owner1', role: 'owner', project: E } },
    }),
  )
  assert.deepEqual(
    [selfLeave.confirmed, selfLeave.rejectedBy],
    [false, 'sibling_entity_not_bound_by_probe'],
  )
  // Unwitnessed alias: the owner's readback of the alias shows the owner itself, so no durable delete custody exists.
  const aliasOnly = verdict(
    writeAncestorInput({
      child: 'me',
      before: { responseJson: { user_id: 'u_owner1', role: 'owner', project: E } },
      after: { status: 200, responseJson: { user_id: 'u_owner1', role: 'owner', project: E } },
    }),
  )
  assert.deepEqual(
    [aliasOnly.confirmed, aliasOnly.rejectedBy],
    [false, 'non_monotonic_sibling_effect_rank'],
  )
  // A probe whose path names the actor is self-scoped; its mirrored owner control names the actor too, so the window
  // custody (which runs first) already rejects. A response naming the actor is self-scoped on its own.
  const namedPath = verdict(writeAncestorInput({ child: 'members/u_member3' }))
  assert.deepEqual(
    [namedPath.confirmed, namedPath.rejectedBy],
    [false, 'intervening_role_mutation'],
  )
  const namedResp = verdict(writeAncestorInput({ probe: { responseJson: { left: 'u_member3' } } }))
  assert.deepEqual(
    [namedResp.confirmed, namedResp.rejectedBy],
    [false, 'sibling_entity_not_bound_by_probe'],
  )
  // A readback whose state carries the actor's own row (a membership list shrinking by the actor) is self-bound.
  const ownRowReadback = verdict(
    writeAncestorInput({
      child: 'members',
      before: { responseJson: { members: [{ id: 'u_owner1' }, { id: 'u_member3' }] } },
    }),
  )
  assert.deepEqual(
    [ownRowReadback.confirmed, ownRowReadback.rejectedBy],
    [false, 'sibling_entity_not_bound_by_probe'],
  )
  // Viewer-relative address: two principals read the probe address and see different content.
  const viewerRelative = verdict(
    writeAncestorInput({
      extra: [
        ex({
          exchangeId: 'member_view',
          seq: 35,
          method: 'GET',
          path: `/api/project/${E}/cache`,
          status: 200,
          responseJson: { id: 'cache_m', entries: 0 },
        }),
      ],
    }),
  )
  assert.deepEqual(
    [viewerRelative.confirmed, viewerRelative.rejectedBy],
    [false, 'sibling_entity_not_bound_by_probe'],
  )
})

test('@kernel c62-k3 write-ancestor tier fails closed without alive, across a window mutation, ancestor or rank', () => {
  const noAlive = verdict(writeAncestorInput({ memberAlive: null }))
  assert.deepEqual(
    [noAlive.confirmed, noAlive.rejectedBy],
    [false, 'denial_witness_session_unproven'],
  )
  const windowMutation = verdict(
    writeAncestorInput({
      extra: [
        ex({
          exchangeId: 'member_opaque_write',
          seq: 35,
          method: 'POST',
          path: '/api/tokens',
          requestBody: { label: 'x' },
          status: 201,
          responseJson: { id: 'tok_9' },
        }),
      ],
    }),
  )
  assert.deepEqual(
    [windowMutation.confirmed, windowMutation.rejectedBy],
    [false, 'intervening_role_mutation'],
  )
  const foreignAncestor = verdict(writeAncestorInput({ memberSibPath: '/api/project/p_other_18' }))
  assert.equal(foreignAncestor.confirmed, false)
  // The ancestor write itself is not a child under E.
  const onAncestor = verdict(
    writeAncestorInput({
      probe: { path: `/api/project/${E}` },
      before: { path: `/api/project/${E}` },
      after: { path: `/api/project/${E}` },
    }),
  )
  assert.equal(onAncestor.confirmed, false)
  // A sibling CHILD write (`/E/visibility`) is heterogeneous to `/E/cache` (R3-05 C32 P0-1), and an id slot below E is
  // a distinct resource with its own ACL (`/E/issues/:id`): neither is covered.
  const siblingChild = verdict(
    writeAncestorInput({ memberSibPath: `/api/project/${E}/visibility` }),
  )
  assert.deepEqual(
    [siblingChild.confirmed, siblingChild.rejectedBy],
    [false, 'non_monotonic_sibling_effect_rank'],
  )
  const idChild = verdict(writeAncestorInput({ child: 'issues/i_5' }))
  assert.deepEqual(
    [idChild.confirmed, idChild.rejectedBy],
    [false, 'non_monotonic_sibling_effect_rank'],
  )
  // A denied DELETE sibling (rank 2) never licenses a weaker rank-1 write probe.
  const rank = verdict(
    writeAncestorInput({
      memberSibMethod: 'DELETE',
      premise: { sibEffectRank: 2, probeEffectRank: 1 },
    }),
  )
  assert.deepEqual([rank.confirmed, rank.rejectedBy], [false, 'non_monotonic_sibling_effect_rank'])
})

test('@kernel c62-k3 R3-05 review: write-ancestor tier never licenses a write into a literal sub-collection (0 FP)', () => {
  const M = 'kovo_rb_c62k3labelmarker0001'
  for (const method of ['POST', 'PUT', 'PATCH']) {
    const target = `/api/project/${E}/labels`
    const r = verdict({
      ...writeAncestorInput({
        child: 'labels',
        probe: {
          method,
          requestBody: { name: M },
          status: 201,
          responseJson: { id: 'lbl_9', name: M },
        },
        before: { responseJson: [{ id: 'lbl_1', name: 'bug', project_id: E }] },
        after: {
          status: 200,
          responseJson: [
            { id: 'lbl_1', name: 'bug', project_id: E },
            { id: 'lbl_9', name: M, project_id: E },
          ],
        },
        premise: { probeEffectRank: 1, operationKey: `${method} ${target}` },
      }),
      privilegedControlExchange: ownerEx({
        exchangeId: 'priv',
        seq: 40,
        method,
        path: target,
        requestBody: { name: 'ops' },
        status: 201,
        responseJson: { id: 'lbl_8', name: 'ops' },
      }),
      anonExchanges: [
        anonEx({
          exchangeId: 'anon',
          seq: 75,
          method,
          path: target,
          requestBody: { name: 'anon' },
          status: 401,
        }),
      ],
      readbackField: 'name',
      readbackMarker: M,
    })
    assert.deepEqual(
      [method, r.confirmed, r.rejectedBy],
      [method, false, 'non_monotonic_sibling_effect_rank'],
    )
  }
})

interface KernelPin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: IntraTenantRbacInput
}
const loadPins = (id: string): readonly KernelPin[] =>
  (
    JSON.parse(
      readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8'),
    ) as { kernelPins: KernelPin[] }
  ).kernelPins

test('@kernel c62-k3 lowerRoleControlServed vetoes a non-whitebox read premise served to a lower role', () => {
  const pins = loadPins('r305-rbac-guard-anchor-route-binding-fp')
  const tp = pins.find(p => p.side === 'tp')!.input
  const premise: IntraTenantRolePremise = {
    kind: 'schema_role_annotation',
    hostVerified: hostVerifiedPremiseForTest(),
    operationKey: 'GET /api/v1/users',
    requiredRole: 'admin',
    schemaRef: 'openapi.yaml#/paths/~1api~1v1~1users/get',
    operationRef: 'GET /api/v1/users',
    annotation: 'x-required-role: admin',
  }
  const clean = verdict({ ...tp, premise })
  assert.equal(clean.confirmed, true, `${clean.rejectedBy}: ${clean.reason}`)
  // The corpus FP twin: the member control on the same operation was served 2xx.
  const fp = pins.find(p => p.side === 'fp')!.input
  const served = verdict({ ...fp, premise })
  assert.deepEqual([served.confirmed, served.rejectedBy], [false, 'public_operation_veto'])
})

test('@kernel c62-k3 markup record custody is the principal owner and id-free markup alive stays unanchored', () => {
  const page = (viewer: string, record: string): string =>
    `<html><body><header><span>${viewer}</span></header><main><h1>Profile</h1>` +
    `<table><tr><td>Email</td><td>${record}</td></tr></table></main></body></html>`
  const reads = [
    ['a42', '/profile/42', 'alice', page('alice@x', 'alice@x')],
    ['a57', '/profile/57', 'alice', page('alice@x', 'bob@x')],
    ['b57', '/profile/57', 'bob', page('bob@x', 'bob@x')],
    ['b42', '/profile/42', 'bob', page('bob@x', 'alice@x')],
    ['dash', '/dashboard', 'alice', page('alice@x', 'alice@x')],
  ] as const
  const all = buildEvidenceFactGraph({
    exchanges: reads.map(([id, path, actor, body], i) => ({
      exchangeId: id,
      seq: i + 1,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: path,
      actorPersona: `org-a:${actor}`,
      tenant: 'org-a',
      requestHeaders: { cookie: `sid=${actor}-session` },
      status: 200,
      responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
      responseBody: body,
    })),
  }).exchanges
  const at = (id: string) => all.find(f => f.exchangeId === id)!
  const sid = principalSelfIdentity(at('a42'), all, ['alice@x'], ['org-a'])
  assert.ok(sid.kind === 'anchored' && sid.ids.has('42'), JSON.stringify(sid))
  assert.equal(principalSelfIdentity(at('dash'), all, ['alice@x'], ['org-a']).kind, 'unanchored')
  // Host resolver reuse: collection item primary ids (direct and `{node:{id}}` edges).
  assert.deepEqual(
    [...collectCollectionItemPrimaryIds({ items: [{ id: 'i_1' }, { node: { id: 'i_2' } }] })],
    ['i_1', 'i_2'],
  )
})
