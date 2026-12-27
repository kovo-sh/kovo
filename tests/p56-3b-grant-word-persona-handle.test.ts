// @kernel
/**
 * P56-3B: a whole path segment that is the hop's own attested persona or tenant handle (`member_a`) is a name, not the
 * route word `member`, in a safe read. Every real share / grant route word, and every write, keeps the veto.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  oracleFactId,
  type OracleExchangeLike,
} from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import {
  buildOracleFactGraph,
  isEffectiveGrant,
  isShareOrGrantFact,
} from '../src/server/kernel/support/share-grant-visibility.ts'
import { isGrantRouteWord } from '../src/server/kernel/support/tenancy-third-party-reach.ts'

const JSON_HDR = { 'content-type': 'application/json' }
const factOf = (
  method: string,
  path: string,
  actorPersona: string,
  over: Partial<OracleExchangeLike> = {},
): FactExchange => {
  const x: OracleExchangeLike = {
    exchangeId: 'hop',
    seq: 1,
    sentOrder: 1,
    doneOrder: 2,
    origin: 'http://127.0.0.1:49433',
    method,
    path,
    status: 200,
    actorPersona,
    actorTenant: 'org-1',
    actorRole: 'user',
    requestHeaders: JSON_HDR,
    responseHeaders: JSON_HDR,
    responseJson: { id: 'n42', title: 'Plan' },
    ...(method === 'GET' ? {} : { requestBody: { title: 'Plan' } }),
    ...over,
  }
  return buildOracleFactGraph([x]).exchangesById.get(oracleFactId(x))!
}
const routeWord = (f: FactExchange): boolean => isGrantRouteWord(f, f.pathAndQuery)

describe('P56-3B own persona / tenant handle segments', () => {
  for (const [method, path, actor, over] of [
    ['GET', '/member_a/items/42', 'member_a', {}],
    ['GET', '/member_a/42', 'member_a', {}],
    ['GET', '/member_a/items/3f2b8c1e-9d4a-4e6b-8a7c-1b2c3d4e5f60', 'member_a', {}],
    ['GET', '/u/member_a', 'member_a', {}],
    ['GET', '/u/Member_A/notes', 'member_a', {}],
    ['GET', '/member-org/notes', 'user_a', { actorTenant: 'member-org' }],
  ] as const)
    it(`TP: ${method} ${path} by ${actor} is no grant`, () => {
      const f = factOf(method, path, actor, over)
      assert.equal(routeWord(f), false)
      assert.equal(isGrantRouteWord(f, f.opId), false)
      assert.equal(isShareOrGrantFact(f), false)
      assert.equal(isEffectiveGrant(f), false)
    })

  for (const [method, path, actor, over] of [
    ['POST', '/orgs/1/members/member_a', 'member_a', {}],
    ['POST', '/orgs/1/members/member_a', 'admin_b', {}],
    ['POST', '/projects/1/member_a', 'admin_b', {}],
    ['POST', '/projects/1/member_a/notes', 'admin_b', {}],
    // A self-join: the write ends in the principal it seats.
    ['PUT', '/projects/1/member_a', 'member_a', {}],
    ['PUT', '/projects/1/member_a/', 'member_a', {}],
    ['PUT', '/projects/1/member_a/status', 'member_a', {}],
    // No write proves its segment a name: the handle may spell the app's membership resource.
    ['POST', '/u/member_a/notes', 'member_a', {}],
    ['POST', '/u/Member_A/notes', 'member_a', {}],
    ['POST', '/member-org/notes', 'user_a', { actorTenant: 'member-org' }],
    ['PATCH', '/project_member/7', 'project_member', {}],
    ['PATCH', '/workspace-members/7', 'user_a', { actorTenant: 'workspace-members' }],
    ['GET', '/project_member/add/9', 'project_member', {}],
    // A handle whose last token is a grant word is a collection noun: its read may redeem a membership link.
    ['GET', '/project_member/Zk3Qx9Lw7Rt2Vb8N', 'project_member', {}],
    ['GET', '/project_member/confirm/qwertyuiop', 'project_member', {}],
    ['GET', '/workspace-members/K7QP2M', 'user_a', { actorTenant: 'workspace-members' }],
    ['GET', '/member_a/invite/tok', 'member_a', {}],
    ['GET', '/member_a/roles/7', 'member_a', {}],
    ['GET', '/u/member_a?_method=PUT', 'member_a', {}],
    // The handle is itself a route word, or only a part of the segment.
    ['POST', '/orgs/1/member/notes', 'member', {}],
    ['POST', '/u/member_a.roles/notes', 'member_a', {}],
  ] as const)
    it(`FP guard: ${method} ${path} by ${actor} keeps the veto`, () => {
      assert.equal(isEffectiveGrant(factOf(method, path, actor, over)), true)
    })

  it('FP guard: the broker-attested actor, not a contradicting label, owns the handle', () => {
    const f = { ...factOf('GET', '/u/member_a/notes', 'member_a'), canonicalActor: 'admin_b' }
    assert.equal(isEffectiveGrant(f), true)
  })

  it('real share / grant route words stay flagged', () => {
    const f = factOf('GET', '/x', 'member_a')
    for (const raw of ['members', 'roles', 'share_grant', 'member/roles', 'member_b', 'team-roles'])
      assert.equal(isGrantRouteWord(f, raw), true, raw)
  })
})
