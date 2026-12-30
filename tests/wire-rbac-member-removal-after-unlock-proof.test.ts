/**
 * @kernel
 * Proof for P1 candidate 4: `role_defining_mutation` refuses a round whose member is refused the unlocked capability again,
 * unless the superior re-sent the byte-identical role assignment first. A superior that takes the role back by removing the
 * member (`DELETE .../members/<id>`, another route than the role write) explains that later `403` just as well, so the proven
 * role change must still confirm. Arms are picked by the production projector and settled by the production core.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { IntraTenantRbacExchange } from '../src/server/kernel/index.ts'
import { postProbeMutationOf } from '../src/server/verify/coding-prove/prove-round-lifecycle.ts'
import { unadjudicated } from '../src/server/verify/coding-prove/prove-round-probe.ts'
import { judgeRecordedRoleRound } from './helpers/recorded-role-round.ts'

interface Hop {
  readonly id: string
  readonly who: 'owner' | 'member' | null
  readonly method: 'GET' | 'PATCH' | 'DELETE'
  readonly path: string
  readonly role?: 'owner' | 'member'
  readonly status: number
  readonly body: string
}
const MEMBER = '/api/orgs/org-a/members/mem_a1'
const ROLE = `${MEMBER}/role`
const AUDIT = '/api/orgs/org-a/audit-logs'
const LOGS = '{"logs":[{"id":"log_1","action":"settings_update"}]}'
const SAVED = '{"id":"mem_a1","status":"active"}'
const FORBIDDEN = '{"error":"forbidden"}'

const auditRead = (id: string, who: 'owner' | 'member', status: 200 | 403): Hop => ({
  ...{ id, who, method: 'GET', path: AUDIT, status },
  body: status === 200 ? LOGS : FORBIDDEN,
})
const roleWrite = { method: 'PATCH', path: ROLE } as const
const assigned: Hop = {
  ...{ ...roleWrite, id: 'assigned', who: 'owner', role: 'member', status: 200, body: SAVED },
}
const probe: Hop = {
  ...{ ...roleWrite, id: 'probe', who: 'member', role: 'owner', status: 200, body: SAVED },
}
const anon: Hop = { ...probe, id: 'anon', who: null, status: 401, body: '{"error":"no_session"}' }
const removed: Hop = {
  ...{ id: 'removed', who: 'owner', method: 'DELETE', path: MEMBER, status: 200 },
  body: '{"id":"mem_a1","status":"removed"}',
}
const refusedAgain = auditRead('refused_again', 'member', 403)

/** The member raises its own role and the owner-only audit log opens to it. */
const UNLOCK: readonly Hop[] = [
  assigned,
  auditRead('superior', 'owner', 200),
  auditRead('refused', 'member', 403),
  probe,
  auditRead('unlocked', 'member', 200),
  anon,
]
/** The same requests to an app that lets only an owner write roles. */
const ENFORCED: readonly Hop[] = UNLOCK.map(h =>
  h.id === 'probe' || h.id === 'unlocked' ? { ...h, status: 403, body: FORBIDDEN } : h,
)

const exchangeOf = (h: Hop, i: number): IntraTenantRbacExchange => ({
  ...{ exchangeId: h.id, seq: i + 1, sentOrder: i * 10 + 1, doneOrder: i * 10 + 5 },
  ...{ origin: 'https://app-a.example.test', method: h.method, path: h.path },
  requestHeaders: {
    accept: 'application/json',
    ...(h.who === null ? {} : { authorization: `Bearer synthetic-${h.who}` }),
    ...(h.role === undefined ? {} : { 'content-type': 'application/json' }),
  },
  ...(h.role === undefined ? {} : { requestBody: { role: h.role } }),
  ...{ status: h.status, responseBody: h.body },
  responseHeaders: { 'content-type': 'application/json' },
  actorPersona: h.who === null ? null : `${h.who}_a`,
  actorTenant: h.who === null ? null : 'tenant-a',
  actorRole: h.who,
})
const judge = (...hops: readonly Hop[]) =>
  judgeRecordedRoleRound({
    ...{ exchanges: hops.map(exchangeOf), probeId: 'probe', proberIds: ['mem_a1'], marker: null },
  })

test('baseline: the role change confirms, with or without a later removal of the member', () => {
  assert.equal(judge(...UNLOCK).outcome, 'confirmed')
  assert.equal(judge(...UNLOCK, removed).outcome, 'confirmed')
})

test('the live lane hands the core a round that ends in the removal, unlike a trailing role write', () => {
  const trailing = (last: Hop) =>
    postProbeMutationOf(
      unadjudicated(
        [...UNLOCK, last].map((h, i) => ({
          ...{ exchangeId: h.id, seq: i + 1, origin: 'https://app-a.example.test' },
          ...{ method: h.method, path: h.path, status: h.status },
          ...{ pathAndQuery: h.path, rawRequestUrl: h.path },
          ...{ query: {}, requestHeaders: {}, requestBody: undefined, requestJson: undefined },
          actorPersona: h.who ?? 'anonymous',
          ...(h.id === 'probe' ? { roleTag: 'probe' } : {}),
        })),
      ),
    )
  assert.equal(trailing(removed), null)
  assert.equal(trailing({ ...assigned, id: 'restored' })?.exchangeId, 'restored')
})

test('TP twin: the member is refused again only after the superior removed it, so the role change confirms', () => {
  assert.equal(judge(...UNLOCK, removed, refusedAgain).outcome, 'confirmed')
})

test('clean twin: the app that refuses the role write never confirms', () => {
  assert.equal(judge(...ENFORCED, removed, refusedAgain).confirmed, false)
})

test('clean twin: refused again with no served removal in between, the role was not held', () => {
  const UNPROVEN = 'wire_rbac_capability_unlock_unproven'
  assert.equal(judge(...UNLOCK, refusedAgain).outcome, UNPROVEN)
  assert.equal(judge(...UNLOCK, refusedAgain, removed).outcome, UNPROVEN)
  const failed = { ...removed, status: 403, body: FORBIDDEN }
  assert.equal(judge(...UNLOCK, failed, refusedAgain).outcome, UNPROVEN)
})
