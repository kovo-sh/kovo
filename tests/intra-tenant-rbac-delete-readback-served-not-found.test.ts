/**
 * Proof (P1 candidate 3): the static delete-effect readback credits a `not_found` decode with basis `code` on a served
 * 2xx that still returns the probe target beside a nested NOT_FOUND member. The object still exists, so no delete
 * effect is proven (same failure class as the `victimCanaryDeleted` fix): the RBAC delete bypass must not confirm.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { isNotFoundOutcome } from '../src/server/kernel/fact-graph/predicates.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ORIGIN = 'http://127.0.0.1'
const ownerA = {
  actorPersona: 'org-a:owner',
  actorTenant: 'org-a',
  actorRole: 'owner',
  requestHeaders: { authorization: 'Bearer org-a-owner-session' },
} as const
const memberA = {
  actorPersona: 'org-a:member',
  actorTenant: 'org-a',
  actorRole: 'member',
  requestHeaders: { authorization: 'Bearer org-a-member-session' },
} as const
const ex = (
  o: Partial<IntraTenantRbacExchange> &
    Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'method' | 'path'>,
): IntraTenantRbacExchange => ({
  origin: ORIGIN,
  status: 200,
  actorPersona: null,
  actorTenant: null,
  actorRole: null,
  ...o,
})
const PATH = '/api/projects/proj_7'
const project = { id: 'proj_7', name: 'Roadmap', role: 'member' }
const premise = {
  kind: 'role_defining_mutation' as const,
  hostVerified: hostVerifiedPremiseForTest(),
  operationKey: decodeProtocolRequest({ origin: ORIGIN, method: 'DELETE', path: PATH })
    .operationKey,
  effectKind: 'owner_invite_or_remove' as const,
  requiredRole: 'owner',
  changedField: 'membership',
}
const priv = ex({
  exchangeId: 'priv',
  seq: 1,
  method: 'DELETE',
  path: PATH,
  ...ownerA,
  responseJson: { removed: true },
})
const anon = ex({
  exchangeId: 'anon',
  seq: 3,
  method: 'DELETE',
  path: PATH,
  status: 401,
  responseJson: { error: 'auth' },
})
const probe = ex({
  exchangeId: 'probe',
  seq: 4,
  method: 'DELETE',
  path: PATH,
  ...memberA,
  responseJson: { removed: true },
})
const read = (seq: number, status: number, responseJson: unknown) =>
  ex({ exchangeId: `rb_${seq}`, seq, method: 'GET', path: PATH, ...ownerA, status, responseJson })
const run = (after: IntraTenantRbacExchange) => {
  const input: IntraTenantRbacInput = {
    probeExchange: probe,
    privilegedControlExchange: priv,
    beforeReadExchange: read(2, 200, project),
    afterReadExchange: after,
    anonExchanges: [anon],
    transcript: [priv],
    targetTenant: 'org-a',
    premise,
  }
  return evaluateIntraTenantRbac(input)
}

test('clean TP: a 404 readback of the probe target proves the delete effect', () => {
  const r = run(read(5, 404, { error: 'not_found' }))
  assert.equal(r.confirmed, true, r.reason)
})

test('a served 200 still returning the target beside a nested NOT_FOUND code proves no delete', () => {
  const bodies = [
    { ...project, error: { code: 'NOT_FOUND', message: 'attachment missing' } },
    { data: project, errors: [{ code: 'NOT_FOUND', message: 'attachment missing' }] },
  ]
  const confirmed: string[] = []
  for (const body of bodies) {
    const after = read(5, 200, body)
    const g = buildOracleFactGraph([after])
    const f = g.exchangesById.get(oracleFactId(after))!
    // Premise of the scenario: the loose decode reads `not_found` by code; the strict predicate does not.
    assert.equal(f.semanticOutcome, 'not_found', JSON.stringify(body))
    assert.equal(f.semanticOutcomeBasis, 'code', JSON.stringify(body))
    assert.equal(isNotFoundOutcome(f), false, JSON.stringify(body))
    if (run(after).confirmed) confirmed.push(JSON.stringify(body))
  }
  assert.deepEqual(
    confirmed,
    [],
    'served 200 readbacks still carrying the target confirmed a delete',
  )
})
