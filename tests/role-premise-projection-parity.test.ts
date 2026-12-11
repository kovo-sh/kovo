/**
 * Role-premise projection parity: the host-tenancy helpers' host premises (`buildHostRolePremisesFromPolicy`) and the
 * structural coverage index (`buildPolicyOperationIndex`) read ONE projection (`role-premise-projection.ts`), so
 * `op_guarded` is claimed only where the kernel can bind a premise. A restricted operation the projection cannot bind
 * (weak role-less permission guard, non-privileged role premise, a privileged role absent from the guard evidence)
 * classifies `op_guarded_unbindable`, never `op_guarded` (the kernel stays untouched).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import { buildHostRolePremisesFromPolicy as verifierProjection } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import {
  buildPolicyOperationIndex,
  classifyExchangePremiseCoverage,
  type PolicyModelOperations,
} from '../src/server/verify/inline/role-premise-coverage.ts'
import {
  buildHostRolePremisesFromPolicy,
  kernelBindablePremiseKeys,
  type PolicyRolePremiseInput,
} from '../src/server/verify/inline/role-premise-projection.ts'

const ORIGIN = 'https://app.example.test'

const guardPremise = (
  operationHint: string,
  requiredRoles: string[],
  evidenceSummary: string,
): PolicyRolePremiseInput => ({
  kind: 'whitebox_guard_premise',
  resource: 'WidgetsController',
  operationHint,
  requiredRoles,
  file: 'src/widgets.controller.ts',
  line: 21,
  evidenceSummary,
})

const MODEL: PolicyModelOperations = {
  rolePremises: [
    // (a) bindable: a privileged role named in the handler's own guard evidence; non-canonical template on purpose.
    guardPremise('DELETE /api/widgets/{widgetId}', ['admin'], 'requireRole(admin)'),
    // unbindable: non-privileged role, and a privileged role the guard evidence never names.
    guardPremise('POST /api/widgets/:id/share', ['member'], 'requireRole(member)'),
    guardPremise('POST /api/widgets/:id/lock', ['admin'], 'checkAccess(ctx)'),
  ],
  guardLevelLeads: [
    // (b) weak_perm-only: a restricting guard naming no privileged role.
    { routeHint: 'PATCH /api/widgets/:id', guardStrengthTier: 'weak_perm' },
    { routeHint: 'GET /api/widgets/:id/stats', guardStrengthTier: 'authn_only' },
  ],
}
const INDEX = buildPolicyOperationIndex(MODEL)

const exchange = (id: string, method: string, pathAndQuery: string): RecordedRequestExchange => ({
  exchangeId: id,
  origin: ORIGIN,
  method,
  pathAndQuery,
  persona: 'org_a_member',
  requestHeaders: { 'content-type': 'application/json' },
  status: 200,
  timestampMs: 1,
})

test('parity: the host-tenancy helpers re-export the ONE projection and the index guarded set is exactly its bindable keys', () => {
  assert.equal(verifierProjection, buildHostRolePremisesFromPolicy)
  const hostKeys = [...new Set(verifierProjection(MODEL.rolePremises).map(p => p.operationKey))]
  assert.deepEqual(hostKeys, ['DELETE /api/widgets/:id'])
  assert.deepEqual(INDEX.guarded, hostKeys)
  assert.deepEqual(kernelBindablePremiseKeys(MODEL.rolePremises), hostKeys)
  assert.deepEqual(INDEX.guardedUnbindable, [
    'POST /api/widgets/:id/share',
    'POST /api/widgets/:id/lock',
    'PATCH /api/widgets/:id',
  ])
  assert.deepEqual(INDEX.weakPermOnly, ['PATCH /api/widgets/:id'])
  assert.deepEqual(INDEX.unguarded, ['GET /api/widgets/:id/stats'])
})

test('coverage classes: bindable -> op_guarded; weak_perm-only / unbindable -> op_guarded_unbindable; zero FP otherwise', () => {
  const cover = (id: string, method: string, path: string) =>
    classifyExchangePremiseCoverage(exchange(id, method, path), INDEX)
  assert.equal(cover('hx_del', 'DELETE', '/api/widgets/4021'), 'op_guarded')
  for (const [id, method, path] of [
    ['hx_patch', 'PATCH', '/api/widgets/4021'],
    ['hx_share', 'POST', '/api/widgets/4021/share'],
    ['hx_lock', 'POST', '/api/widgets/4021/lock'],
  ] as const)
    assert.equal(cover(id, method, path), 'op_guarded_unbindable', id)
  assert.equal(cover('hx_stats', 'GET', '/api/widgets/4021/stats'), 'op_unguarded')
  assert.equal(cover('hx_other', 'DELETE', '/api/gadgets/4021'), 'op_unbound')
  // No model at all: nothing is guarded, unbindable or settled final.
  assert.deepEqual(buildPolicyOperationIndex(null), { guarded: [], unguarded: [] })
})
