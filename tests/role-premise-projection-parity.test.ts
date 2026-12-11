/**
 * Role-premise projection parity: the host-tenancy helpers' host premises (`buildHostRolePremisesFromPolicy`) are the ONE
 * projection (`role-premise-projection.ts`), and a restricted operation the projection cannot bind (non-privileged role
 * premise, a privileged role absent from the guard evidence) yields no host premise (the kernel stays untouched).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { buildHostRolePremisesFromPolicy as verifierProjection } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import {
  buildHostRolePremisesFromPolicy,
  type PolicyRolePremiseInput,
} from '../src/server/verify/inline/role-premise-projection.ts'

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

const ROLE_PREMISES: readonly PolicyRolePremiseInput[] = [
  // bindable: a privileged role named in the handler's own guard evidence; non-canonical template on purpose.
  guardPremise('DELETE /api/widgets/{widgetId}', ['admin'], 'requireRole(admin)'),
  // unbindable: non-privileged role, and a privileged role the guard evidence never names.
  guardPremise('POST /api/widgets/:id/share', ['member'], 'requireRole(member)'),
  guardPremise('POST /api/widgets/:id/lock', ['admin'], 'checkAccess(ctx)'),
]

test('parity: the host-tenancy helpers re-export the ONE projection; only bindable premises project', () => {
  assert.equal(verifierProjection, buildHostRolePremisesFromPolicy)
  const hostKeys = [...new Set(verifierProjection(ROLE_PREMISES).map(p => p.operationKey))]
  assert.deepEqual(hostKeys, ['DELETE /api/widgets/:id'])
  assert.deepEqual(verifierProjection([]), [])
})
