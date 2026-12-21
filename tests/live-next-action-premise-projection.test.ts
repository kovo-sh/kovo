/**
 * Next.js Server Action role premises: the role-premise projection keeps an attested sibling premise on any resource
 * name, with no resource-name vocabulary (unattested sibling inference with no role-defining effect still binds
 * nothing).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  buildHostRolePremisesFromPolicy,
  type PolicyRolePremiseInput,
} from '../src/server/verify/inline/role-premise-projection.ts'

const ACTIONS = 'apps/web/modules/webhooks/actions.ts'
const DELETE_ID = 'c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00'
const PAGE = '/environments/env_1/webhooks'

// ---- 2. projection without a resource-name wordlist ------------------------------------------------------------------

const premise = (over: Partial<PolicyRolePremiseInput>): PolicyRolePremiseInput => ({
  kind: 'whitebox_guard_premise',
  resource: 'webhooks',
  operationHint: `POST ${PAGE}#next-action:${DELETE_ID}`,
  requiredRoles: ['owner'],
  file: ACTIONS,
  line: 12,
  evidenceSummary: 'requireOrgRole(owner)',
  ...over,
})

test('the projection keeps an attested sibling premise on any resource name; unattested inference binds nothing', () => {
  const sibling = premise({
    kind: 'sibling_handler_premise',
    requiredRoles: ['owner', 'manager'],
    evidenceSummary:
      '1 sibling handler(s) on webhooks (deleteWebhookAction) enforce owner|manager; updateWebhookAction enforces no role guard',
  })
  assert.deepEqual(
    buildHostRolePremisesFromPolicy([sibling]),
    [],
    'unattested sibling inference binds nothing',
  )
  const attested = buildHostRolePremisesFromPolicy([{ ...sibling, siblingAttested: true }])
  assert.deepEqual(
    attested.map(p => [p.kind, p.requiredRole, p.kind === 'whitebox_guard' ? p.scope : '']),
    // WAVE-BL12 S2: `manager` is opaque off the closed ladder, so the least privileged RANKED guard role binds.
    [['whitebox_guard', 'owner', 'target']],
  )
  // A typed role-defining target mutation binds the sibling lattice guard instead of the target relabel.
  const typed = buildHostRolePremisesFromPolicy([
    { ...sibling, siblingAttested: true, mutatesRole: true, targetHandler: 'updateWebhookAction' },
  ])
  assert.deepEqual(
    typed.map(p => [
      p.kind,
      p.kind === 'whitebox_guard'
        ? p.scope
        : p.kind === 'role_defining_mutation'
          ? p.effectKind
          : '',
    ]),
    [
      ['role_defining_mutation', 'role_change'],
      ['whitebox_guard', 'sibling'],
    ],
  )
  const read = premise({ ...sibling, operationHint: 'GET /webhooks/:id', siblingAttested: true })
  assert.deepEqual(buildHostRolePremisesFromPolicy([read]), [], 'never on a read')
})
