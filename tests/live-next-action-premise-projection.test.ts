/**
 * Next.js Server Action role premises (control vs. variant, framework grammar only):
 *   - bounded 2-hop structural wrapper forwarding guards (3 hops and other-slot forwarding mint nothing);
 *   - the role-premise projection keeps an attested sibling premise on any resource name, with no resource-name
 *     vocabulary (unattested sibling inference with no role-defining effect still binds nothing);
 *   - a multiplexed action module with ONE admin-or-higher guarded sibling attests its lone weak mutation only.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { RepoSourceIndex } from '../src/server/discovery/audit/data-access-obligations.ts'
import {
  extractPolicyModel,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import {
  buildHostRolePremisesFromPolicy,
  type PolicyRolePremiseInput,
} from '../src/server/verify/inline/role-premise-projection.ts'

type Files = Readonly<Record<string, string>>

const indexOf = (files: Files): RepoSourceIndex => ({
  files: Object.entries(files).map(([rel, text]) => ({
    rel,
    ext: rel.slice(rel.lastIndexOf('.')),
    text,
  })),
  truncated: false,
  bytesRead: 0,
})
const modelOf = (files: Files): PolicyModel =>
  extractPolicyModel({ index: indexOf(files), env: {} })

// ---- fixtures ------------------------------------------------------------------------------------------------------

const MIDDLEWARE = 'apps/web/lib/utils/action-client-middleware.ts'
const ACTIONS = 'apps/web/modules/webhooks/actions.ts'
const HELPERS = 'apps/web/lib/organization/access.ts'
const DELETE_ID = 'c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00'
const PAGE = '/environments/env_1/webhooks'

const middleware = `
export const checkAuthorizationUpdated = async ({ userId, organizationId, access }) => {
  const role = await getMembershipRole(userId, organizationId)
  for (const item of access) {
    if (item.type === 'organization' && item.roles.includes(role)) return true
  }
  throw new AuthorizationError('Not authorized')
}
`
const actionsFile = (...bodies: string[]): string =>
  `'use server'\nimport { authenticatedActionClient } from '@/lib/utils/action-client'\n${bodies.join('')}`

// ---- 1. bounded 2-hop wrapper forwarding --------------------------------------------------------------------------

const helpers = `
export async function requireOrgRole(userId: string, organizationId: string, allowed: string[]) {
  await checkAuthorizationUpdated({ userId, organizationId, access: [{ type: 'organization', roles: allowed }] })
}
export async function requireOrgRoleOnce(userId: string, organizationId: string, allowed: string[]) {
  return requireOrgRole(userId, organizationId, allowed)
}
export async function requireOrgRoleTwice(userId: string, organizationId: string, allowed: string[]) {
  return requireOrgRoleOnce(userId, organizationId, allowed)
}
export async function requireOrgRoleIdOnly(userId: string, organizationId: string, allowed: string[]) {
  return requireOrgRole(userId, organizationId, ownRoles)
}
`
const positionalAction = (name: string, callee: string): string => `
export const ${name} = authenticatedActionClient
  .inputSchema(ZWebhookInput)
  .action(async ({ ctx, parsedInput }) => {
    await ${callee}(ctx.user.id, parsedInput.organizationId, ['owner', 'manager'])
    return await persistWebhook(parsedInput.webhookId, parsedInput.data)
  })
`

test('2-hop wrapper forwarding of the role-set slot guards; 3 hops and other-slot forwarding mint nothing', () => {
  const m = modelOf({
    [MIDDLEWARE]: middleware,
    [HELPERS]: helpers,
    [ACTIONS]: actionsFile(
      positionalAction('createWebhookAction', 'requireOrgRole'),
      positionalAction('updateWebhookAction', 'requireOrgRoleOnce'),
      positionalAction('testWebhookAction', 'requireOrgRoleTwice'),
      positionalAction('pauseWebhookAction', 'requireOrgRoleIdOnly'),
    ),
  })
  const owned = m.rolePremises
    .filter(p => p.kind === 'whitebox_guard_premise' && p.file === ACTIONS)
    .map(p => `${p.operationHint} [${p.requiredRoles.join('|')}]`)
    .sort()
  assert.deepEqual(owned, [
    'createWebhookAction [owner|manager]',
    'updateWebhookAction [owner|manager]',
  ])
})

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
    [['whitebox_guard', 'manager', 'target']],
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
