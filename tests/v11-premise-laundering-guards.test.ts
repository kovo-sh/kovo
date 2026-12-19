/**
 * Council 4 Phase 1: premise-laundering guards for the host role-premise projection (intra-tenant RBAC/BFLA).
 *
 * FP Class 2 (`GET /rest/companies` confirmed as `intra_tenant_rbac_bfla`) came from four host-premise launderers in
 * `src/server/verify/inline/role-premise-projection.ts`:
 *   1. sibling-inferred premises promoted to binding `whitebox_guard` (scope target, hostVerified) premises;
 *   2. a defaulted `owner` role plus a synthesized `(requires <role>)` guardPattern that satisfied the kernel token check;
 *   3. `:id` premise segments matching static resource nouns (`GET /rest/:objectNamePlural` vs `GET /rest/companies`);
 *   4. host-inferred `role_defining_mutation` premises on read-only endpoints.
 * Every vector must project no binding premise, while an explicit target guard (`@Roles('ADMIN')`) on a literal route still projects one.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  buildHostRolePremisesFromPolicy, type PolicyRolePremiseInput,
} from '../src/server/verify/inline/role-premise-projection.ts'

const guard = (operationHint: string, requiredRoles: string[], evidenceSummary: string): PolicyRolePremiseInput => ({
  kind: 'whitebox_guard_premise', resource: 'companies', operationHint, requiredRoles, file: 'src/rest/rest.controller.ts', line: 12, evidenceSummary,
})
const sibling = (operationHint: string, requiredRoles: string[], evidenceSummary: string): PolicyRolePremiseInput => ({
  kind: 'sibling_handler_premise', resource: 'companies', operationHint, requiredRoles, file: 'src/rest/rest.controller.ts', line: 40, evidenceSummary,
})

test('positive control: explicit @Roles(ADMIN) target guard on a literal route still projects a binding premise', () => {
  const premises = buildHostRolePremisesFromPolicy([guard('GET /rest/companies', ['admin'], 'role_decorator on findManyCompanies requires admin')])
  assert.equal(premises.length, 1)
  const p = premises[0]!
  assert.ok(p.kind === 'whitebox_guard' && p.scope === 'target' && p.hostVerified === true)
  assert.equal(p.kind === 'whitebox_guard' ? p.guardPattern : '', 'role_decorator on findManyCompanies requires admin')
  // A literal-route guard with a parameterized tail still projects exactly one target premise.
  const idPremises = buildHostRolePremisesFromPolicy([guard('GET /rest/companies/:id', ['admin'], 'role_decorator on findOneCompany requires admin')])
  assert.equal(idPremises.length, 1)
})

test('vector 1: sibling-inferred premises never launder into binding whitebox_guard target premises', () => {
  const premises = buildHostRolePremisesFromPolicy([
    sibling('GET /rest/companies', ['admin'], '3 sibling handler(s) on companies (deleteOne, updateOne, createOne) enforce admin; findMany enforces no role guard'),
    sibling('POST /rest/companies', ['admin'], '2 sibling handler(s) on companies (deleteOne, updateOne) enforce admin; createOne enforces no role guard'),
    sibling('PATCH /rest/companies/:id', ['owner'], '2 sibling handler(s) on companies (deleteOne, createOne) enforce owner; updateOne enforces no role guard'),
  ])
  assert.equal(premises.filter(p => p.kind === 'whitebox_guard').length, 0, 'sibling evidence must never become a target guard')
  assert.deepEqual(premises, [])
})

test('vector 1 (kept path): a sibling premise yields a role_defining_mutation only from the TARGET handler\'s typed mutation', () => {
  const hint = 'POST /settings#next-action:a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2'
  const evidence = '1 sibling handler(s) on server (changeMemberRole) enforce owner; deleteOrg enforces no role guard'
  const base = { ...sibling(hint, ['owner'], evidence), resource: 'server' }
  const own = buildHostRolePremisesFromPolicy([{ ...base, mutatesRole: true, targetHandler: 'deleteOrg' }])
  assert.deepEqual(own.map(p => [p.kind, p.kind === 'role_defining_mutation' ? p.effectKind : null]), [
    ['role_defining_mutation', 'role_change'],
    ['whitebox_guard', null],
  ])
  // Prose naming a mutation (target `deleteOrg`, sibling `changeMemberRole`) never lends an effect without the typed bit.
  assert.deepEqual(buildHostRolePremisesFromPolicy([base]), [])
  assert.deepEqual(buildHostRolePremisesFromPolicy([{ ...base, mutatesRole: false, targetHandler: 'deleteOrg' }]), [])
  // A typed mutation with no attributed target handler fails closed.
  assert.deepEqual(buildHostRolePremisesFromPolicy([{ ...base, mutatesRole: true, targetHandler: ' ' }]), [])
})

test('vector 2: no defaulted owner role and no synthesized "(requires <role>)" guardPattern', () => {
  const premises = buildHostRolePremisesFromPolicy([
    guard('GET /rest/companies', [], 'permission_decorator on findMany'),
    guard('GET /rest/people', ['member'], 'role_call on findPeople requires member'),
    guard('GET /rest/opportunities', ['permission'], 'permission_decorator on findOpportunities requires permission'),
    guard('GET /rest/notes', ['admin'], 'SettingsPermissionGuard on findNotes'),
    guard('GET /rest/tasks', ['admin'], 'role_call on findTasks requires administrator'),
    sibling('DELETE /rest/workspaces/:id', [], '2 sibling handler(s) on workspaces enforce nothing; deleteWorkspace enforces no role guard'),
  ])
  assert.deepEqual(premises, [], 'every premise lacking an explicit privileged role token in its own guard evidence is dropped')
  // Explicit guards keep their evidence verbatim (never suffixed with a fabricated role clause).
  const explicit = buildHostRolePremisesFromPolicy([guard('GET /rest/companies', ['owner', 'admin'], 'role_comparison on findMany requires owner|admin')])
  assert.equal(explicit.length, 1)
  assert.ok(explicit.every(p => p.kind !== 'whitebox_guard' || !p.guardPattern.includes('(requires')))
  // An any-of guard (`owner|admin`) admits its LEAST privileged role: binding `owner` would flag a legitimate admin.
  assert.equal(explicit[0]!.requiredRole, 'admin')
})

test('vector 3: `:id` premise segments are still projected from explicit guards (matching is constrained at verify time)', () => {
  const premises = buildHostRolePremisesFromPolicy([
    guard('GET /rest/:objectNamePlural', ['admin'], 'role_decorator on findMany requires admin'),
    guard('GET /rest/:id', ['admin'], 'role_decorator on findOne requires admin'),
    guard('GET /:a/:b', ['owner'], 'role_call on handler requires owner'),
    guard('GET /api/{version}/companies', ['admin'], 'role_decorator on list requires admin'),
  ])
  assert.equal(premises.length, 4, 'explicit guards are still emitted; only their matching is constrained')
})

test('vector 4: host never mints role_defining_mutation premises on read-only endpoints (keywords or typed bit)', () => {
  // Policy-model read hints with role-defining keywords also never become mutation premises.
  const readHints = buildHostRolePremisesFromPolicy([
    sibling('GET /api/org/members', ['owner'], '2 sibling handler(s) on members enforce owner; listMembers enforces no role guard'),
    sibling('POST /graphql#gql:query:workspaceMembers', ['owner'], '2 sibling handler(s) on members enforce owner; workspaceMembers enforces no role guard'),
    {
      ...sibling('GET /api/org/members/:id/role', ['owner'], '2 sibling handler(s) on members enforce owner; readRole enforces no guard'),
      mutatesRole: true,
      targetHandler: 'readRole',
    },
  ])
  assert.deepEqual(readHints, [])
})
