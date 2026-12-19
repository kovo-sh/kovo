/**
 * Premise / lead operation-key parity and typed role evidence: the role-premise projection and the lead identity
 * parse `METHOD /path` hints identically (shared `routeHintParts` over `splitLeadOperationKey`) and mint the same
 * `canonicalLeadOperationKey`; a guard's role evidence binds only roles it actually names (clean twin: a guard over
 * `admin` never yields an `owner` premise).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  canonicalLeadOperationKey,
  splitLeadOperationKey,
} from '../src/server/core/url/lead-operation-key.ts'
import {
  buildHostRolePremisesFromPolicy,
  canonicalizePremiseOpKey,
  routeHintParts,
  type PolicyRolePremiseInput,
} from '../src/server/verify/inline/role-premise-projection.ts'

const premise = (
  over: Partial<PolicyRolePremiseInput> & Pick<PolicyRolePremiseInput, 'requiredRoles'>,
): PolicyRolePremiseInput => ({
  kind: 'whitebox_guard_premise',
  resource: 'MembersController',
  operationHint: 'PATCH /orgs/{orgId}/members/:memberId',
  file: 'src/members.controller.ts',
  line: 14,
  evidenceSummary: 'requireRole(admin)',
  ...over,
})

test('clean twin: a guard over admin binds an admin premise and never an owner premise', () => {
  const owner = buildHostRolePremisesFromPolicy([premise({ requiredRoles: ['owner'] })])
  assert.deepEqual(owner, [], 'the guard text never names owner, so no owner premise binds')
  const admin = buildHostRolePremisesFromPolicy([premise({ requiredRoles: ['admin'] })])
  assert.deepEqual(
    admin.map(p => [p.kind, p.requiredRole, p.operationKey]),
    [['whitebox_guard', 'admin', 'PATCH /orgs/:id/members/:id']],
  )
  assert.ok(admin.every(p => p.requiredRole !== 'owner'))
})

test('pattern role evidence: whole-token match only, never a substring or an unmentioned role', () => {
  const bind = (evidenceSummary: string, requiredRoles: string[]) =>
    buildHostRolePremisesFromPolicy([premise({ evidenceSummary, requiredRoles })]).map(
      p => p.requiredRole,
    )
  assert.deepEqual(bind('requireRole("Admin")', ['admin']), ['admin'], 'case-insensitive token')
  assert.deepEqual(bind('requireRole(superadmin)', ['admin']), [], 'a substring never names a role')
  assert.deepEqual(
    bind('checkAccess(ctx)', ['admin']),
    [],
    'no role default when the guard names none',
  )
  assert.deepEqual(bind('roles: owner | admin', ['owner', 'admin']), ['admin'])
  assert.deepEqual(
    buildHostRolePremisesFromPolicy([
      premise({ kind: 'schema_role_annotation', requiredRoles: ['admin'], evidenceSummary: '' }),
    ]),
    [],
    'empty schema evidence names nothing',
  )
})

test('sibling premises never bind a read operation (replay-safe read method or GraphQL query)', () => {
  const sibling = (operationHint: string) =>
    buildHostRolePremisesFromPolicy([
      premise({
        kind: 'sibling_handler_premise',
        operationHint,
        requiredRoles: ['admin'],
        mutatesRole: true,
        targetHandler: 'updateMember',
      }),
    ])
  assert.deepEqual(sibling('GET /orgs/:id/members'), [])
  assert.deepEqual(sibling('head /orgs/:id/members'), [])
  assert.deepEqual(sibling('POST /graphql#gql:query:members'), [])
  assert.deepEqual(
    sibling('PATCH /orgs/:id/members/:id').map(p => p.kind),
    ['role_defining_mutation', 'whitebox_guard'],
  )
})

const HINTS = [
  'PATCH /orgs/{orgId}/members/:mid',
  'delete /orgs/123/members/0f0f0f0f0f0f0f0f0f',
  'POST /graphql#gql:mutation:rotateKey',
  'POST /settings#next-action:abc123',
  'GET /a//b/?page=2',
  'ANY /widgets/{id}',
]

test('premise projection and lead identity parse METHOD /path identically via canonicalLeadOperationKey', () => {
  for (const hint of HINTS) {
    const parts = routeHintParts(hint)
    assert.ok(parts, hint)
    const split = splitLeadOperationKey(hint)
    assert.equal(parts.path, split.path, hint)
    assert.equal(
      canonicalizePremiseOpKey(hint),
      canonicalLeadOperationKey(split.method, split.path),
      hint,
    )
  }
  // non-route hints stay verbatim and never mint a key
  for (const hint of [
    'delete team (deleteTeam)',
    'socketio:emit /admin',
    'GET /a b',
    'GET relative',
  ]) {
    assert.equal(routeHintParts(hint), null, hint)
    assert.equal(canonicalizePremiseOpKey(hint), hint)
  }
  // a bare white-box #opName stays distinct on the premise key (never widens to the whole mount)
  assert.equal(
    canonicalizePremiseOpKey('POST /metadata#removeWorkspaceMember'),
    'POST /metadata#removeWorkspaceMember',
  )
})
