/**
 * Non-REST intra-tenant RBAC premise seams (control vs. variant, clean twins at 0 FP):
 *  - structural sibling lattice premises (policy model);
 *  - the shared Next.js Flight (`text/x-component`) payload decoder and its Next-Action codec wiring.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { decodeNextFlightPayload } from '../src/server/core/http/next-flight.ts'
import { decodeProtocolResponse } from '../src/server/protocol/operation-ir.ts'
import {
  buildHostRolePremisesFromPolicy,
  type PolicyRolePremiseInput,
} from '../src/server/verify/inline/role-premise-projection.ts'

const ORIGIN = 'https://app.example.test'
const MARK = 'kovo_rb_Q7m2Xc9Lp4Rt8Vw1Zy6Nb3'
const ACTION_ID = '7f3a9c1e5b8d2f4a6c0e9b7d3a5f1c8e0a1b2c3d'
const FLIGHT_ROOT = '0:{"a":"$@1","f":"","b":"dev"}\n'
const JSON_HDRS = { accept: 'application/json', 'content-type': 'application/json' }

const siblingPolicy = (
  operationHint: string,
  resource: string,
  handler: string,
): PolicyRolePremiseInput => ({
  kind: 'sibling_handler_premise',
  resource,
  operationHint,
  requiredRoles: ['owner'],
  file: `src/routes/${resource}.ts`,
  line: 40,
  evidenceSummary: `2 sibling handler(s) on ${resource} (deleteUser, updateRole) enforce owner; ${handler} enforces no role guard`,
})

test('policy sibling premises map through the typed role-defining -> lattice effect table; reads never map', () => {
  const effects = (hint: string, resource: string, handler: string): string[] =>
    buildHostRolePremisesFromPolicy([siblingPolicy(hint, resource, handler)]).map(p =>
      p.kind === 'whitebox_guard'
        ? `${p.scope}:${p.effectKind}`
        : p.kind === 'role_defining_mutation'
          ? p.effectKind
          : '',
    )
  assert.deepEqual(effects('POST /api/users/:id/api-keys', 'users', 'createApiKey'), [
    'api_key_rotation',
    'sibling:api_key_mint',
  ])
  assert.deepEqual(effects('PATCH /api/members/:id/role', 'members', 'updateMemberRole'), [
    'role_change',
    'sibling:role_change',
  ])
  assert.deepEqual(effects('POST /api/teams/:id/invites', 'teams', 'inviteCollaborator'), [
    'owner_invite_or_remove',
    'sibling:member_privilege',
  ])
  // Tenant-resource admin and billing carry no sibling lattice effect: only the role-defining premise is emitted.
  assert.deepEqual(effects('DELETE /api/teams/:id', 'teams', 'deleteTeam'), ['org_delete'])
  assert.deepEqual(effects('POST /api/billing/plan', 'billing', 'changePlan'), ['billing_change'])
  // No role-defining effect -> no sibling premise (no vocabulary of its own); reads never map.
  for (const hint of [
    'POST /api/users/:id/mfa',
    'PATCH /api/users/me/profile',
    'PUT /api/users/:id/preferences',
    'GET /api/users/:id/role',
  ]) {
    assert.deepEqual(effects(hint, 'users', 'updateProfile'), [], hint)
  }
})

test('decodeNextFlightPayload: clean Flight rows decode to JSON; error / denial / truncated / non-Flight do not', () => {
  const body = `${FLIGHT_ROOT}1:{"data":{"id":"n_81f2","note":"$2"}}\n2:T5,hello`
  assert.deepEqual(decodeNextFlightPayload(body, 'text/x-component; charset=utf-8'), {
    data: { id: 'n_81f2', note: 'hello' },
  })
  assert.deepEqual(decodeNextFlightPayload(body), { data: { id: 'n_81f2', note: 'hello' } })
  assert.equal(decodeNextFlightPayload(body, 'application/json'), undefined)
  assert.equal(
    decodeNextFlightPayload(
      `${FLIGHT_ROOT}1:{"serverError":"Not authorized"}\n`,
      'text/x-component',
    ),
    undefined,
  )
  assert.equal(
    decodeNextFlightPayload(`${FLIGHT_ROOT}1:{"id":"n_1"}\n2:T400,short`, 'text/x-component'),
    undefined,
  )

  // Codec wiring: a successful Next-Action response exposes the decoded payload; the raw body stays untouched.
  const req = {
    origin: ORIGIN,
    method: 'POST',
    path: '/en/notes',
    headers: { ...JSON_HDRS, 'next-action': ACTION_ID },
    body: [{ noteId: 'n_81f2' }],
  }
  const raw = `${FLIGHT_ROOT}1:{"id":"n_81f2","note":"${MARK}"}\n`
  const res = decodeProtocolResponse(req, {
    status: 200,
    headers: { 'content-type': 'text/x-component' },
    body: raw,
  })
  assert.equal(res.outcome, 'ok')
  assert.deepEqual(res.dataPayload, { id: 'n_81f2', note: MARK })
  assert.equal(raw, `${FLIGHT_ROOT}1:{"id":"n_81f2","note":"${MARK}"}\n`)
})
