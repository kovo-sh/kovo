/**
 * Non-REST intra-tenant RBAC premise seams (control vs. variant, clean twins at 0 FP):
 *  - structural sibling lattice premises (policy model + split-file router AST attestation);
 *  - the shared Next.js Flight (`text/x-component`) payload decoder and its Next-Action codec wiring.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { decodeNextFlightPayload } from '../src/server/core/http/next-flight.ts'
import { attestSiblingRolePremise } from '../src/server/discovery/audit/sibling-role-attestation.ts'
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

test('split-file router sibling attestation: same router dir + admin guard scopes; sibling guards advisory; cross-dir out of scope', t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-sibling-dir-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const dir = join(root, 'src/server/routers/team')
  mkdirSync(dir, { recursive: true })
  mkdirSync(join(root, 'src/server/routers/billing'), { recursive: true })
  writeFileSync(
    join(root, 'src/server/trpc.ts'),
    [
      'export const protectedProcedure = t.procedure.use(enforceUserIsAuthed)',
      'export const adminProcedure = protectedProcedure.use(({ ctx, next }) => {',
      "  if (ctx.user.role !== 'ADMIN') throw new TRPCError({ code: 'FORBIDDEN' })",
      '  return next()',
      '})',
    ].join('\n'),
  )
  const proc = (file: string, name: string, base: string, body: string): void =>
    writeFileSync(
      join(root, file),
      [
        `import { ${base} } from '../../trpc'`,
        `export const ${name} = ${base}.input(z.object({ id: z.string() })).mutation(async ({ ctx, input }) => {`,
        `  ${body}`,
        '})',
      ].join('\n'),
    )
  proc(
    'src/server/routers/team/delete-team.ts',
    'deleteTeam',
    'adminProcedure',
    'return ctx.db.team.delete({ where: { id: input.id } })',
  )
  proc(
    'src/server/routers/team/update-team.ts',
    'updateMemberRole',
    'protectedProcedure',
    "return ctx.db.member.update({ where: { id: input.id }, data: { role: 'ADMIN' } })",
  )
  proc(
    'src/server/routers/team/reset-member-mfa.ts',
    'resetMemberMfa',
    'protectedProcedure',
    'return ctx.db.factor.deleteMany({ where: { userId: input.id } })',
  )
  proc(
    'src/server/routers/team/update-profile.ts',
    'updateProfile',
    'protectedProcedure',
    "return ctx.db.user.update({ where: { id: ctx.user.id }, data: { name: 'n' } })",
  )
  proc(
    'src/server/routers/billing/update-plan.ts',
    'updatePlan',
    'protectedProcedure',
    "return ctx.db.plan.update({ where: { id: input.id }, data: { tier: 'pro' } })",
  )
  const role = attestSiblingRolePremise(root, 'updateMemberRole', 'deleteTeam')
  assert.ok(
    role.attested && role.kernelBindable && role.premise.kind === 'role_defining_mutation',
    JSON.stringify(role),
  )
  // A split-file sibling guard is attested in scope but stays advisory (the live verifier binds lattice subjects).
  const mfa = attestSiblingRolePremise(root, 'resetMemberMfa', 'deleteTeam')
  assert.ok(mfa.attested && !mfa.kernelBindable, JSON.stringify(mfa))
  assert.deepEqual(
    mfa.attested && mfa.premise.kind === 'whitebox_guard'
      ? [mfa.premise.scope, mfa.premise.requiredRole]
      : [],
    ['sibling', 'admin'],
  )
  const self = attestSiblingRolePremise(root, 'updateProfile', 'deleteTeam')
  assert.ok(self.attested && !self.kernelBindable, JSON.stringify(self))
  // A sibling in another router directory is out of scope.
  assert.deepEqual(attestSiblingRolePremise(root, 'updatePlan', 'deleteTeam'), {
    attested: false,
    reason: 'not_same_scope',
  })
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
