/**
 * BFLA / RBAC recall blockers:
 *   Policy extraction: plural `roles:` guard arguments and role guards that live in a 1-hop imported helper module
 *      (TS + Python), with 0-premise clean twins (no guard, unreachable helper, write payload / response bodies).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { extractPolicyModel, type PolicyModel } from '../src/server/discovery/audit/policy-model-extractor.ts'

// ---- 1. policy-model extraction -------------------------------------------------------------------------------

function modelOf(files: Readonly<Record<string, string>>): PolicyModel {
  const index = {
    files: Object.entries(files).map(([rel, text]) => ({ rel, ext: rel.slice(rel.lastIndexOf('.')), text })), truncated: false, bytesRead: 0,
  }
  return extractPolicyModel({ index, env: {} })
}
const premisesFor = (m: PolicyModel, symbolHint: string) => m.rolePremises.filter(p => p.operationHint.includes(symbolHint))

const trpcRouter = (accessArgs: string): string => [
  `import { z } from 'zod'`,
  `import { router, authedProcedure } from '../trpc'`,
  `export const teamRouter = router({`,
  `  deleteTeam: authedProcedure.input(z.object({ teamId: z.string() })).mutation(async ({ ctx, input }) => {`,
  `    await checkTeamAccess({ teamId: input.teamId, userId: ctx.user.id${accessArgs} })`,
  `    return db.team.delete({ where: { id: input.teamId } })`,
  `  }),`,
  `})`,
].join('\n')

test('plural `roles:` guard argument yields a white-box role premise; no roles / write payloads / response bodies yield none', () => {
  const guarded = modelOf({ 'src/server/routers/team-router.ts': trpcRouter(`, roles: ['ADMIN', 'OWNER']`) })
  const p = premisesFor(guarded, 'deleteTeam')
  assert.equal(p.length, 1, `expected one premise, got ${JSON.stringify(guarded.rolePremises)}`)
  assert.equal(p[0]!.kind, 'whitebox_guard_premise')
  assert.deepEqual([...p[0]!.requiredRoles], ['owner', 'admin'])

  // The map must resolve to ONE repo definition whose entries are all privileged (an undefined map binds nothing).
  const teamMap = `export const TEAM_PERMISSIONS_MAP = { MANAGE_TEAM: [Role.ADMIN, Role.OWNER], VIEW_TEAM: [Role.ADMIN, Role.MEMBER] }`
  const viaMap = modelOf({
    'src/server/constants/team.ts': teamMap,
    'src/server/routers/team-router.ts': trpcRouter(`, roles: TEAM_PERMISSIONS_MAP['MANAGE_TEAM']`),
  })
  assert.equal(premisesFor(viaMap, 'deleteTeam').length, 1, 'permission-map lookup on a privileged key is a role restriction')
  const readMap = modelOf({
    'src/server/constants/team.ts': teamMap,
    'src/server/routers/team-router.ts': trpcRouter(`, roles: TEAM_PERMISSIONS_MAP['VIEW_TEAM']`),
  })
  assert.equal(readMap.rolePremises.length, 0, 'a map key admitting members is not a privileged restriction')
  const undefinedMap = modelOf({ 'src/server/routers/team-router.ts': trpcRouter(`, roles: TEAM_PERMISSIONS_MAP['MANAGE_TEAM']`) })
  assert.equal(undefinedMap.rolePremises.length, 0, 'an unresolved map never defaults to admin')

  assert.equal(modelOf({ 'src/server/routers/team-router.ts': trpcRouter('') }).rolePremises.length, 0, 'no guard => 0 premises')

  const payloads = [
    `export const keyRouter = router({`,
    `  rotateKey: authedProcedure.mutation(async ({ ctx }) => {`,
    `    const key = await db.apiKey.create({ data: { ownerId: ctx.user.id, roles: ['ADMIN'] } })`,
    `    return res.json({ id: key.id, roles: ['OWNER'] })`,
    `  }),`,
    `})`,
  ].join('\n')
  assert.equal(modelOf({ 'src/server/routers/key-router.ts': payloads }).rolePremises.length, 0, 'write payload / response `roles:` is not a guard (0 FP)')
})

const tsHelper = (guarded: boolean): string => [
  `import { db } from './db'`,
  `export async function loadManageableTeam(teamId: string, userId: string) {`,
  `  const member = await db.teamMember.findFirst({ where: { teamId, userId } })`,
  guarded ? `  if (!member || member.role !== 'ADMIN') throw new Error('forbidden')` : `  if (!member) throw new Error('not found')`,
  `  return member`,
  `}`,
].join('\n')
const tsHandler = (importLine: string): string => [
  importLine,
  `export const memberRouter = router({`,
  `  removeMember: authedProcedure.input(schema).mutation(async ({ ctx, input }) => {`,
  `    await loadManageableTeam(input.teamId, ctx.user.id)`,
  `    return db.teamMember.delete({ where: { id: input.memberId } })`,
  `  }),`,
  `})`,
].join('\n')

test('1-hop imported helper role guard (TypeScript) is extracted onto the calling handler; unguarded or unimported helpers are not', () => {
  const imp = `import { loadManageableTeam } from '../../lib/team-access'`
  const vuln = modelOf({ 'src/lib/team-access.ts': tsHelper(true), 'src/server/routers/member-router.ts': tsHandler(imp) })
  const p = premisesFor(vuln, 'removeMember')
  assert.equal(p.length, 1, `expected callee-guard premise, got ${JSON.stringify(vuln.rolePremises)}`)
  assert.deepEqual([...p[0]!.requiredRoles], ['admin'])
  assert.equal(p[0]!.file, 'src/server/routers/member-router.ts', 'premise binds the handler, not the helper file')
  assert.ok(vuln.rules.some(r => r.enclosingSymbol === 'removeMember' && r.role === 'admin'))

  const unguarded = modelOf({ 'src/lib/team-access.ts': tsHelper(false), 'src/server/routers/member-router.ts': tsHandler(imp) })
  assert.equal(unguarded.rolePremises.length, 0, 'helper without a role check => 0 premises')

  // Same helper name defined in a module the handler never imports: not reachable => no inherited guard.
  const unrelated = modelOf({
    'src/lib/team-access.ts': tsHelper(true),
    'src/server/routers/member-router.ts': tsHandler(`import { loadManageableTeam } from '../../lib/team-loader'`),
  })
  assert.equal(premisesFor(unrelated, 'removeMember').length, 0, 'unimported helper never resolves')

  // Ambiguous: two imported modules both define the name => skip (0-FP direction).
  const ambiguous = modelOf({
    'src/lib/team-access.ts': tsHelper(true), 'src/lib/team-access-v2/index.ts': tsHelper(true),
    'src/server/routers/member-router.ts': tsHandler(`${imp}\nimport * as v2 from '../../lib/team-access-v2'`),
  })
  assert.equal(premisesFor(ambiguous, 'removeMember').length, 0, 'ambiguous helper definitions never resolve')
})

test('1-hop imported helper role guard (Python) is extracted onto the calling view', () => {
  const helper = (guarded: boolean): string => [
    'from app.models import Membership',
    '',
    'def load_manageable_team(user, team_id):',
    '    membership = Membership.objects.get(user=user, team_id=team_id)',
    guarded ? "    if membership.role != 'admin':" : '    if membership is None:',
    '        raise PermissionDenied()',
    '    return membership.team',
  ].join('\n')
  const view = [
    'from app.services.authz import load_manageable_team',
    '',
    'def delete_team(request, team_id):',
    '    team = load_manageable_team(request.user, team_id)',
    '    team.delete()',
    '    return JsonResponse({})',
  ].join('\n')
  const vuln = modelOf({ 'app/services/authz.py': helper(true), 'app/views/teams.py': view })
  const p = premisesFor(vuln, 'delete_team')
  assert.equal(p.length, 1, `expected python callee-guard premise, got ${JSON.stringify(vuln.rolePremises)}`)
  assert.deepEqual([...p[0]!.requiredRoles], ['admin'])
  assert.equal(modelOf({ 'app/services/authz.py': helper(false), 'app/views/teams.py': view }).rolePremises.length, 0)
})
