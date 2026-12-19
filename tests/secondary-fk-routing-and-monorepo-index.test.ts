/**
 * Conversion seam for split-file tRPC role premises (control vs. variant, the clean twin leaves no lead at 0 FP):
 * split-file tRPC router keys (`updateMember: updateTeamMemberRoute`) bind policy premises and missing-guard leads to
 * the exact `POST /api/trpc/<router>.<key>` operation key.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { extractPolicyModel } from '../src/server/discovery/audit/policy-model-extractor.ts'

function tempRepo(t: test.TestContext, files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-secfk-mono-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

function trpcRepo(t: test.TestContext, updateBase: string): string {
  const proc = (name: string, base: string, body: string): string =>
    [
      `import { ${base} } from '../trpc'`,
      `export const ${name} = ${base}.input(z.object({ id: z.string() })).mutation(async ({ ctx, input }) => {`,
      `  ${body}`,
      '})',
    ].join('\n')
  return tempRepo(t, {
    'packages/trpc/server/trpc.ts': [
      'export const protectedProcedure = t.procedure.use(enforceUserIsAuthed)',
      'export const adminProcedure = protectedProcedure.use(({ ctx, next }) => {',
      "  if (ctx.user.role !== 'ADMIN') throw new TRPCError({ code: 'FORBIDDEN' })",
      '  return next()',
      '})',
    ].join('\n'),
    'packages/trpc/server/router.ts': [
      "import { teamRouter } from './team-router/router'",
      'export const appRouter = router({ team: teamRouter })',
    ].join('\n'),
    'packages/trpc/server/team-router/router.ts': [
      "import { deleteTeamRoute } from './delete-team'",
      "import { updateTeamMemberRoute } from './update-team-member'",
      'export const teamRouter = router({',
      '  updateMember: updateTeamMemberRoute,',
      '  delete: deleteTeamRoute,',
      '})',
    ].join('\n'),
    'packages/trpc/server/team-router/delete-team.ts': proc(
      'deleteTeamRoute',
      'adminProcedure',
      'return ctx.db.team.delete({ where: { id: input.id } })',
    ),
    'packages/trpc/server/team-router/update-team-member.ts': proc(
      'updateTeamMemberRoute',
      updateBase,
      "return ctx.db.member.update({ where: { id: input.id }, data: { role: 'ADMIN' } })",
    ),
  })
}

test('split-file tRPC router keys bind role premises / leads to POST /api/trpc/<router>.<key> (clean twin leaves no lead)', t => {
  const vuln = trpcRepo(t, 'protectedProcedure')
  const hints = extractPolicyModel({ repoRoot: vuln }).missingGuardLeads.map(l => l.routeHint)
  assert.ok(hints.includes('POST /api/trpc/team.updateMember'), JSON.stringify(hints))
  assert.ok(
    !hints.includes('POST /api/trpc/team.updateTeamMember'),
    'file-export name is not the served key',
  )

  const clean = trpcRepo(t, 'adminProcedure')
  const model = extractPolicyModel({ repoRoot: clean })
  assert.equal(model.missingGuardLeads.length, 0)
  assert.ok(
    model.rolePremises.some(
      p =>
        p.kind === 'whitebox_guard_premise' &&
        p.operationHint === 'POST /api/trpc/team.updateMember',
    ),
    JSON.stringify(model.rolePremises),
  )
})
