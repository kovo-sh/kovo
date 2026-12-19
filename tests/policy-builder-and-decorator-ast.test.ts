/**
 * Builder / decorator AST parity: `collectBuilderGuardRoles`, `builderGuardHits`, `decoratorArgSpanLines` and
 * `multiLineUseGuardsSpans` read the `typescript-v6` AST, so real definitions / chains / decorators keep their credit while
 * comment- and string-embedded look-alikes never define a builder, chain on one, or open a decorator span (IR <= regex).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  builderGuardHits,
  collectBuilderGuardRoles,
} from '../src/server/discovery/audit/policy-builder-guards.ts'
import {
  decoratorArgSpanLines,
  multiLineUseGuardsSpans,
} from '../src/server/discovery/audit/policy-decorator-spans.ts'

/** Line guard detector stub: an explicit `role !== 'ADMIN'` deny is an admin guard. */
const guardRolesAt = (text: string): readonly string[] =>
  text.includes(`role !== 'ADMIN'`) ? ['admin'] : []
const helperRoles = (name: string): readonly string[] | undefined =>
  name === 'requireAdmin' ? ['admin'] : undefined
const rank = (roles: readonly string[]): string[] => [...new Set(roles)].sort()

const TRPC = [
  `export const protectedProcedure = t.procedure.use(enforceUserIsAuthed)`,
  `export const adminProcedure = protectedProcedure.use(({ ctx, next }) => {`,
  `  if (ctx.user.role !== 'ADMIN') throw new TRPCError({ code: 'FORBIDDEN' })`,
  `  return next()`,
  `})`,
  `export const staffProcedure = t.procedure`,
  `  .use(requireAdmin)`,
  `export const roleProcedure = (allowed: Role[]) =>`,
  `  t.procedure.use(({ ctx, next }) => {`,
  `    if (!allowed.includes(ctx.user.role)) throw new TRPCError({ code: 'FORBIDDEN' })`,
  `    return next()`,
  `  })`,
  // comment / string look-alikes: never a definition, never a `.use()` chain
  `const doc = \``,
  `const ghostProcedure = t.procedure.use(requireAdmin)`,
  `\``,
  `const note = 'x.use(requireAdmin)'`,
  `/* const blockProcedure = t.procedure.use(requireAdmin) */`,
].join('\n')

test('builder roles come from AST definitions; template / string / comment look-alikes define nothing', () => {
  const out = collectBuilderGuardRoles(
    [{ rel: 'src/server/trpc.ts', ext: '.ts', text: TRPC }],
    guardRolesAt,
    helperRoles,
    rank,
  )
  assert.deepEqual(Object.fromEntries(out.roles), {
    adminProcedure: ['admin'],
    staffProcedure: ['admin'],
  })
  assert.deepEqual([...out.factories], ['roleProcedure'])
  assert.equal(out.truncatedDefinitions, 0)
  for (const ghost of ['doc', 'ghostProcedure', 'note', 'blockProcedure', 'protectedProcedure'])
    assert.ok(!out.roles.has(ghost) && !out.factories.has(ghost), ghost)
})

test('non-script files are never parsed as builders', () => {
  const out = collectBuilderGuardRoles(
    [{ rel: 'src/server/trpc.py', ext: '.py', text: TRPC }],
    guardRolesAt,
    helperRoles,
    rank,
  )
  assert.equal(out.roles.size + out.factories.size, 0)
})

test('builder hits need a real chain receiver or one-line factory call inside the unit', () => {
  const file = 'src/server/routers/project.ts'
  const text = [
    `export const projectRouter = router({`, // 1
    `  archive: adminProcedure`, // 2
    `    .input(z.object({ id: z.string() }))`, // 3
    `    .mutation(async ({ ctx }) => 1),`, // 4
    `  list: protectedProcedure.query(async () => {`, // 5
    `    // adminProcedure.mutation(...) is only a comment`, // 6
    `    return 'adminProcedure.query'`, // 7
    `  }),`, // 8
    `  wipe: p.adminProcedure.mutation(async () => 1),`, // 9
    `  grant: roleProcedure(['ADMIN']).mutation(async () => 1),`, // 10
    `  note: () => roleProcedure(['ADMIN']),`, // 11
    `})`, // 12
  ].join('\n')
  const unit = (name: string, start: number, end: number) => ({
    name,
    file,
    start,
    end,
    tokens: new Set(['adminProcedure', 'roleProcedure', 'protectedProcedure']),
  })
  const units = [
    unit('archive', 2, 4),
    unit('list', 5, 8),
    unit('wipe', 9, 9),
    unit('grant', 10, 10),
    unit('note', 11, 11),
  ]
  const { byUnit, receivers } = builderGuardHits(
    units,
    new Map([[file, text]]),
    new Map([['adminProcedure', ['admin']]]),
    new Set(['roleProcedure']),
    args => (args.includes(`'ADMIN'`) ? ['admin'] : []),
  )
  const hits = Object.fromEntries(
    [...byUnit].map(([u, hs]) => [u.name, hs.map(h => `${h.ref}@${h.line}`)]),
  )
  assert.deepEqual(hits, {
    archive: ['adminProcedure@2'],
    wipe: ['adminProcedure@9'],
    grant: ['roleProcedure@10'],
  })
  assert.deepEqual([...receivers].sort(), ['adminProcedure', 'roleProcedure'])
})

const CONTROLLER = [
  `@Controller('projects')`, // 0
  `export class ProjectController {`, // 1
  `  // @UseGuards(`, // 2
  `  //   RolesGuard,`, // 3
  `  // )`, // 4
  `  @UseGuards(`, // 5
  `    AccessPolicyGuard({`, // 6
  `      flags: ['ADMIN'], // owner`, // 7
  `    }),`, // 8
  `  )`, // 9
  `  @Patch(':id')`, // 10
  `  update(@Body(`, // 11
  `    new ValidationPipe(),`, // 12
  `  ) body: Dto) {`, // 13
  '    const t = `', // 14: a template literal, never a decorator
  `  @UseGuards(`, // 15
  `    RolesGuard,`, // 16
  `  )`, // 17
  '`', // 18
  `    return t`, // 19
  `  }`, // 20
  `}`, // 21
].join('\n')

test('decorator argument spans come from leading TS Decorator nodes only', () => {
  const lines = CONTROLLER.split('\n')
  const marked = [...decoratorArgSpanLines(lines)].flatMap((v, i) => (v ? [i] : []))
  assert.deepEqual(marked, [6, 7, 8, 9])
  assert.deepEqual(multiLineUseGuardsSpans(lines, 0, lines.length), [
    { line: 5, text: `@UseGuards( AccessPolicyGuard({ flags: ['ADMIN'], }), )` },
  ])
  assert.deepEqual(multiLineUseGuardsSpans(lines, 6, lines.length), [])
})
