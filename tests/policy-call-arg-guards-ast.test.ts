/**
 * Role-set call-argument guards read from the `typescript-v6` AST (hermetic, <5s). Every fixture pins the verdict the
 * retired bracket-balancing regex scanner produced (credit-side parity: the AST never grants a guard the regex did not),
 * keeps its clean twin (0 FP), and holds wrapper forwarding at `MAX_FORWARD_DEPTH = 2` (a third wrapper level never
 * guards, pinned by the depth-2 / depth-3 fixtures). Strings and comments never decide a verdict.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import ts from 'typescript-v6'
import {
  collectCallArgRoleGuards,
  type CallArgRoleTools,
  type CallArgUnitLike,
} from '../src/server/discovery/audit/policy-call-arg-guards.ts'

const ROLE_WORDS = new Map([
  ['owner', 'owner'],
  ['admin', 'admin'],
  ['manager', 'manager'],
  ['member', 'member'],
  ['viewer', 'viewer'],
])
const TOOLS: CallArgRoleTools = {
  rolesInArgs: text =>
    [...text.matchAll(/[A-Za-z]+/g)]
      .map(m => ROLE_WORDS.get(m[0].toLowerCase()))
      .filter((r): r is string => r !== undefined),
  privRoles: roles => roles.filter(r => r !== 'member' && r !== 'viewer'),
  deniesAuthz: s => /forbidden|unauthorized|authorizationerror|\b40[13]\b/i.test(s),
}

/** One unit per top-level function / arrow-const declaration and class method (1-based spans). */
function unitsOf(rel: string, text: string): CallArgUnitLike[] {
  const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true)
  const line = (pos: number): number => sf.getLineAndCharacterOfPosition(pos).line + 1
  const out: CallArgUnitLike[] = []
  const add = (name: string, node: ts.Node): void => {
    const start = line(node.getStart(sf))
    out.push({ name, file: rel, deco: start, start, end: line(node.end) })
  }
  for (const st of sf.statements) {
    if (ts.isFunctionDeclaration(st) && st.name) add(st.name.text, st)
    else if (ts.isVariableStatement(st)) {
      for (const d of st.declarationList.declarations)
        if (ts.isIdentifier(d.name) && d.initializer) add(d.name.text, st)
    } else if (ts.isClassDeclaration(st)) {
      for (const m of st.members)
        if (ts.isMethodDeclaration(m) && ts.isIdentifier(m.name)) add(m.name.text, m)
    }
  }
  return out
}

/** Guards as `unit@line:roles:text` rows (sorted), over every `.ts` fixture file. */
function guardsOf(files: Readonly<Record<string, string>>): string[] {
  const list = Object.entries(files).map(([rel, text]) => ({ rel, ext: '.ts', text }))
  const units = list.flatMap(f => unitsOf(f.rel, f.text))
  const rows: string[] = []
  for (const [u, gs] of collectCallArgRoleGuards(list, units, TOOLS))
    for (const g of gs) rows.push(`${u.name}@${g.line}:${g.roles.join('|')}:${g.text}`)
  return rows.sort()
}

const HELPERS = [
  `export async function assertRoles(roles: string[]) {`,
  `  if (!roles.includes(await currentRole())) throw new ForbiddenError('forbidden')`,
  `}`,
  `export async function validateRoles(roles: string[]) {`,
  `  if (!roles.length) throw new ValidationError('empty')`,
  `}`,
  `export async function assertAccess({ userId, access }: AccessArgs) {`,
  `  if (!(await allowed(userId, access))) throw new ForbiddenError('forbidden')`,
  `}`,
  `export function isRoleIn(role: string, roles: string[]): boolean {`,
  `  return roles.includes(role)`,
  `}`,
  `export const requireRoleIn = (opts: { allowedRoles: string[] }) => async ({ ctx, next }: Mw) => {`,
  `  if (!opts.allowedRoles.includes(ctx.role)) throw new TRPCError({ code: 'FORBIDDEN' })`,
  `  return next()`,
  `}`,
  `export async function wrapOne(roles: string[]) {`,
  `  await assertRoles(roles)`,
  `}`,
  `export async function wrapTwo(roles: string[]) {`,
  `  return wrapOne(roles)`,
  `}`,
  `export async function wrapThree(roles: string[]) {`,
  `  await wrapTwo(roles)`,
  `}`,
  `export async function wrapWrongSlot(userId: string, roles: string[]) {`,
  `  return assertRoles([userId])`,
  `}`,
  `export async function wrapKey({ userId, allowedRoles }: KeyArgs) {`,
  `  await assertRoles(allowedRoles)`,
  `}`,
  `export const wrapArrow = (roles: string[]) => assertRoles(roles)`,
  `export async function wrapConditional(flag: boolean, roles: string[]) {`,
  `  await assertRoles(flag ? roles : [])`,
  `}`,
  `export async function wrapAssigned(roles: string[]) {`,
  `  const ok = assertRoles(roles)`,
  `  return ok`,
  `}`,
  `export const ADMIN_ROLES = ['owner', 'admin']`,
  `export const TEAM_PERMS = { MANAGE: ['owner', 'admin'], READ: ['owner', 'member'] }`,
].join('\n')

const handler = (body: string[]): string =>
  [`export async function handle(req: Req, res: Res) {`, ...body.map(l => `  ${l}`), `}`].join('\n')

/** [fixture name, handler body, guards the regex scanner produced on it]. */
const CASES: ReadonlyArray<readonly [string, string[], readonly string[]]> = [
  [
    'multi-line keyed role set in a discarded deny-backed call',
    [
      `await assertAccess({`,
      `  userId: req.user.id,`,
      `  access: [{ roles: ['owner', 'manager'] }],`,
      `})`,
    ],
    ['handle@4:owner|manager:assertAccess(..)'],
  ],
  [
    'OR of grant paths (a sibling element without a role-set key) restricts nobody',
    [`await assertAccess({ userId, access: [{ roles: ['owner'] }, { team: 't1' }] })`],
    [],
  ],
  [
    'member in the allow set never guards',
    [`await assertAccess({ access: [{ roles: ['owner', 'member'] }] })`],
    [],
  ],
  [
    'write payload key never guards',
    [`await assertAccess({ userId, data: { allowedRoles: ['owner', 'admin'] } })`],
    [],
  ],
  [
    'assigned result never guards',
    [`const ok = await assertAccess({ access: [{ roles: ['owner'] }] })`],
    [],
  ],
  [
    'negated if with an authz deny consequent',
    [`if (!isRoleIn(req.user.role, ['owner', 'manager'])) throw new ForbiddenError('no')`],
    ['handle@2:owner|manager:isRoleIn(..)'],
  ],
  [
    'negated if with a validation consequent is input checking',
    [`if (!isRoleIn(req.body.role, ['owner', 'manager'])) throw new ValidationError('bad role')`],
    [],
  ],
  [
    'negated if over a multi-line block consequent',
    [
      `if (!isRoleIn(req.user.role, ['owner', 'admin'])) {`,
      `  return res.status(403).json({})`,
      `}`,
    ],
    ['handle@2:owner|admin:isRoleIn(..)'],
  ],
  [
    'a comment inside the negated condition never shapes it',
    [`if (!isRoleIn(req.user.role, ['owner', 'admin'] /* ) */)) throw new ForbiddenError('no')`],
    ['handle@2:owner|admin:isRoleIn(..)'],
  ],
  [
    'a negated call widened by `||` is not a negated guard (the regex credited it: IR < regex)',
    [
      `if (!isRoleIn(req.user.role, ['owner', 'admin']) || req.user.ok) throw new ForbiddenError('no')`,
    ],
    [],
  ],
  [
    'positional array to a direct deny helper',
    [`await assertRoles(['owner', 'admin'])`],
    ['handle@2:owner|admin:assertRoles(..)'],
  ],
  ['positional array to a validation-only helper', [`await validateRoles(['owner', 'admin'])`], []],
  [
    'returned call to a deny helper',
    [`return assertRoles(['owner', 'admin'])`],
    ['handle@2:owner|admin:assertRoles(..)'],
  ],
  [
    'unresolved helper never guards',
    [`await externalCheck({ allowedRoles: ['owner', 'admin'] })`],
    [],
  ],
  [
    'depth 1 wrapper forwards the role slot',
    [`await wrapOne(['owner', 'admin'])`],
    ['handle@2:owner|admin:wrapOne(..)'],
  ],
  [
    'depth 2 wrapper forwards the role slot',
    [`await wrapTwo(['owner', 'admin'])`],
    ['handle@2:owner|admin:wrapTwo(..)'],
  ],
  [
    'depth 3 wrapper stays unguarded (MAX_FORWARD_DEPTH = 2)',
    [`await wrapThree(['owner', 'admin'])`],
    [],
  ],
  [
    'wrapper forwarding another slot never guards',
    [`await wrapWrongSlot(req.user.id, ['owner', 'admin'])`],
    [],
  ],
  [
    'destructured key forwarding',
    [`await wrapKey({ userId: req.user.id, allowedRoles: ['owner', 'admin'] })`],
    ['handle@2:owner|admin:wrapKey(..)'],
  ],
  [
    'concise arrow wrapper',
    [`await wrapArrow(['owner', 'admin'])`],
    ['handle@2:owner|admin:wrapArrow(..)'],
  ],
  ['conditional forwarding', [`await wrapConditional(true, ['owner', 'admin'])`], []],
  ['assigned forwarding', [`await wrapAssigned(['owner', 'admin'])`], []],
  ['role set spelled in a string', [`await assertRoles(JSON.parse("['owner', 'admin']"))`], []],
  [
    'role set spelled in a comment',
    [`// await assertRoles(['owner', 'admin'])`, `await audit(req)`],
    [],
  ],
  [
    'dead code after an unconditional exit',
    [`return res.json({})`, `await assertRoles(['owner', 'admin'])`],
    [],
  ],
  [
    'where filter over a privileged constant',
    [`await db.team.findMany({ where: { role: { in: ADMIN_ROLES } } })`],
    ['handle@2:owner|admin:role: ADMIN_ROLES'],
  ],
  [
    'where filter over a constant map lookup',
    [`await db.team.findMany({ where: { roles: TEAM_PERMS['MANAGE'] } })`],
    ['handle@2:owner|admin:roles: TEAM_PERMS[MANAGE]'],
  ],
  [
    'write payload over a privileged constant',
    [`await db.team.create({ data: { role: { in: ADMIN_ROLES } } })`],
    [],
  ],
  [
    'discarded guard call over a constant map',
    [`await checkAccess({ userId, roles: TEAM_PERMS.MANAGE })`],
    ['handle@2:owner|admin:roles: TEAM_PERMS[MANAGE]'],
  ],
  [
    'parameter-rooted call is a response, not a guard',
    [`res.json({ roles: TEAM_PERMS.MANAGE })`],
    [],
  ],
  [
    'member-tier constant never guards',
    [`await checkAccess({ userId, roles: TEAM_PERMS['READ'] })`],
    [],
  ],
  [
    'negated constant includes with an authz deny',
    [`if (!ADMIN_ROLES.includes(req.user.role)) throw new ForbiddenError('no')`],
    ['handle@2:owner|admin:ADMIN_ROLES.includes(..)'],
  ],
  [
    'negated constant includes with a validation error',
    [`if (!ADMIN_ROLES.includes(req.body.role)) throw new ValidationError('bad')`],
    [],
  ],
]

describe('policy call-arg guards on the typescript-v6 AST', () => {
  for (const [name, body, want] of CASES) {
    it(name, () => {
      assert.deepEqual(guardsOf({ 'app/helpers.ts': HELPERS, 'app/route.ts': handler(body) }), [
        ...want,
      ])
    })
  }

  it('tRPC `.use(helper({ allowedRoles }))` across lines guards; `.meta(..)` never does', () => {
    const router = [
      `export const removeTeam = protectedProcedure`,
      `  .use(`,
      `    requireRoleIn({`,
      `      allowedRoles: ['owner', 'admin'],`,
      `    }),`,
      `  )`,
      `  .mutation(async () => {})`,
      `export const renameTeam = protectedProcedure.meta({ allowedRoles: ['owner', 'admin'] }).mutation(async () => {})`,
    ].join('\n')
    assert.deepEqual(guardsOf({ 'app/helpers.ts': HELPERS, 'app/router.ts': router }), [
      'removeTeam@4:owner|admin:requireRoleIn(..)',
    ])
  })
})
