import assert from 'node:assert/strict'
import test from 'node:test'
import { buildConstRoleMapIndex } from '../src/server/discovery/audit/policy-const-role-maps.ts'
import { buildMountPrefixResolver } from '../src/server/discovery/audit/policy-framework-prefixes.ts'
import { hasAuthnMarker } from '../src/server/discovery/audit/policy-guard-tiers.ts'
import { collectMixinFactoryVerdicts } from '../src/server/discovery/audit/policy-mixin-guard-factories.ts'
import { collectCalleeGuards } from '../src/server/discovery/audit/policy-callee-guards.ts'
import { unresolvedCallCandidates } from '../src/server/discovery/audit/policy-unresolved-callers.ts'
import { collectTrpcRouterKeys } from '../src/server/discovery/audit/trpc-router-keys.ts'

test('tRPC composes multiline router calls and barrel exports without treating source text as exports', () => {
  const keys = collectTrpcRouterKeys([
    {
      rel: 'src/catalog.ts',
      text: [
        'export default t . /* builder */ router',
        '  ({ list: listEntries, nested: { item: readEntry } })',
      ].join('\n'),
    },
    { rel: 'src/other.ts', text: 'export default t.router({ ping: pingOther })' },
    {
      rel: 'src/index.ts',
      text: [
        "/* export { default as catalogRouter } from './other' */",
        "const doc = `export { default as catalogRouter } from './other'`",
        "export { type default as catalogRouter } from './other'",
        'export {',
        '  default /* value */ as catalogRouter,',
        "} from './catalog'",
      ].join('\n'),
    },
    {
      rel: 'src/app.ts',
      text: [
        "import { catalogRouter } from './index'",
        'const nested = createTRPCRouter /* definition */ ({ catalog: catalogRouter })',
        'export default t . mergeRouters /* composition */ (nested)',
        'const doc = `const ghostRouter = router({ ghost: ghostProcedure })`',
        '// const pretendRouter = router({ pretend: pretendProcedure })',
      ].join('\n'),
    },
  ])
  assert.deepEqual([...keys].sort(), [
    ['listEntries', 'catalog.list'],
    ['pingOther', 'other.ping'],
    ['readEntry', 'catalog.nested.item'],
  ])
})

test('const role maps resolve typed and frozen arrays and ignore lookalike declarations and role comments', () => {
  const index = buildConstRoleMapIndex(
    [
      {
        rel: 'roles.ts',
        text: [
          '/* const PRIVILEGED = [Role.MEMBER] */',
          'const doc = `const PRIVILEGED = [Role.MEMBER]; const GHOST = [Role.ADMIN]`',
          'const PRIVILEGED: ReadonlyArray<',
          '  Role',
          '> = Object.freeze([',
          '  Role /* MEMBER */ . ADMIN,',
          ']) satisfies readonly Role[]',
          'const MAP: Record<',
          '  string, readonly Role[]',
          '> = Object.freeze({',
          '  READ: PRIVILEGED,',
          '  WRITE: ([Role.OWNER] as readonly Role[]),',
          '  MIXED: [Role.ADMIN, Role.MEMBER],',
          '  SPREAD: [...PRIVILEGED],',
          '  DYNAMIC: [getRole(Role.ADMIN)],',
          '  COMMENT: [Role /* ADMIN */ . UNKNOWN],',
          '})',
          'const OVERRIDDEN = { READ: [Role.ADMIN], ...otherRoles }',
          'const AMBIGUOUS = [Role.ADMIN]',
        ].join('\n'),
      },
      { rel: 'other.ts', text: 'const AMBIGUOUS = loadRoles()' },
    ],
    {
      rolesInArgs: text =>
        ['admin', 'owner', 'member'].filter(role => text.toLowerCase().includes(role)),
      privRoles: roles => roles.filter(role => role !== 'member'),
    },
  )
  assert.deepEqual(index.lookup('PRIVILEGED'), { file: 'roles.ts', roles: ['admin'] })
  assert.deepEqual(index.lookup('MAP', 'READ'), { file: 'roles.ts', roles: ['admin'] })
  assert.deepEqual(index.lookup('MAP', 'WRITE'), { file: 'roles.ts', roles: ['owner'] })
  for (const key of ['MIXED', 'SPREAD', 'DYNAMIC', 'COMMENT'])
    assert.equal(index.lookup('MAP', key), null, key)
  assert.equal(index.lookup('OVERRIDDEN', 'READ'), null)
  assert.equal(index.lookup('GHOST'), null)
  assert.equal(index.lookup('AMBIGUOUS'), null)
})

test('mixin guard factories bind multiline parenthesized arrows and skip fake declarations', () => {
  const text = [
    '/* const Gate = () => mixin(class { canActivate() { return false } }) */',
    'const doc = `const Ghost = () => mixin(class { canActivate() { return true } })`',
    'export const Gate = <T extends Record<string, unknown>>(',
    '  { predicate = () => true }: Args<T>,',
    '): Type<CanActivate> => (',
    '  mixin /* factory */ (class implements CanActivate {',
    '    canActivate() { return true }',
    '  })',
    ')',
  ].join('\n')
  assert.deepEqual(
    [...collectMixinFactoryVerdicts([{ rel: 'gate.ts', text }])],
    [['Gate', { verdict: 'vacuous', admin: false, tenant: false }]],
  )
})

test('Nest mount bindings use calls and literals and ignore comments and strings', () => {
  const resolve = buildMountPrefixResolver([
    {
      rel: 'src/main.ts',
      text: [
        "// app.setGlobalPrefix('ignored')",
        'const doc = "app.setGlobalPrefix(unknown)"',
        'app . /* config */ setGlobalPrefix(',
        "  '/rest/',",
        '  { exclude: [ { path: `health/(.*)`, method: RequestMethod.GET } ] },',
        ')',
        'const routes = [',
        "  { path: 'admin', children: [{ path: 'reports', module: ReportModule }] },",
        '] satisfies Routes',
        'RouterModule . register(/* configured routes */ routes)',
        '@nest . Module /* metadata */ ({ controllers: [ReportController] })',
        'class ReportModule {}',
      ].join('\n'),
    },
  ])
  assert.equal(resolve('src/controller.ts', 'ReportController', 'daily'), 'rest/admin/reports')
  assert.equal(resolve('src/health.ts', 'HealthController', 'health/status'), '')
})

const callSitesOf = (lines: readonly string[], start = 1, end = lines.length) => {
  const unit = { file: 'handler.ts', handlerLike: true, start, end }
  return unresolvedCallCandidates([unit], {
    source: () => lines.join('\n'),
    distinctive: () => true,
    fieldTypeOf: (_, field) => (field === 'service' ? 'RecordService' : undefined),
  }).get(unit)
}

test('statement calls are parsed from multiline expressions without descending into conditional statements', () => {
  const lines = [
    'class Handler {',
    '  async handle(id: string) {',
    '    /*',
    '    legacyCheck()',
    '    */',
    '    const doc = `',
    '      ignoredCheck()',
    '    `',
    '    const {',
    '      id,',
    '      name,',
    '    } = await (permissions /* boundary */ . verifyPolicy(id)).details()',
    '    if (id) skipCheck()',
    '    maybe?.optionalCheck()',
    '    return (this.service',
    '      .resolveRecord<T>(id))',
    '  }',
    '}',
  ]
  assert.deepEqual(callSitesOf(lines, 2, 17), {
    kind: 'parsed',
    sites: [
      { local: 'permissions', callee: 'verifyPolicy' },
      { local: 'RecordService', callee: 'resolveRecord' },
    ],
  })
})

// pmr-5d43565cd2a2: a guard clause or a multi-line call in the unit body never hides a later statement-level call.
test('unresolved-callee fence reads statement calls from the unit body, not dropped-bracket line fragments', () => {
  const source = [
    "import { externalHelper } from '@out-of-walk/service'",
    'function recordAuditEntry(id: string) { return id }',
    'export async function guardClause(id: string) {',
    '  if (!id) {',
    "    throw new Error('missing')",
    '  }',
    '  await externalHelper(id)',
    '}',
    'export async function multilineCall(id: string) {',
    '  await recordAuditEntry(',
    '    id,',
    '  )',
    '  await externalHelper(id)',
    '}',
  ]
  const unit = (name: string, start: number, end: number) => ({
    name,
    file: 'src/handler.ts',
    lang: 'typescript',
    routeHint: `POST /${name}`,
    handlerLike: true,
    tokens: new Set<string>(),
    guards: [],
    start,
    end,
  })
  const units = [unit('guardClause', 3, 8), unit('multilineCall', 9, 14)]
  const id = (r: readonly string[]): string[] => [...r]
  const fileText = new Map([['src/handler.ts', source.join('\n')]])
  const { unresolvedCallers } = collectCalleeGuards(units, fileText, id, id)
  assert.deepEqual(
    units.filter(u => unresolvedCallers.has(u)).map(u => u.name),
    ['guardClause', 'multilineCall'],
  )
  assert.deepEqual(callSitesOf(source, 9, 14), {
    kind: 'parsed',
    sites: [
      { local: 'recordAuditEntry', callee: 'recordAuditEntry' },
      { local: 'externalHelper', callee: 'externalHelper' },
    ],
  })
})

// pmr-e927f9f3e672 + pmr-5d43565cd2a2: locating the unit body never degrades silently into a parsed unit with no calls.
// A wrapper callback followed by a multi-line trailing argument closes before the unit's last line; a guard clause or a
// multi-line call never hides a later statement-level call; a span with no function body fails closed as unparsed.
test('unresolved-callee fence locates wrapper callbacks with trailing arguments and fails closed without a body', () => {
  const source = [
    "import { withAuth } from './auth'",
    "import { externalHelper } from '@out-of-walk/service'",
    'export const POST = withAuth(async (req: Request) => {',
    '  await externalHelper(req)',
    '}, {',
    "  scope: 'records',",
    '})',
    'export async function guardClause(id: string) {',
    '  if (!id) {',
    "    throw new Error('missing')",
    '  }',
    '  await externalHelper(id)',
    '}',
    'export const GET = withAuth(',
    '  externalHelper,',
    ')',
  ]
  const unit = (name: string, start: number, end: number) => ({
    name,
    file: 'src/route.ts',
    lang: 'typescript',
    routeHint: `POST /${name}`,
    handlerLike: true,
    tokens: new Set<string>(),
    guards: [],
    start,
    end,
  })
  const units = [unit('POST', 3, 7), unit('guardClause', 8, 13), unit('GET', 14, 16)]
  const id = (r: readonly string[]): string[] => [...r]
  const fileText = new Map([['src/route.ts', source.join('\n')]])
  const { unresolvedCallers } = collectCalleeGuards(units, fileText, id, id)
  assert.deepEqual(
    units.filter(u => unresolvedCallers.has(u)).map(u => u.name),
    ['POST', 'guardClause', 'GET'],
  )
  assert.deepEqual(callSitesOf(source, 3, 7), {
    kind: 'parsed',
    sites: [{ local: 'externalHelper', callee: 'externalHelper' }],
  })
  assert.deepEqual(callSitesOf(source, 14, 16), { kind: 'unparsed' })
})

test('a parse error inside the unit body fails closed as unparsed (never cleanly unguarded)', () => {
  const lines = ['export async function broken(id) {', '  await helperCall(id', '  return id', '}']
  assert.deepEqual(callSitesOf(lines), { kind: 'unparsed' })
  const clean = ['export async function clean(id) {', '  return id', '}']
  assert.equal(callSitesOf(clean), undefined)
})

test('class authn markers come from the enclosing AST header, with no sibling member leakage', () => {
  const marker = /\bAuthGuard\b/
  const lines = [
    'class Controller {',
    '  private validate = (',
    '    input: Input,',
    '  ) => AuthGuard(input)',
    '  handler() {}',
    '}',
    '@UseGuards(AuthGuard)',
    'class Protected {',
    '  handler() {}',
    '}',
    '@Label("AuthGuard")',
    'class LabelOnly {',
    '  handler() {}',
    '}',
  ]
  const hasMarker = (cls: string, start: number): boolean =>
    hasAuthnMarker(marker, lines, {
      lang: 'typescript',
      file: 'controller.ts',
      cls,
      deco: start,
      start,
      end: start,
    })
  assert.equal(hasMarker('Controller', 5), false)
  assert.equal(hasMarker('Protected', 9), true)
  assert.equal(hasMarker('LabelOnly', 13), false)
})
