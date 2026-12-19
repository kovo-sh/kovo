/**
 * NestJS declarative permission-flag extraction reads the TypeScript AST, not source text: decorators, controller classes,
 * policy constants and `requiredPermissionFlags` consumers inside comments or string literals never count, multi-line
 * decorators and cross-file policy constants still bind, and the shared string helpers (`topLevelItems`, `objectProp`,
 * `constObjects`, `staticFlagOf`) keep strings like `'http://x'` intact.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  constObjects,
  extractNestPermissionFlagHits,
  hasKeyConsumer,
  objectProp,
  staticFlagOf,
  topLevelItems,
} from '../src/server/discovery/audit/policy-nest-permission-flags.ts'

const READER = {
  rel: 'src/guards/reader.ts',
  text: 'export const read = (p: Policy) => p.requiredPermissionFlags\n',
}
const hitsOf = (...files: { rel: string; text: string }[]) =>
  extractNestPermissionFlagHits(files).flatMap(f => f.hits.map(h => ({ rel: f.rel, ...h })))

test('multi-line decorators with interleaved comments bind flags, route, line and method', () => {
  const text = [
    `@Controller('workspace')`,
    'export class WorkspaceController {',
    '  @Post(',
    "    'settings', // trailing comment",
    '  )',
    '  /* @UseGuards(NoopGuard()) */',
    '  @UseGuards(',
    '    AccessPolicyGuard({',
    '      // a comment inside the policy',
    '      requiredPermissionFlags: [PermissionFlagType.SECURITY, "billing:write"],',
    '      authPrincipals: { userSession: true, apiKey: false },',
    '    }),',
    '  )',
    '  public async update(@Body() body: Input) {}',
    '}',
  ].join('\n')
  const hits = hitsOf({ rel: 'src/ws.controller.ts', text }, READER)
  assert.equal(hits.length, 1)
  assert.equal(hits[0]!.route, 'POST /workspace/settings')
  assert.equal(hits[0]!.method, 'update')
  assert.equal(hits[0]!.line, 14)
  assert.deepEqual(hits[0]!.flags, ['SECURITY', 'billing:write'])
  assert.deepEqual(hits[0]!.authPrincipals, ['userSession'])
})

test('a policy constant defined in another file resolves; the word `class` in a comment never re-owns a method', () => {
  const policy = {
    rel: 'src/policies.ts',
    text: 'export const ADMIN_POLICY = Object.freeze({ requiredPermissionFlags: [Flag.ADMIN] } as const)\n',
  }
  const text = [
    '@UseGuards(PolicyGuard(ADMIN_POLICY))',
    '@Resolver(() => Workspace)',
    'export class WorkspaceResolver {',
    '  // this class handles workspace mutations',
    "  @Mutation(() => Workspace, { name: 'deleteWorkspace' })",
    '  remove() {}',
    '}',
  ].join('\n')
  const hits = hitsOf({ rel: 'src/ws.resolver.ts', text }, policy, READER)
  assert.equal(hits.length, 1)
  assert.deepEqual(hits[0]!.flags, ['ADMIN'])
  assert.equal(hits[0]!.gql?.kind, 'mutation')
  assert.equal(hits[0]!.gql?.decoArgs, "() => Workspace, { name: 'deleteWorkspace' }")
})

test('0 FP: commented-out / string-embedded guards, comment-only consumers and opt-out guards bind nothing', () => {
  const guarded = (guard: string) =>
    `@Controller('a')\nexport class A {\n  @Get('x')\n  @UseGuards(${guard})\n  list() {}\n}\n`
  const ctrl = {
    rel: 'src/a.controller.ts',
    text: guarded('PolicyGuard({ requiredPermissionFlags: [F.X] })'),
  }
  // Consumer evidence only inside a comment / string: the key is never read back.
  const fakeReaders = [
    { rel: 'src/r1.ts', text: '// policy.requiredPermissionFlags is read elsewhere\n' },
    { rel: 'src/r2.ts', text: "const doc = 'policy.requiredPermissionFlags'\n" },
  ]
  assert.deepEqual(hitsOf(ctrl, ...fakeReaders), [])
  assert.equal(
    hitsOf(ctrl, READER).length,
    1,
    'positive control: a real member-access reader binds',
  )
  const commented = {
    rel: 'src/b.controller.ts',
    text: "export class B {\n  // @UseGuards(PolicyGuard({ requiredPermissionFlags: [F.X] }))\n  @Get('x')\n  list() {}\n}\n",
  }
  const inString = {
    rel: 'src/c.controller.ts',
    text: "export class C {\n  @Get('@UseGuards(PolicyGuard({ requiredPermissionFlags: [F.X] }))')\n  list() {}\n}\n",
  }
  assert.deepEqual(hitsOf(commented, inString, READER), [])
  const optOut = {
    rel: 'src/d.controller.ts',
    text: guarded('NoPermissionGuard({ requiredPermissionFlags: [F.X] })'),
  }
  assert.deepEqual(hitsOf(optOut, READER), [])
})

test('hasKeyConsumer: destructuring assignment and for-of patterns read the key; an alias name alone does not', () => {
  const k = 'requiredPermissionFlags'
  assert.equal(
    hasKeyConsumer([{ text: 'let f; ({ requiredPermissionFlags: f } = policy)' }], k),
    true,
  )
  assert.equal(
    hasKeyConsumer([{ text: 'for (const { requiredPermissionFlags } of policies) {}' }], k),
    true,
  )
  assert.equal(
    hasKeyConsumer([{ text: 'const { other: requiredPermissionFlags } = policy' }], k),
    false,
  )
})

test('string helpers: comments stripped by the TS scanner, strings and templates kept whole', () => {
  assert.deepEqual(topLevelItems(" 'http://x' /* c */, `a${'{'}b` // tail\n, [1, 2]"), [
    "'http://x'",
    "`a${'{'}b`",
    '[1, 2]',
  ])
  assert.equal(objectProp("{ a: 1, 'b': { c: 2 } /* note */ }", 'b'), '{ c: 2 }')
  assert.equal(objectProp('{ ...rest, b }', 'b'), undefined)
  const consts = constObjects(
    '// const FAKE = { x: 1 }\nconst REAL: Record<K, () => void> = { y: 2 } as const\n',
  )
  assert.deepEqual([...consts.entries()], [['REAL', ['{ y: 2 }']]])
  assert.equal(staticFlagOf('Flag.Group.X'), 'X')
  assert.equal(staticFlagOf("'scope:verb'"), 'scope:verb')
  for (const dynamic of ['flag.X', 'Flag?.X', 'Flag[x]', '`t`', 'f(Flag.X)', 'Flag.X)'])
    assert.equal(staticFlagOf(dynamic), undefined, dynamic)
})
