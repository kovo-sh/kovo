/**
 * Policy unit parser structure contract: TypeScript / JavaScript units, classes, tRPC routers, GraphQL operation
 * decorators and `'use server'` directives come from the TypeScript compiler AST, so multi-line signatures, nested
 * braces, decorator arguments, comments and string / template literals never forge or hide a handler unit. Each
 * "never" case below was a phantom unit / route / Server Action on the former source-text line grammar.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { Unit } from '../src/server/discovery/audit/policy-model-types.ts'
import {
  parseFile,
  type PolicyUnitParseHost,
} from '../src/server/discovery/audit/policy-unit-parse.ts'

/** The one host factory of this suite: no guard grammar, lowercase resources, every path a handler path. */
function unitHost(): PolicyUnitParseHost {
  return Object.freeze({
    detectGuards: () => [],
    normRes: (cls: string) => cls.toLowerCase(),
    opaqueDeny: () => false,
    inWhereCtx: () => false,
    rolesInName: () => [],
    isHandlerPath: () => true,
    CLASS_RE:
      /^\s*(?:export\s+)?(?:(?:public|private|protected|final|abstract)\s+)*class\s+([A-Za-z_]\w*)(.*)$/,
    POLICY_CLASS_RE: /Policy$/,
    HANDLER_CLASS_RE: /Controller$/,
    WRITE_VERB_RE: /\bupdate\w*\s*\(/,
  })
}
type UnitView = Pick<Unit, 'name' | 'start' | 'end' | 'deco' | 'isPrivate' | 'isServerAction'> & {
  cls: string | null
  routeHint: string | null
}
function parse(rel: string, text: string, lang: 'typescript' | 'ruby' = 'typescript') {
  const ext = rel.slice(rel.lastIndexOf('.'))
  return parseFile(unitHost(), { rel, ext, text }, lang, null)
}
const units = (rel: string, text: string): UnitView[] =>
  parse(rel, text).units.map(u => ({
    name: u.name,
    cls: u.cls ?? null,
    start: u.start,
    end: u.end,
    deco: u.deco,
    isPrivate: u.isPrivate,
    isServerAction: u.isServerAction,
    routeHint: u.routeHint ?? null,
  }))

test('multi-line generic signature with nested-brace defaults: one unit spanning the whole method', () => {
  const got = units(
    'src/users/users.controller.ts',
    [
      `@Controller('users')`,
      'export class UsersController {',
      `  @Post(':id')`,
      '  async update<T extends { id: string }>(',
      '    id: string,',
      '    opts: { nested: { deep: number } } = { nested: { deep: 1 } },',
      '  ): Promise<T> {',
      '    if (opts) { for (const x of [1]) { void x } }',
      '    return {} as T',
      '  }',
      '  private helper() { return 1 }',
      '  #secret() { return 2 }',
      '}',
    ].join('\n'),
  )
  assert.deepEqual(
    got.map(u => [u.name, u.cls, u.start, u.end, u.deco, u.isPrivate, u.routeHint]),
    [
      ['update', 'UsersController', 4, 10, 3, false, 'POST /users/:id'],
      ['helper', 'UsersController', 11, 11, 11, true, null],
      ['#secret', 'UsersController', 12, 12, 12, true, null],
    ],
  )
})

test('parameter decorators spanning lines never split or rename the method unit', () => {
  const got = units(
    'src/web/reports.ts',
    [
      'export class ReportsController {',
      '  async export(',
      `    @Param('id') id: string,`,
      '    @Body() body: { filters: { from: string } },',
      '  ) {',
      `    const s = '}'`,
      '    return { id, body, s }',
      '  }',
      '  async remove(id: string) { return id }',
      '}',
    ].join('\n'),
  )
  assert.deepEqual(
    got.map(u => [u.name, u.start, u.end]),
    [
      ['export', 2, 8],
      ['remove', 9, 9],
    ],
  )
})

test('declarations inside comments and template / string literals never become classes or units', () => {
  const p = parse(
    'src/web/fixtures.ts',
    [
      '// export async function commentedOut(req) {',
      'const doc = `',
      'class Ghost {',
      'async function ghost(req) {',
      '`',
      'export const label = "function fake() {"',
    ].join('\n'),
  )
  assert.deepEqual(p.units, [])
})

test('decorator arguments (class and multi-line method decorators) never hold a handler unit', () => {
  assert.deepEqual(
    units(
      'src/web/app.module.ts',
      [
        '@Module({',
        `  providers: [{ provide: 'X', useFactory: async (cfg: Config) => cfg.get() }],`,
        '})',
        'export class AppModule {}',
      ].join('\n'),
    ),
    [],
  )
  const got = units(
    'src/gql/user.resolver.ts',
    [
      '@Resolver()',
      'export class UserResolver {',
      '  @Mutation(() => User, {',
      `    name: 'promoteUser',`,
      '  })',
      `  async promote(@Args('id') id: string) { return id }`,
      '}',
    ].join('\n'),
  )
  assert.deepEqual(
    got.map(u => [u.name, u.deco, u.start, u.routeHint]),
    [['promote', 3, 6, 'POST /graphql#gql:mutation:promoteUser']],
  )
})

test('tRPC routers and procedures read from the builder AST: nested sub-routers, query vs mutation', () => {
  const got = units(
    'src/server/routers/app.ts',
    [
      'export const appRouter = router({',
      '  settings: router({',
      '    update: protectedProcedure',
      '      .input(z.object({ a: z.string() }))',
      '      .mutation(async ({ input }) => { return input }),',
      '    list: publicProcedure.query(() => []),',
      '  }),',
      '})',
    ].join('\n'),
  )
  assert.deepEqual(
    got.map(u => [u.name, u.start, u.end, u.routeHint]),
    [
      ['update', 3, 5, 'POST /api/trpc/app.settings.update'],
      ['list', 6, 6, 'GET /api/trpc/app.settings.list'],
    ],
  )
})

test('a `.query(` call with "procedure" only inside a string literal is never a tRPC procedure', () => {
  const got = units(
    'src/web/list.ts',
    [
      'export const list = withAuth(async () => {',
      `  return db.query('select procedure_name from routines')`,
      '})',
    ].join('\n'),
  )
  assert.deepEqual(
    got.map(u => [u.name, u.routeHint]),
    [['list', null]],
  )
})

test("'use server' counts only as a directive, never as template-literal content", () => {
  const directive = units(
    'src/actions/user.ts',
    ['export async function promote(id: string) {', `  'use server'`, '  return id', '}'].join(
      '\n',
    ),
  )
  assert.deepEqual(
    directive.map(u => [u.name, u.isServerAction]),
    [['promote', true]],
  )
  const literal = units(
    'src/web/page.ts',
    [
      'const help = `',
      `'use server'`,
      '`',
      'export async function save(id: string) { return id }',
    ].join('\n'),
  )
  assert.deepEqual(
    literal.map(u => [u.name, u.isServerAction]),
    [['save', false]],
  )
})

test('Next.js App Router route paths: route groups dropped, dynamic segments normalized', () => {
  const got = units(
    'app/(admin)/users/[id]/route.ts',
    'export async function PATCH(req: Request) { return new Response() }',
  )
  assert.deepEqual(
    got.map(u => u.routeHint),
    ['PATCH /users/:id'],
  )
  assert.equal(
    parse('src/api/userRoutes.ts', 'export function listUsers() { return [] }').units[0]?.resource,
    'user',
  )
})

test('line-grammar fallback (unparsed Ruby): `class A::B` names the innermost class; `only:` filters scope it', () => {
  const p = parse(
    'app/controllers/admin/users_controller.rb',
    [
      'class Admin::UsersController < ApplicationController',
      '  before_action :require_admin!, except: [:index], only: [:destroy]',
      '  def destroy',
      '  end',
      'end',
    ].join('\n'),
    'ruby',
  )
  assert.deepEqual(
    p.units.map(u => [u.name, u.cls]),
    [['destroy', 'UsersController']],
  )
  assert.deepEqual(
    p.classGuards.map(({ cls, g }) => [cls, g.kind, g.refs, g.only, g.except]),
    [['UsersController', 'before_action', ['require_admin'], ['destroy'], ['index']]],
  )
})

test('unit grammar: GraphQL operation decorators, constructors, Next.js method exports and entry-file resources', () => {
  const gql = units(
    'src/gql/feed.resolver.ts',
    [
      '@Resolver()',
      'export class FeedResolver {',
      '  @Subscription(() => Post)',
      '  posted() { return this.pubSub.asyncIterator() }',
      '  @ResolveField()',
      '  author() { return null }',
      '}',
    ].join('\n'),
  )
  assert.deepEqual(
    gql.map(u => [u.name, u.routeHint]),
    [
      ['posted', 'POST /graphql#gql:subscription:posted'],
      ['author', null],
    ],
  )
  const ruby = parse(
    'app/controllers/posts_controller.rb',
    [
      'class PostsController < ApplicationController',
      '  def initialize',
      '  end',
      '  def new',
      '  end',
      'end',
    ].join('\n'),
    'ruby',
  )
  assert.deepEqual(
    ruby.units.map(u => u.name),
    ['new'],
  )
  assert.deepEqual(
    units('app/health/route.ts', 'export function HEAD() { return new Response() }').map(
      u => u.routeHint,
    ),
    ['HEAD /health'],
  )
  for (const rel of ['src/users/index.ts', 'src/users/api.routes.ts'])
    assert.equal(parse(rel, 'export function list() { return [] }').units[0]?.resource, 'users')
  assert.equal(
    parse('src/users/domain.ts', 'export function list() { return [] }').units[0]?.resource,
    'domain',
  )
})

test('tRPC routers: record-of-builders calls (spread, references) only; config-literal records are not routers', () => {
  const got = units(
    'src/server/api/root.ts',
    [
      'export const appRouter = createTRPCRouter({',
      '  ...base,',
      '  posts: postsRouter,',
      '  list: publicProcedure.query(() => []),',
      '})',
      'export const opts = router({',
      '  strict: true,',
      '  ping: publicProcedure.query(() => []),',
      '})',
    ].join('\n'),
  )
  assert.deepEqual(
    got.map(u => [u.name, u.routeHint]),
    [
      ['list', 'GET /api/trpc/app.list'],
      ['ping', 'GET /api/trpc/root.ping'],
    ],
  )
})
