/**
 * Framework route discovery: canonical operation route identity (GraphQL / metadata plane / Next-Action) and
 * structural (target-noun-free) policy guard grammar.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { extractPolicyModel } from '../src/server/discovery/audit/policy-model-extractor.ts'
import {
  API_PLANE_PATH_RE,
  STANDARD_GRAPHQL_MOUNTS,
  graphqlSeedMounts,
  looksLikeGraphqlResponse,
  noteDeclaredGraphqlMount,
} from '../src/server/discovery/providers/phase0/json-harvest.ts'
import { routeKey } from '../src/server/discovery/providers/phase0/route-ranking.ts'
import { dedupeStaticRoutes } from '../src/server/discovery/providers/phase0/static-route-merge.ts'
import { sdlRootOperationTemplates } from '../src/server/discovery/providers/phase0/static-routes.ts'
import type { StaticExtractedRoute } from '../src/server/discovery/providers/phase0/types.ts'

type Files = Record<string, string>
function withRepo<T>(files: Files, fn: (root: string) => T): T {
  const root = mkdtempSync(join(tmpdir(), 'kovo-route-discovery-'))
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text, 'utf8')
    }
    return fn(root)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

const route = (method: string, pathTemplate: string): StaticExtractedRoute => ({
  method,
  pathTemplate,
  framework: 'graphql',
  authRequirement: null,
  ownershipGuard: null,
  sinkKinds: [],
  riskScore: 50,
  params: [],
  codeLocation: { repo: 'r', file: 'f.ts', startLine: 1, endLine: 1 },
})

test('canonical operation identity: distinct GraphQL ops (incl. metadata plane) and Next-Actions never collapse', () => {
  const routes = [
    route('POST', '/graphql#gql:query:OpA'),
    route('POST', '/gql-meta#gql:query:OpB'),
    route('POST', '/api/graphql#gql:mutation:opC'),
    route('POST', '/api/graphql#gql:mutation:opD'),
    route('POST', '/metadata#gql:mutation:opE'),
    route('POST', '/app/settings#next-action:aaaa'),
    route('POST', '/app/settings#next-action:bbbb'),
    route('POST', '/app/settings'),
  ]
  const keys = routes.map(routeKey)
  assert.equal(new Set(keys).size, routes.length)
  assert.equal(
    routeKey(route('GET', '/rest/items/:id')),
    'GET /rest/items/:id',
    'REST keys stay byte-identical',
  )
  const deduped = dedupeStaticRoutes(routes)
  assert.equal(deduped.duplicates, 0)
  assert.deepEqual(
    deduped.routes.map(routeKey),
    keys,
    'every multiplexed operation survives static route dedupe',
  )
  assert.equal(
    dedupeStaticRoutes([...routes, route('POST', '/api/graphql#gql:mutation:opC')]).duplicates,
    1,
  )

  // Non-standard GraphQL mounts are derived per origin from declared operation routes, never hardcoded.
  assert.deepEqual([...STANDARD_GRAPHQL_MOUNTS], ['/graphql', '/api/graphql'])
  const mounts = new Map<string, Set<string>>()
  for (const r of routes) noteDeclaredGraphqlMount(mounts, 'http://a.test', r.pathTemplate)
  noteDeclaredGraphqlMount(mounts, 'http://b.test', '/rest/items/:id')
  assert.deepEqual([...graphqlSeedMounts(mounts, 'http://a.test')].sort(), [
    '/api/graphql',
    '/gql-meta',
    '/graphql',
    '/metadata',
  ])
  assert.deepEqual([...graphqlSeedMounts(mounts, 'http://b.test')].sort(), [
    '/api/graphql',
    '/graphql',
  ])
  assert.ok(API_PLANE_PATH_RE.test('/graphql/x') && !API_PLANE_PATH_RE.test('/metadata/objects'))
  assert.ok(
    looksLikeGraphqlResponse({
      status: 400,
      mediaType: 'application/json',
      body: '{"errors":[{"message":"x"}]}',
    }),
  )
  assert.ok(
    !looksLikeGraphqlResponse({
      status: 200,
      mediaType: 'text/html',
      body: '<html>graphql</html>',
    }),
  )
  assert.ok(
    !looksLikeGraphqlResponse({
      status: 200,
      mediaType: 'application/json',
      body: '{"version":"1"}',
    }),
  )

  assert.deepEqual(
    sdlRootOperationTemplates(
      '"""doc"""\ntype Query {\n  me: User\n  items(\n    first: Int\n  ): [Item]\n}\nextend type Mutation { rotateKey(id: ID!): Boolean # c\n}',
      '/graphql',
    ),
    ['/graphql#gql:query:me', '/graphql#gql:query:items', '/graphql#gql:mutation:rotateKey'],
  )
})

test('structural policy guards (role comparison / reversed comparison / role-list membership) are recognized structurally', () => {
  const src = [
    `export const scopeRouter = router({`,
    `  updateScope: authenticatedProcedure`,
    `    .input(z.object({ scopeId: z.string(), name: z.string() }))`,
    `    .mutation(async ({ ctx, input }) => {`,
    `      if (ctx.member.role !== ScopeRole.ADMIN) throw new Error('denied')`,
    `      return updateScope(input)`,
    `    }),`,
    `  rotateScopeKey: authenticatedProcedure`,
    `    .input(z.object({ scopeId: z.string() }))`,
    `    .mutation(async ({ ctx, input }) => {`,
    `      if (![ScopeRole.ADMIN, ScopeRole.OWNER].includes(ctx.member.role)) throw new Error('denied')`,
    `      return rotate(input)`,
    `    }),`,
    `  archiveScope: authenticatedProcedure`,
    `    .input(z.object({ scopeId: z.string() }))`,
    `    .mutation(async ({ ctx, input }) => {`,
    `      if (ScopeRole.OWNER !== ctx.member.role) throw new Error('denied')`,
    `      return archive(input)`,
    `    }),`,
    `})`,
  ].join('\n')
  const model = withRepo({ 'src/server/routers/scope/scope-router.ts': src }, root =>
    extractPolicyModel({ repoRoot: root, env: {} }),
  )
  const guarded = new Set(
    model.rolePremises.filter(p => p.kind === 'whitebox_guard_premise').map(p => p.operationHint),
  )
  for (const op of ['updateScope', 'rotateScopeKey', 'archiveScope'])
    assert.ok(guarded.has(`POST /api/trpc/scope.${op}`), op)
  // Unrecognized permission-enum members and named authorization helpers never default to a speculative admin role.
  const speculative = withRepo(
    {
      'src/server/routers/scope/grant-router.ts': [
        `export const grantRouter = router({`,
        `  rotateGrant: authenticatedProcedure.mutation(async ({ ctx }) => {`,
        `    await assertGrant(ctx, ScopePermission.MANAGE_KEYS)`,
        `    await checkAuthorization('scope:archive', ctx)`,
        `    return rotate()`,
        `  }),`,
        `})`,
      ].join('\n'),
    },
    root => extractPolicyModel({ repoRoot: root, env: {} }),
  )
  assert.ok(
    !speculative.rules.some(r => r.action === 'MANAGE_KEYS' || r.action === 'scope:archive'),
    'no speculative guard rules',
  )
  assert.equal(model.missingGuardLeads.length, 0)

  // Procedure / action-client builders are guards only when their DEFINITION chains `.use(...)` middleware carrying
  // an explicit role guard (inline, via a referenced middleware, or inherited from the base builder). Names never count.
  const builderDefs = [
    `export const authedProcedure = t.procedure.use(isAuthed)`,
    `const requireElevated = t.middleware(({ ctx, next }) => {`,
    `  if (ctx.user.role !== 'OWNER') throw new TRPCError({ code: 'FORBIDDEN' })`,
    `  return next()`,
    `})`,
    `export const gatedProcedure = authedProcedure.use(requireElevated)`,
    `export const nestedProcedure = gatedProcedure.use(({ next }) => next())`,
    `export const elevatedClient = createSafeActionClient()`,
    `  .use(async ({ ctx, next }) => {`,
    `    if (ctx.session.user.role !== 'ADMIN') throw new Error('forbidden')`,
    `    return next()`,
    `  })`,
    `export const adminProcedure = t.procedure`,
    `export const ownerActionClient = createSafeActionClient().use(logRequests)`,
  ].join('\n')
  const builders = [
    `export const a = gatedProcedure.mutation(() => 1)`,
    `export const b = elevatedClient.action(async () => 1)`,
    `export const c = nestedProcedure.query(() => 1)`,
    `export const d = authedProcedure.query(() => 1)`,
    `export const e = adminProcedure.mutation(() => 1)`,
    `export const f = ownerActionClient.action(async () => 1)`,
  ].join('\n')
  const builderModel = withRepo(
    { 'src/server/trpc.ts': builderDefs, 'src/server/routers/builders.ts': builders },
    root => extractPolicyModel({ repoRoot: root, env: {} }),
  )
  const procedureRules = builderModel.rules.filter(
    r => r.guardKind === 'role_procedure' && r.file.endsWith('builders.ts'),
  )
  assert.deepEqual([...new Set(procedureRules.map(r => r.line))].sort(), [1, 2, 3])
  assert.deepEqual(Object.fromEntries(procedureRules.map(r => [r.line, r.role])), {
    1: 'owner',
    2: 'admin',
    3: 'owner',
  })
})
