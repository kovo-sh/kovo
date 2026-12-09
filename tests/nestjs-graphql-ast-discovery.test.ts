/**
 * NestJS + `@nestjs/graphql` monorepo white-box discovery.
 *
 * Live failure class: a large NestJS + GraphQL TypeScript monorepo reported no static GraphQL operations in
 * Phase 0 because the workspace walk visited files lexicographically under a global file cap, so a big
 * `packages/<web-client>` tree exhausted the budget before `packages/<server>` was listed. Static routes now come
 * only from GraphQL SDL documents (e.g. the code-first `autoSchemaFile` output); source navigation is the agent's
 * job. These tests pin the prioritized walk and the SDL-only Phase-0 persistence on a realistic multi-package fixture.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import { extractStaticSdlRoutes } from '../src/server/discovery/providers/phase0/static-routes.ts'
import { selectWorkspaceFiles, workspaceFileTier, type WorkspaceFileEntry } from '../src/server/discovery/workspace-file-budget.ts'
import { buildStaticWorkspaceSnapshot } from '../src/server/static-workspace-snapshot.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const SERVER = 'packages/server/src/engine'
const ADMIN_RESOLVER = `${SERVER}/core-modules/admin-panel/admin-panel.resolver.ts`
const FIELD_RESOLVER = `${SERVER}/metadata-modules/field-metadata/field-metadata.resolver.ts`
const SCOPED_DECORATOR = `${SERVER}/api/graphql/decorators/scoped-resolver.decorator.ts`
const HEALTH_CONTROLLER = `${SERVER}/core-modules/health/health.controller.ts`
const FILE_CONTROLLER = `${SERVER}/core-modules/file/file.controller.ts`
const SCHEMA_SDL = 'packages/server/schema.gql'
const FRONT_FILES = 150
const SMALL_BUDGET = 60
const SDL_OPERATIONS = [
  '/graphql#gql:mutation:createOneField',
  '/graphql#gql:mutation:impersonateUser',
  '/graphql#gql:query:fields',
  '/graphql#gql:query:getSystemHealthStatus',
]

const ADMIN_RESOLVER_SRC = [
  "import { UseGuards } from '@nestjs/common';",
  "import { Args, Mutation, Query, Resolver } from '@nestjs/graphql';",
  '',
  "import { AdminPanelGuard } from 'src/engine/guards/admin-panel-guard';",
  "import { UserAuthGuard } from 'src/engine/guards/user-auth.guard';",
  "import { AdminPanelService } from 'src/engine/core-modules/admin-panel/admin-panel.service';",
  '',
  '@Resolver()',
  '@UseGuards(UserAuthGuard, AdminPanelGuard)',
  'export class AdminPanelResolver {',
  '  constructor(private readonly adminPanelService: AdminPanelService) {}',
  '',
  '  @Query(() => SystemHealth)',
  '  async getSystemHealthStatus(): Promise<SystemHealth> {',
  '    return this.adminPanelService.getSystemHealthStatus();',
  '  }',
  '',
  "  @Mutation(() => Boolean, { name: 'impersonateUser' })",
  '  async impersonate(',
  "    @Args('userId') userId: string,",
  "    @Args('workspaceId') workspaceId: string,",
  '  ): Promise<boolean> {',
  '    return this.adminPanelService.impersonate(userId, workspaceId);',
  '  }',
  '}',
  '',
].join('\n')

// Workspace-defined wrapper class decorator + aliased `Query` import + multi-line method guard chain.
const FIELD_RESOLVER_SRC = [
  "import { UseGuards } from '@nestjs/common';",
  "import { Args, Mutation, Parent, Query as GqlQuery, ResolveField } from '@nestjs/graphql';",
  '',
  "import { ScopedResolver } from 'src/engine/api/graphql/decorators/scoped-resolver.decorator';",
  "import { SettingsPermissionGuard } from 'src/engine/guards/settings-permission.guard';",
  "import { WorkspaceAuthGuard } from 'src/engine/guards/workspace-auth.guard';",
  '',
  '@ScopedResolver(() => FieldMetadataDTO)',
  'export class FieldMetadataResolver {',
  '  constructor(private readonly fieldMetadataService: FieldMetadataService) {}',
  '',
  '  @UseGuards(',
  '    WorkspaceAuthGuard,',
  '    SettingsPermissionGuard(PermissionFlagType.DATA_MODEL),',
  '  )',
  '  @Mutation(() => FieldMetadataDTO)',
  '  async createOneField(',
  "    @Args('input') input: CreateOneFieldMetadataInput,",
  '    @AuthWorkspace() { id: workspaceId }: WorkspaceEntity,',
  '  ): Promise<FieldMetadataDTO> {',
  '    return this.fieldMetadataService.createOneField({ input, workspaceId });',
  '  }',
  '',
  '  @UseGuards(WorkspaceAuthGuard)',
  '  @GqlQuery(() => [FieldMetadataDTO])',
  '  async fields(@Args() args: FindManyFieldsArgs): Promise<FieldMetadataDTO[]> {',
  '    return this.fieldMetadataService.findMany(args);',
  '  }',
  '',
  '  @ResolveField(() => String)',
  '  label(@Parent() field: FieldMetadataDTO): string {',
  '    return field.label;',
  '  }',
  '}',
  '',
].join('\n')

const SCOPED_DECORATOR_SRC = [
  "import { applyDecorators, SetMetadata } from '@nestjs/common';",
  "import { Resolver } from '@nestjs/graphql';",
  '',
  'export const ScopedResolver = (typeFunc?: () => unknown) =>',
  "  applyDecorators(typeFunc ? Resolver(typeFunc) : Resolver(), SetMetadata('resolver-scope', 'schema'));",
  '',
].join('\n')

const HEALTH_CONTROLLER_SRC = [
  "import { Controller, Get, Param } from '@nestjs/common';",
  '',
  "@Controller('healthz')",
  'export class HealthController {',
  '  @Get()',
  '  check() {',
  "    return { status: 'ok' };",
  '  }',
  '',
  "  @Get('/:indicatorId')",
  "  checkIndicator(@Param('indicatorId') indicatorId: string) {",
  '    return this.healthService.check(indicatorId);',
  '  }',
  '}',
  '',
].join('\n')

// `Query` here is the REST query-string param decorator from `@nestjs/common` — never a GraphQL operation.
const FILE_CONTROLLER_SRC = [
  "import { Controller, Get, Param, Post, Query, UseGuards } from '@nestjs/common';",
  '',
  "import { FilePathGuard } from 'src/engine/core-modules/file/guards/file-path-guard';",
  '',
  "@Controller('files')",
  '@UseGuards(FilePathGuard)',
  'export class FileController {',
  "  @Get(':folder/:filename')",
  "  async getFile(@Param('folder') folder: string, @Param('filename') filename: string, @Query('token') token: string) {",
  '    return this.fileService.getFileStream(folder, filename, token);',
  '  }',
  '',
  "  @Post('upload')",
  "  async upload(@Query('token') token: string) {",
  '    return this.fileService.upload(token);',
  '  }',
  '}',
  '',
].join('\n')

// Code-first `autoSchemaFile` output for the resolvers above (descriptions, comments and multi-line args included).
const SCHEMA_SDL_SRC = [
  '# ------------------------------------------------------',
  '# THIS FILE WAS AUTOMATICALLY GENERATED (DO NOT MODIFY)',
  '# ------------------------------------------------------',
  '',
  'type Query {',
  '  """Admin-only health snapshot"""',
  '  getSystemHealthStatus: SystemHealth!',
  '  fields(filter: FieldFilter, paging: CursorPaging = {first: 10}): [FieldMetadataDTO!]!',
  '}',
  '',
  'type Mutation {',
  '  impersonateUser(',
  '    userId: String!',
  '    workspaceId: String!',
  '  ): Boolean!',
  '  createOneField(input: CreateOneFieldMetadataInput!): FieldMetadataDTO!',
  '}',
  '',
].join('\n')

function serverFiles(): Record<string, string> {
  return {
    [ADMIN_RESOLVER]: ADMIN_RESOLVER_SRC,
    [FIELD_RESOLVER]: FIELD_RESOLVER_SRC,
    [SCOPED_DECORATOR]: SCOPED_DECORATOR_SRC,
    [HEALTH_CONTROLLER]: HEALTH_CONTROLLER_SRC,
    [FILE_CONTROLLER]: FILE_CONTROLLER_SRC,
    [SCHEMA_SDL]: SCHEMA_SDL_SRC,
    [`${SERVER}/core-modules/admin-panel/admin-panel.service.ts`]: [
      'export class AdminPanelService {',
      '  async impersonate(userId: string, workspaceId: string) {',
      "    return this.userRepository.query('select 1', [userId, workspaceId]);",
      '  }',
      '}',
      '',
    ].join('\n'),
  }
}

/** Multi-package monorepo whose web client sorts before (and is larger than) the server package. */
function monorepoFixture(): Record<string, string> {
  const files: Record<string, string> = {
    'package.json': JSON.stringify({ name: 'acme-monorepo', private: true, workspaces: ['packages/*'] }),
    'packages/front/package.json': JSON.stringify({ name: 'acme-front', dependencies: { react: '18.0.0' } }),
    'packages/server/package.json': JSON.stringify({
      name: 'acme-server',
      dependencies: { '@nestjs/common': '10.0.0', '@nestjs/graphql': '12.0.0', '@nestjs/core': '10.0.0' },
    }),
    ...serverFiles(),
  }
  for (let i = 0; i < FRONT_FILES; i += 1) {
    const id = String(i).padStart(3, '0')
    files[`packages/front/src/modules/feature-${id}/components/Widget${id}.tsx`] = `export const Widget${id} = () => null\n`
  }
  return files
}

function makeTempDir(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function writeTree(root: string, files: Record<string, string>): void {
  for (const [rel, content] of Object.entries(files)) {
    const full = join(root, rel)
    mkdirSync(join(full, '..'), { recursive: true })
    writeFileSync(full, content, 'utf8')
  }
}

function makeGrant(origins: readonly string[]): Grant {
  const allowed = new Set(origins.map(o => new URL(o).origin))
  return {
    runId: 'nestjs-graphql-ast-discovery',
    scopeRevision: 1,
    tier: 0,
    allowLocalLab: true,
    canRead(origin: string) {
      try { return allowed.has(new URL(origin).origin) } catch { return false }
    },
    canWrite() { return false },
    canUseAuth() { return false },
    audit() { /* noop */ },
  } as unknown as Grant
}

describe('NestJS + GraphQL monorepo static discovery', () => {
  test('prioritized workspace snapshot reaches packages/server even when a larger sibling sorts first', t => {
    const reposDir = makeTempDir(t, 'kovo-nest-gql-snap-')
    writeTree(reposDir, monorepoFixture())
    const snap = buildStaticWorkspaceSnapshot(reposDir, { maxFiles: SMALL_BUDGET })

    assert.equal(snap.walkStats.filesScanned, SMALL_BUDGET)
    assert.ok((snap.walkStats.filesObserved ?? 0) > SMALL_BUDGET, 'the fixture must actually exceed the file budget')
    assert.equal(snap.walkStats.maxFiles, SMALL_BUDGET)
    for (const rel of [ADMIN_RESOLVER, FIELD_RESOLVER, HEALTH_CONTROLLER, FILE_CONTROLLER, SCHEMA_SDL, 'packages/server/package.json']) {
      assert.ok(snap.sourceByPath.has(rel), `${rel} must survive the file budget`)
    }
    // Fair share, not a server-only allowlist: the web client still gets part of the budget.
    assert.ok([...snap.sourceByPath.keys()].some(rel => rel.startsWith('packages/front/src/')))
    const sdl = extractStaticSdlRoutes(reposDir, snap)
    const gqlRoutes = sdl.routes.filter(route => route.pathTemplate.includes('#gql:'))
    assert.deepEqual(gqlRoutes.map(route => route.pathTemplate).sort(), SDL_OPERATIONS)
    assert.ok(gqlRoutes.every(route => route.codeLocation.file === SCHEMA_SDL))
  })

  test('Phase 0 persists one shared /graphql transport row plus one canonical row per SDL operation', async t => {
    const reposDir = makeTempDir(t, 'kovo-nest-gql-phase0-')
    writeTree(reposDir, monorepoFixture())
    const staticSnapshot = buildStaticWorkspaceSnapshot(reposDir, { maxFiles: SMALL_BUDGET })
    const origins = ['http://127.0.0.1:3000']
    const { storage } = makeStore(t, 'kovo-nest-gql-phase0-db-')
    const setup = await setupApprovedRun(storage, { seeds: origins, tier: 0 })
    await runPhase0Recon({
      storage,
      runId: setup.runId,
      scopeRevision: setup.run.scopeRevision,
      tier: 0,
      origins,
      reposDir,
      staticSnapshot,
      budgetRequests: 0,
      personas: [],
      browser: null,
      assignmentId: 'asg-nest-gql',
      onExchange: () => assert.fail('Tier-0 Phase-0 never issues live requests'),
      broker: new RequestBroker({ rejectUnauthorized: false }),
      grant: makeGrant(origins),
      signal: AbortSignal.timeout(20_000),
    })
    const declared = storage.eventsAfter(setup.runId, 0, 5_000).find(e => e.kind === 'phase0.declared_surface')
    const summary = (typeof declared?.detail === 'string' ? JSON.parse(declared.detail) : declared?.detail) as { sdlRoutes: number }
    assert.equal(summary.sdlRoutes, SDL_OPERATIONS.length + 1)

    const endpoints = storage.listEndpoints(setup.runId, { limit: 500 })
    // C5-P1: each SDL operation keeps its own canonical operation row (never crushed into the transport row) and
    // never gains top-level params; the shared transport row below stays the wire target for black-box probes.
    const opRows = endpoints.filter(ep => ep.pathTemplate.includes('#'))
    assert.deepEqual(opRows.map(ep => ep.pathTemplate).sort(), SDL_OPERATIONS, 'one canonical row per operation')
    const paramEndpointIds = new Set(storage.listEndpointParams(setup.runId).map(p => p.endpointId))
    assert.ok(opRows.every(ep => !paramEndpointIds.has(ep.id)), 'operation args never become top-level endpoint params')
    const transport = endpoints.filter(ep => ep.method === 'POST' && ep.pathTemplate === '/graphql')
    assert.equal(transport.length, 1, 'all SDL operations share one /graphql transport row')
    assert.equal(transport[0]!.authRequirement ?? null, null)
    // Framework source (NestJS controllers / code-first resolvers) is never crawled into static routes.
    assert.ok(!endpoints.some(ep => ep.pathTemplate.startsWith('/healthz') || ep.pathTemplate.startsWith('/files')))
  })

  test('code-first resolvers without an SDL document and hostile SDL never fabricate GraphQL operations', t => {
    const reposDir = makeTempDir(t, 'kovo-nest-gql-nosdl-')
    writeTree(reposDir, Object.fromEntries(Object.entries(serverFiles()).filter(([rel]) => rel !== SCHEMA_SDL)))
    assert.deepEqual(extractStaticSdlRoutes(reposDir), { routes: [], frameworks: [] })

    const hostileDir = makeTempDir(t, 'kovo-nest-gql-hostile-')
    writeTree(hostileDir, {
      'packages/server/unclosed.graphql': `type Query {\n  ${'x'.repeat(5000)}`,
      'packages/server/commented.graphql': ['type Query {', '  # ghost: String', '  """ghostDoc: String"""', '}'].join('\n'),
    })
    const started = Date.now()
    const hostile = extractStaticSdlRoutes(hostileDir)
    assert.ok(Date.now() - started < 2000)
    assert.ok(!hostile.routes.some(r => r.pathTemplate.includes('#gql:')), JSON.stringify(hostile.routes.map(r => r.pathTemplate)))
  })
})

describe('workspace file budget prioritization', () => {
  const entry = (rel: string, lane: string): WorkspaceFileEntry => ({ rel, full: `/w/${rel}`, name: rel.slice(rel.lastIndexOf('/') + 1), size: 1, lane })

  test('tiers rank route surface first and tests/stories/docs last, never by brand', () => {
    assert.equal(workspaceFileTier('packages/server/src/users/users.resolver.ts'), 0)
    assert.equal(workspaceFileTier('apps/api/src/orders/orders.controller.ts'), 0)
    assert.equal(workspaceFileTier('src/main/java/com/acme/UserController.java'), 0)
    assert.equal(workspaceFileTier('blog/urls.py'), 0)
    assert.equal(workspaceFileTier('packages/server/package.json'), 0)
    assert.equal(workspaceFileTier('requirements.txt'), 0)
    assert.equal(workspaceFileTier('packages/server/src/users/users.service.ts'), 1)
    assert.equal(workspaceFileTier('packages/server/src/users/users.resolver.spec.ts'), 2)
    assert.equal(workspaceFileTier('packages/front/src/Button.stories.tsx'), 2)
    assert.equal(workspaceFileTier('packages/front/src/__tests__/routes.ts'), 2)
    assert.equal(workspaceFileTier('packages/docs/README.md'), 2)
  })

  test('fair-share selection is deterministic and lets every package into the budget', () => {
    const entries: WorkspaceFileEntry[] = []
    for (let i = 0; i < 40; i += 1) entries.push(entry(`packages/a-front/src/c${String(i).padStart(2, '0')}.tsx`, 'packages/a-front'))
    for (let i = 0; i < 40; i += 1) entries.push(entry(`packages/b-server/src/s${String(i).padStart(2, '0')}.service.ts`, 'packages/b-server'))
    entries.push(entry('packages/b-server/src/users.resolver.ts', 'packages/b-server'))
    entries.push(entry('packages/a-front/src/c.test.tsx', 'packages/a-front'))
    const first = selectWorkspaceFiles(entries, 21)
    const second = selectWorkspaceFiles(entries, 21)
    assert.deepEqual(first.selected.map(e => e.rel), second.selected.map(e => e.rel))
    assert.equal(first.selected[0]!.rel, 'packages/b-server/src/users.resolver.ts')
    assert.equal(first.selected.filter(e => e.lane === 'packages/a-front').length, 10)
    assert.equal(first.selected.filter(e => e.lane === 'packages/b-server').length, 11)
    assert.ok(!first.selected.some(e => e.rel.endsWith('.test.tsx')))
    assert.equal(first.observed, entries.length)
    assert.equal(first.deferred, entries.length - 21)
  })
})
