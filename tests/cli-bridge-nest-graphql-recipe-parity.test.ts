/**
 * C34-E1 Twenty-shape route IR parity: a NestJS GraphQL workspace (multi-line `@Mutation` / `@Query` resolvers under a
 * custom `@MetadataResolver()` class decorator, class-level `@UseGuards(WorkspaceAuthGuard)` over a `CanActivate`
 * guard) driven through the REAL route + guard IR extractor carries the class guard origin on every op.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { extractRouteGuardIR } from '../src/server/discovery/route-ir/index.ts'
import type { RouteGuardIRRecord } from '../src/server/discovery/route-ir/types.ts'

const WORK = mkdtempSync(join(tmpdir(), 'kovo-bridge-nest-gql-'))
after(() => rmSync(WORK, { recursive: true, force: true }))
const REPO = join(WORK, 'twenty_snapshot')

// ---- Twenty-shape NestJS GraphQL workspace.

const SERVER = 'packages/twenty-server/src/engine'
const GUARD_FILE = `${SERVER}/guards/workspace-auth.guard.ts`
const GUARD_SRC = [
  "import { CanActivate, ExecutionContext, Injectable } from '@nestjs/common'",
  "import { GqlExecutionContext } from '@nestjs/graphql'",
  '',
  '@Injectable()',
  'export class WorkspaceAuthGuard implements CanActivate {',
  '  canActivate(context: ExecutionContext): boolean {',
  '    const request = GqlExecutionContext.create(context).getContext().req',
  '    return request.workspace !== undefined',
  '  }',
  '}',
].join('\n')

interface Module {
  /** Kebab module name (`field-metadata`) -> `FieldMetadataResolver` / `FieldMetadataService`. */
  readonly name: string
  readonly mutation: string
  readonly query: string
}
const MODULES: readonly Module[] = [
  { name: 'field-metadata', mutation: 'updateOneField', query: 'field' },
  { name: 'object-metadata', mutation: 'deleteOneObject', query: 'object' },
  { name: 'api-key', mutation: 'revokeApiKey', query: 'apiKey' },
  { name: 'webhook', mutation: 'updateWebhook', query: 'webhook' },
  { name: 'workspace-member', mutation: 'updateWorkspaceMember', query: 'workspaceMember' },
  { name: 'role', mutation: 'upsertRole', query: 'role' },
]
const pascal = (kebab: string): string =>
  kebab.replace(/(^|-)([a-z])/g, (_m, _d, c: string) => c.toUpperCase())
const resolverFile = (m: Module) => `${SERVER}/metadata-modules/${m.name}/${m.name}.resolver.ts`
const serviceFile = (m: Module) => `${SERVER}/metadata-modules/${m.name}/${m.name}.service.ts`

function resolverSrc(m: Module): string {
  const R = pascal(m.name)
  const svc = `${m.name.replace(/-([a-z])/g, (_x, c: string) => c.toUpperCase())}Service`
  return [
    "import { UseGuards } from '@nestjs/common'",
    "import { Args, Mutation, Query } from '@nestjs/graphql'",
    "import { WorkspaceAuthGuard } from 'src/engine/guards/workspace-auth.guard'",
    "import { MetadataResolver } from 'src/engine/api/graphql/metadata-resolver.decorator'",
    `import { ${R}Service } from 'src/engine/metadata-modules/${m.name}/${m.name}.service'`,
    '',
    '@UseGuards(WorkspaceAuthGuard)',
    '@MetadataResolver()',
    `export class ${R}Resolver {`,
    '  constructor(',
    `    private readonly ${svc}: ${R}Service,`,
    '  ) {}',
    '',
    '  @Mutation(',
    `    () => ${R}DTO,`,
    '  )',
    `  async ${m.mutation}(`,
    "    @Args('input') input: UpdateInput,",
    '  ) {',
    `    return this.${svc}.updateOne(input.id, input.update)`,
    '  }',
    '',
    '  @Query(',
    `    () => ${R}DTO,`,
    '  )',
    `  async ${m.query}(`,
    "    @Args('id') id: string,",
    '  ) {',
    `    return this.${svc}.findOneById(id)`,
    '  }',
    '}',
  ].join('\n')
}

function serviceSrc(m: Module): string {
  return [
    "import { Injectable } from '@nestjs/common'",
    '',
    '@Injectable()',
    `export class ${pascal(m.name)}Service {`,
    '  async updateOne(id: string, update: Record<string, unknown>) {',
    '    return this.repository.update({ id }, update)',
    '  }',
    '',
    '  async findOneById(id: string) {',
    '    return this.repository.findOne({ where: { id } })',
    '  }',
    '}',
  ].join('\n')
}

const FILES: Record<string, string> = {
  [GUARD_FILE]: GUARD_SRC,
  [`${SERVER}/api/graphql/metadata-resolver.decorator.ts`]: [
    "import { Resolver } from '@nestjs/graphql'",
    'export function MetadataResolver(): ClassDecorator {',
    '  return Resolver()',
    '}',
  ].join('\n'),
  'packages/twenty-server/tsconfig.json': JSON.stringify({
    compilerOptions: { baseUrl: '.', paths: { 'src/*': ['src/*'] } },
  }),
  'packages/twenty-server/package.json': JSON.stringify({
    name: 'twenty-server',
    dependencies: { '@nestjs/common': '10', '@nestjs/graphql': '12' },
  }),
  ...Object.fromEntries(
    MODULES.flatMap(m => [
      [resolverFile(m), resolverSrc(m)],
      [serviceFile(m), serviceSrc(m)],
    ]),
  ),
}
for (const [rel, src] of Object.entries(FILES)) {
  mkdirSync(dirname(join(REPO, rel)), { recursive: true })
  writeFileSync(join(REPO, rel), `${src}\n`)
}

const routeIr = (): RouteGuardIRRecord[] => [...extractRouteGuardIR({ root: REPO }).records]
describe('C34-E1 route IR on a Twenty-shape NestJS GraphQL workspace', () => {
  it('multi-line @Mutation / @Query under @MetadataResolver() carry the class @UseGuards origin', () => {
    const records = routeIr()
    const ops = records.map(r => r.opKey).sort()
    for (const m of MODULES) {
      assert.ok(ops.includes(`graphql:MUTATION #gql:${m.mutation}`), m.mutation)
      assert.ok(ops.includes(`graphql:QUERY #gql:${m.query}`), m.query)
    }
    for (const r of records) {
      assert.equal(r.framework, 'nestjs')
      assert.deepEqual(r.guardChain, ['WorkspaceAuthGuard'])
      assert.deepEqual(
        r.guardOrigins?.map(g => g.file),
        [GUARD_FILE],
      )
    }
  })
})
