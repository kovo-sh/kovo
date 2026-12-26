/**
 * QA P1 class flush (`dropped-operations`): OpenAPI / static-workspace discovery never silently drops a
 * declared operation. Each site either preserves the operation or reports the drop in structured telemetry.
 *
 *   1. `isOpenApiDocument`: an unquoted YAML `swagger: 2.0` / `openapi: 3.0` (parsed as a number) is still a spec.
 *   2. `readDeclaredSpecDocument`: `trace` / `query` operations and local `$ref` Path Items are kept.
 *   3. Declared id-shaped literal paths (`/rpc/getUserByIdV2`) each keep their endpoint row; observed ids still fold.
 *   4. `buildStaticWorkspaceSnapshot`: oversize and uncached `retainSource` files are counted, never silent.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { newProject, newRun } from '../src/domain.ts'
import { operationLedgerForRun } from '../src/server/boundary/ledger/operation-ledger.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  isHttpOperationMethodKey,
  isOpenApiDocument,
} from '../src/server/core/http/openapi-document.ts'
import { readDeclaredSpecDocument } from '../src/server/discovery/graph/world-graph-openapi.ts'
import { declaredBodySlots } from '../src/server/discovery/graph/world-graph-openapi-body.ts'
import { finalizePhase0DiscoverySurface } from '../src/server/discovery/providers/index.ts'
import { ingestDeclaredSurface } from '../src/server/discovery/providers/phase0/declared-surface.ts'
import { parseJsonOrYaml } from '../src/server/discovery/providers/phase0/surface-parsers.ts'
import { closeSharedUntrustedComputePool } from '../src/server/runtime/sandbox/untrusted-compute-pool.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { buildStaticWorkspaceSnapshot } from '../src/server/static-workspace-snapshot.ts'
import { Store } from '../src/server/store.ts'

after(closeSharedUntrustedComputePool)

const ops = (doc: Record<string, unknown>): string[] =>
  readDeclaredSpecDocument(doc, { kind: 'single_document' })
    .operations.map(op => `${op.method} ${op.routePath}`)
    .sort()

describe('dropped-operations: openapi-document version shape', () => {
  it('an unquoted YAML `swagger: 2.0` document is a spec and its operations survive', () => {
    const doc = parseJsonOrYaml(
      'swagger: 2.0\nbasePath: /api\npaths:\n  /items:\n    get:\n      responses: {}\n',
    )
    assert.equal(
      (doc as Record<string, unknown>).swagger,
      2,
      'YAML 1.2 parses the bare version as a number',
    )
    assert.ok(isOpenApiDocument(doc))
    assert.deepEqual(ops(doc), ['GET /api/items'])
  })

  it('an unquoted YAML `openapi: 3.0` document is a spec', () => {
    const doc = parseJsonOrYaml('openapi: 3.0\npaths:\n  /a:\n    delete: {}\n')
    assert.ok(isOpenApiDocument(doc))
    assert.deepEqual(ops(doc), ['DELETE /a'])
  })

  it('still refuses non-spec shapes (no version, non-finite version, array paths)', () => {
    assert.equal(isOpenApiDocument({ paths: {} }), false)
    assert.equal(isOpenApiDocument({ openapi: Number.NaN, paths: {} }), false)
    assert.equal(isOpenApiDocument({ openapi: true, paths: {} }), false)
    assert.equal(isOpenApiDocument({ openapi: 3, paths: [] }), false)
  })
})

describe('dropped-operations: world-graph-openapi declared operations', () => {
  it('keeps `trace` and OpenAPI 3.2 `query` operations', () => {
    const doc = {
      openapi: '3.2.0',
      paths: { '/search': { query: {}, trace: {}, get: {}, summary: 'x', parameters: [] } },
    }
    assert.deepEqual(ops(doc), ['GET /search', 'QUERY /search', 'TRACE /search'])
  })

  it('reads the operations of a local `$ref` Path Item (OpenAPI 3.1 components/pathItems)', () => {
    const doc = {
      openapi: '3.1.0',
      servers: [{ url: '/v1' }],
      paths: { '/orders/{id}': { $ref: '#/components/pathItems/Order' } },
      components: {
        pathItems: {
          Order: {
            parameters: [{ name: 'id', in: 'path' }],
            get: {},
            delete: {
              requestBody: {
                content: { 'application/json': { schema: { properties: { reason: {} } } } },
              },
            },
          },
        },
      },
    }
    assert.deepEqual(ops(doc), ['DELETE /v1/orders/{id}', 'GET /v1/orders/{id}'])
    const del = readDeclaredSpecDocument(doc, { kind: 'single_document' }).operations.find(
      op => op.method === 'DELETE',
    )
    assert.deepEqual(del?.params, [{ name: 'id', location: 'path' }])
    assert.deepEqual(
      declaredBodySlots(del?.bodies ?? []).map(b => b.name),
      ['reason'],
    )
  })

  it('an unresolvable `$ref` Path Item and non-method keys yield no invented operation', () => {
    const doc = { openapi: '3.1.0', paths: { '/x': { $ref: '#/components/pathItems/Missing' } } }
    assert.deepEqual(ops(doc), [])
    assert.equal(isHttpOperationMethodKey('parameters'), false)
    assert.equal(
      isHttpOperationMethodKey('GET'),
      false,
      'the table is the lower-case document spelling',
    )
  })
})

describe('dropped-operations: declared id-shaped literal paths', () => {
  const ORIGIN = 'https://app-a.example.com'
  const LITERALS = [
    '/auth/disable-2fa',
    '/auth/enable-2fa',
    '/rpc/deleteUserByIdV2',
    '/rpc/getUserByIdV2',
  ]
  const spec = JSON.stringify({
    openapi: '3.0.0',
    paths: Object.fromEntries([...LITERALS, '/files/{fileId}'].map(p => [p, { post: {} }])),
  })
  const SECURED = JSON.stringify({
    openapi: '3.0.0',
    paths: {
      '/undeclared': { get: {} },
      '/public': { get: { security: [] } },
      '/optional': { get: { security: [{ bearer: [] }, {}] } },
      '/admin': { get: { security: [{ oauth: ['admin', 'read'], key: [] }, { bearer: [] }] } },
    },
  })
  const grant = { canRead: (origin: string) => origin === ORIGIN } as unknown as Grant
  const signal = new AbortController().signal

  const withRun = async (
    use: (storage: Store, runId: string, dir: string) => void | Promise<void>,
    content = spec,
  ): Promise<void> => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-declared-literal-'))
    const storage = new Store(join(dir, 'data'))
    try {
      const project = storage.createProject(
        newProject.parse({ requestId: randomUUID(), name: 'app-a', seeds: [ORIGIN] }),
      )
      storage.importProjectSpec({
        requestId: randomUUID(),
        projectId: project.id,
        kind: 'openapi',
        name: 'api',
        content,
      })
      const { id } = storage.createRun(
        newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 'declared' }),
      )
      try {
        await use(storage, id, dir)
      } finally {
        runAllRunDisposers(id)
      }
    } finally {
      storage.close()
      rmSync(dir, { recursive: true, force: true })
    }
  }
  const templatesOf = (storage: Store, runId: string, source: string): string[] =>
    storage
      .listEndpoints(runId)
      .filter(r => r.source === source)
      .map(r => r.pathTemplate)
      .sort()

  it('an imported spec keeps one endpoint per declared path', () =>
    withRun(async (storage, runId) => {
      await ingestDeclaredSurface({
        storage,
        runId,
        scopeRevision: 1,
        origins: [ORIGIN],
        grant,
        reposDir: undefined,
        staticSnapshot: undefined,
        signal,
      })
      assert.deepEqual(templatesOf(storage, runId, 'openapi'), [
        ...LITERALS.slice(0, 2),
        '/files/:id',
        ...LITERALS.slice(2),
      ])
    }))

  it('an imported spec persists its declared security with scopes, AND groups and optional auth', () =>
    withRun(async (storage, runId) => {
      await ingestDeclaredSurface({
        storage,
        runId,
        scopeRevision: 1,
        origins: [ORIGIN],
        grant,
        reposDir: undefined,
        staticSnapshot: undefined,
        signal,
      })
      assert.deepEqual(
        Object.fromEntries(
          storage.listEndpoints(runId).map(r => [r.pathTemplate, r.authRequirement]),
        ),
        {
          '/undeclared': null,
          '/public': 'anonymous',
          '/optional': 'bearer|anonymous',
          '/admin': 'oauth[admin,read]+key|bearer',
        },
      )
    }, SECURED))

  it('a repo spec keeps its literals while observed Base62 / UUID ids fold onto :id', () =>
    withRun((storage, runId, dir) => {
      const repoRoot = join(dir, 'repo')
      mkdirSync(repoRoot)
      writeFileSync(join(repoRoot, 'openapi.json'), spec)
      for (const id of ['Ab3dE5fG7hJ9kL2m', '550e8400-e29b-41d4-a716-446655440000'])
        operationLedgerForRun(runId).record(
          {
            origin: ORIGIN,
            method: 'GET',
            routeTemplate: `/seen/${id}`,
            opKey: `GET /seen/${id}`,
            transport: 'rest',
            isReadOperation: true,
            bodyShape: [],
            headerNames: [],
          },
          {
            persona: null,
            stateId: '0',
            disposition: 'sent',
            delivery: 'fulfilled',
            source: 'wire',
          },
        )
      finalizePhase0DiscoverySurface({
        runId,
        origins: [ORIGIN],
        grant,
        signal,
        repoRoot,
        storage,
      })
      assert.deepEqual(templatesOf(storage, runId, 'repo_ast'), [
        ...LITERALS.slice(0, 2),
        '/files/:id',
        ...LITERALS.slice(2),
      ])
      assert.deepEqual(templatesOf(storage, runId, 'spa_crawl'), ['/seen/:id'])
    }))
})

describe('dropped-operations: static workspace snapshot telemetry', () => {
  it('counts oversize files and retained sources the byte budget left uncached', () => {
    const reposDir = mkdtempSync(join(tmpdir(), 'kovo-dropped-ops-'))
    try {
      const repo = join(reposDir, 'acme', 'app-a')
      mkdirSync(repo, { recursive: true })
      writeFileSync(join(repo, 'big.graphql'), `type Query { a: Int }\n${'#'.repeat(3000)}\n`)
      writeFileSync(join(repo, 'a.graphql'), `type Query { b: Int }\n${' '.repeat(900)}\n`)
      writeFileSync(join(repo, 'b.graphql'), `type Query { c: Int }\n${' '.repeat(900)}\n`)
      writeFileSync(join(repo, 'notes.txt'), 'hello\n')
      const snapshot = buildStaticWorkspaceSnapshot(reposDir, {
        retainSource: rel => rel.endsWith('.graphql'),
        maxFileBytes: 1024,
        maxTotalBytes: 1024,
      })
      const stats = snapshot.walkStats
      assert.equal(stats.kind, 'walked')
      if (stats.kind !== 'walked') return
      assert.equal(
        stats.oversizeSkipped,
        1,
        'the >maxFileBytes schema is reported, not silently absent',
      )
      assert.equal(
        stats.retainedUncached.total_bytes,
        1,
        'one of the two retained schemas exceeded the byte budget',
      )
      assert.equal(stats.retainedUncached.unreadable, 0)
      assert.equal(snapshot.sourceByPath.size, 1)
      assert.ok(
        snapshot.files.includes('acme/app-a/a.graphql') &&
          snapshot.files.includes('acme/app-a/b.graphql'),
      )
      assert.ok(!snapshot.files.includes('acme/app-a/big.graphql'))
    } finally {
      rmSync(reposDir, { recursive: true, force: true })
    }
  })

  it('a clean walk reports zero drops', () => {
    const reposDir = mkdtempSync(join(tmpdir(), 'kovo-dropped-ops-'))
    try {
      mkdirSync(join(reposDir, 'acme', 'app-b'), { recursive: true })
      writeFileSync(join(reposDir, 'acme', 'app-b', 'schema.graphql'), 'type Query { a: Int }\n')
      const stats = buildStaticWorkspaceSnapshot(reposDir, { retainSource: () => true }).walkStats
      assert.equal(stats.kind, 'walked')
      if (stats.kind !== 'walked') return
      assert.equal(stats.oversizeSkipped, 0)
      assert.deepEqual({ ...stats.retainedUncached }, { total_bytes: 0, unreadable: 0 })
    } finally {
      rmSync(reposDir, { recursive: true, force: true })
    }
  })
})
