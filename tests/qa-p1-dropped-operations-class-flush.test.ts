/**
 * QA P1 class flush (`dropped-operations`): OpenAPI / source-map / static-workspace discovery never silently drops a
 * declared operation. Each site either preserves the operation or reports the drop in structured telemetry.
 *
 *   1. `isOpenApiDocument`: an unquoted YAML `swagger: 2.0` / `openapi: 3.0` (parsed as a number) is still a spec.
 *   2. `declaredSpecDocumentOperations`: `trace` / `query` operations and local `$ref` Path Items are kept.
 *   3. `indexSourceModules`: optional / constrained route literals and `trace` registrations are still counted.
 *   4. `buildStaticWorkspaceSnapshot`: oversize and uncached `retainSource` files are counted, never silent.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type { SourceWalkPort } from '../src/server/core/coverage/source-map-frontier.ts'
import { indexSourceModules } from '../src/server/core/coverage/source-map-frontier.ts'
import {
  isHttpOperationMethodKey,
  isOpenApiDocument,
} from '../src/server/core/http/openapi-document.ts'
import { declaredSpecDocumentOperations } from '../src/server/discovery/graph/world-graph-openapi.ts'
import { parseJsonOrYaml } from '../src/server/discovery/providers/phase0/surface-parsers.ts'
import { buildStaticWorkspaceSnapshot } from '../src/server/static-workspace-snapshot.ts'

const ops = (doc: Record<string, unknown>): string[] =>
  declaredSpecDocumentOperations(doc)
    .map(op => `${op.method} ${op.routePath}`)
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
    const del = declaredSpecDocumentOperations(doc).find(op => op.method === 'DELETE')
    assert.deepEqual(del?.params, [{ name: 'id', location: 'path' }])
    assert.deepEqual(del?.bodyKeys, ['reason'])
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

describe('dropped-operations: source-map frontier route literals', () => {
  const walkOf =
    (files: Record<string, string>): SourceWalkPort =>
    () => ({
      files: Object.entries(files).map(([rel, text]) => ({
        rel,
        ext: rel.slice(rel.lastIndexOf('.')),
        text,
      })),
      truncated: false,
      oversizeSkipped: 0,
    })
  const rank = (text: string, rel = 'routes.php') =>
    indexSourceModules('/repo', walkOf({ [rel]: text })).modules.find(m => m.rel === rel)

  it('counts optional / constrained / interpolated parameter literals as route registrations', () => {
    assert.equal(
      rank("Route::get('/users/{id?}', [UserController::class, 'show']);")?.routeRegistrations,
      1,
    )
    assert.equal(
      rank("app.get('/users/:id?', show)\napp.put('/users/:id(\\\\d+)', save)", 'r.js')
        ?.routeRegistrations,
      2,
    )
    assert.equal(rank('get "/users/#{prefix}/items" do\nend', 'r.rb')?.routeRegistrations, 1)
  })

  it('counts `trace` registrations through the shared operation-method table', () => {
    assert.equal(rank('router.trace("/debug", h)', 'r.ts')?.routeRegistrations, 1)
    assert.equal(rank('@TraceMapping("/debug")', 'R.java')?.routeRegistrations, 1)
  })

  it('still refuses non-path strings and non-method words', () => {
    assert.equal(rank('log.info("/ not a path")', 'r.ts')?.routeRegistrations, 0)
    assert.equal(rank('mapping("/x")', 'r.ts')?.routeRegistrations, 0)
    assert.equal(rank("headers.get('content-type')\nmap.get('id')", 'r.ts')?.routeRegistrations, 0)
    assert.equal(rank("t('greeting')\nrequire('./util')", 'r.ts')?.pathLiteralCalls, 0)
  })

  it('counts slashless relative route templates (segment separator or leading route parameter)', () => {
    assert.equal(rank("@Get(':id')\n@Put('{id}')", 'c.ts')?.routeRegistrations, 2)
    assert.equal(rank("get 'users/:id', to: 'u#show'", 'r.rb')?.routeRegistrations, 1)
    assert.equal(rank("path('api/users/<int:pk>/', view)", 'urls.py')?.pathLiteralCalls, 1)
  })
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
