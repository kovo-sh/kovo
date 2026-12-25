/**
 * R2-W5 normalizer parity and multi-file OpenAPI.
 *   F-04: `normalizeRouteShape` and `canonicalLeadOperationKey` agree on which segments are ids, so digit-bearing static
 *         words (`enable-2fa` / `disable-2fa`) never merge into one shape while real ids still fold.
 *   F-18: one placeholder predicate (`core/url/route-template.ts`) that accepts catch-all wildcards.
 *   F-09: a relative-file `$ref` resolves inside the walked repo only; every reference that does not is counted.
 * Hermetic (temp repos), < 5s.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import {
  extractRouteFamily,
  normalizeRouteShape,
} from '../src/server/core/coverage/obligation-priority.ts'
import { canonicalLeadOperationKey } from '../src/server/core/url/lead-operation-key.ts'
import { canonicalRoute, erasedRoute, matchesTemplate } from '../src/server/core/url/route-shape.ts'
import { isPlaceholderSegment } from '../src/server/core/url/route-template.ts'
import { extractDeclaredRouteIR } from '../src/server/discovery/route-ir/declared-spec-routes.ts'
import type { RouteIRResult } from '../src/server/discovery/route-ir/types.ts'
import {
  DECLARED_SPEC_ROUTE_IR_BUDGET,
  readRouteIRPaths,
  walkRouteIRFiles,
} from '../src/server/discovery/route-ir/walker.ts'
import {
  declaredTemplateIndexOf,
  matchDeclaredWriteSiblings,
} from '../src/server/engine/coding-swarm/declared-template-index.ts'
import {
  buildSurfaceTopology,
  bumpSurfaceTopology,
} from '../src/server/engine/coding-swarm/seam-surface.ts'
import { servedSpecRoutesOf } from '../src/server/engine/coding-swarm/served-openapi-ops.ts'

const temps: string[] = []
after(() => {
  for (const t of temps) rmSync(t, { recursive: true, force: true })
})

/** A temp directory holding `repo/` (the walked root) and, beside it, anything written under `../`. */
function repo(files: Readonly<Record<string, string>>): string {
  const base = mkdtempSync(join(tmpdir(), 'kovo-r2-w5-'))
  temps.push(base)
  const root = join(base, 'repo')
  mkdirSync(root)
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), body)
  }
  return root
}

const spec = (paths: unknown, extra: Record<string, unknown> = {}): string =>
  JSON.stringify({ openapi: '3.1.0', ...extra, paths })
const DELETE_ITEM = JSON.stringify({ delete: { responses: {} } })
const fromRoot = (root: string): RouteIRResult =>
  extractDeclaredRouteIR({ source: { kind: 'root', root }, signal: null })
const fromList = (root: string, paths: readonly string[]): RouteIRResult =>
  extractDeclaredRouteIR({ source: { kind: 'listed', root, paths }, signal: null })
const opsOf = (ir: RouteIRResult): string[] => ir.records.map(r => `${r.method} ${r.pathTemplate}`)

describe('F-04: route shape and lead key fold the same segments', () => {
  const LITERAL = ['enable-2fa', 'disable-2fa', 'login-2fa', 'search-v2', 'upload-s3', 'inv_2024a']
  const IDS = [
    '42',
    'org-1',
    'usr_123',
    '3f2504e0-4f89-41d3-9a0c-0305e82c3301',
    '01ARZ3NDEKTSV4RRFFQ69G5FAV',
    '9f86d081884c7d659a2feaa0c55ad015',
    'dGhpc0lzQVRva2VuMTIz',
    ':id',
    '{id}',
    '[id]',
  ]

  for (const [expected, segments] of [
    ['literal', LITERAL],
    ['folded', IDS],
  ] as const)
    for (const seg of segments)
      it(`${seg} is ${expected} in both`, () => {
        const want = expected === 'folded' ? '{id}' : seg
        assert.equal(normalizeRouteShape(`/api/x/${seg}`), `/api/x/${want}`)
        assert.equal(
          canonicalLeadOperationKey('POST', `/api/x/${seg}`).replace(':id', '{id}'),
          `POST /api/x/${want}`,
        )
      })

  it('keeps opposite writes in distinct shapes and families', () => {
    const [on, off] = ['/account/enable-2fa', '/account/disable-2fa']
    assert.notEqual(normalizeRouteShape(on), normalizeRouteShape(off))
    assert.notEqual(extractRouteFamily(on, undefined), extractRouteFamily(off, undefined))
  })
})

describe('F-18: one wildcard-aware placeholder predicate', () => {
  it('accepts every template syntax and no concrete segment', () => {
    const placeholders = [
      '*',
      '*path',
      ':id',
      ':id(\\d+)',
      '{id}',
      '{code:[0-9]{4}}',
      `{${'n'.repeat(80)}}`,
      '[id]',
      '[...slug]',
      '[[...slug]]',
      '<id>',
      '<int:id>',
      '%7Bid%7D',
    ]
    for (const s of placeholders) assert.equal(isPlaceholderSegment(s), true, s)
    for (const s of ['files', '42', 'usr_123', 'a*b', ':', '{}', '{a}-{b}', '%zz'])
      assert.equal(isPlaceholderSegment(s), false, s)
  })

  it('joins DELETE /files/*path to a concrete read and its collection', () => {
    const op = 'DELETE /files/*path'
    const declared = new Set(['/files/*path'])
    const index = declaredTemplateIndexOf([op], p => declared.has(p))
    assert.deepEqual([...index.writes], [['DELETE 2', [op]]])
    assert.deepEqual(matchDeclaredWriteSiblings('/files/readme', index), [op])
    assert.deepEqual(matchDeclaredWriteSiblings('/files', index), [op])
    assert.deepEqual(matchDeclaredWriteSiblings('/photos/readme', index), [])
    // A template with no literal would match any path, wildcard or not.
    assert.equal(declaredTemplateIndexOf(['DELETE /*path'], () => true).writes.size, 0)
  })

  it('route-shape views read wildcards through the same predicate', () => {
    assert.equal(canonicalRoute('/files/*path'), '/files/*path')
    assert.equal(erasedRoute('/files/*path'), '/files/{id}')
    assert.equal(normalizeRouteShape('/files/*path'), '/files/{id}')
    assert.equal(matchesTemplate('/files/*path', '/files/readme'), true)
  })
})

describe('F-09: multi-file OpenAPI', () => {
  const MULTI: Readonly<Record<string, string>> = {
    'api/openapi.yaml': [
      'openapi: 3.0.3',
      'paths:',
      '  /users/{id}:',
      '    $ref: ./paths/users.yaml#/item',
      '  /orders:',
      "    $ref: 'paths/orders.json'",
      'components:',
      '  parameters:',
      '    Trace: { name: X-Trace, in: header }',
      '',
    ].join('\n'),
    'api/paths/users.yaml': [
      'item:',
      '  parameters:',
      "    - $ref: '#/shared/Expand'",
      "    - $ref: '../openapi.yaml#/components/parameters/Trace'",
      '  delete: { responses: {} }',
      'shared:',
      '  Expand: { name: expand, in: query }',
      '',
    ].join('\n'),
    'api/paths/orders.json': JSON.stringify({
      post: {
        requestBody: {
          content: { 'application/json': { schema: { $ref: '../schemas/order.yaml' } } },
        },
      },
    }),
    'api/schemas/order.yaml': 'allOf:\n  - $ref: base.yaml\n  - properties: { total: {} }\n',
    'api/schemas/base.yaml': 'properties: { ownerId: {} }\n',
  }

  const assertMulti = (ir: RouteIRResult): void => {
    assert.deepEqual(opsOf(ir), ['DELETE /users/:id', 'POST /orders'])
    const slots = ir.records.map(r => r.paramSlots.map(s => `${s.location}:${s.name}`))
    assert.deepEqual(slots, [
      ['path:id', 'query:expand', 'header:X-Trace'],
      ['body:ownerId', 'body:total'],
    ])
    assert.deepEqual([...new Set(ir.records.map(r => r.sourceFile))], ['api/openapi.yaml'])
    assert.deepEqual(ir.diagnostics, { parseFailures: 0, unresolvedPathRefs: 0 })
    assert.deepEqual(ir.truncated, [])
  }

  it('resolves path items, parameters and schemas across files on the root walk', () => {
    assertMulti(fromRoot(repo(MULTI)))
  })

  it('resolves them on the listed read too', () => {
    assertMulti(fromList(repo(MULTI), Object.keys(MULTI)))
  })

  it('resolves a split `paths` object, a referenced operation and a percent-encoded pointer', () => {
    const root = repo({
      'openapi.json': spec({ $ref: './paths.json' }),
      'paths.json': JSON.stringify({
        '/a/{id}': { $ref: 'items.json#/~1a~1%7Bid%7D' },
        '/b': { get: { $ref: 'get-b.json' } },
      }),
      'items.json': JSON.stringify({ '/a/{id}': { patch: {} } }),
      'get-b.json': JSON.stringify({ parameters: [{ name: 'q', in: 'query' }] }),
    })
    const ir = fromRoot(root)
    assert.deepEqual(opsOf(ir), ['GET /b', 'PATCH /a/:id'])
    assert.deepEqual(ir.records[0]!.paramSlots, [{ name: 'q', location: 'query' }])
    assert.equal(ir.diagnostics.unresolvedPathRefs, 0)
  })

  it('refuses and counts every reference outside the walked files', () => {
    const root = repo({
      'openapi.json': spec({
        '/ok': { $ref: 'ok.json' },
        '/escape': { $ref: '../outside.json' },
        '/encoded': { $ref: '%2e%2e/outside.json' },
        '/absolute': { $ref: '/etc/spec.json' },
        '/remote': { $ref: 'https://specs.example.test/p.json' },
        '/link': { $ref: 'link.json' },
        '/dirlink': { $ref: 'linked/outside.json' },
        '/ignored': { $ref: 'private/p.json' },
        '/missing': { $ref: 'missing.json' },
        '/pointer': { $ref: 'ok.json#/nope' },
      }),
      'ok.json': DELETE_ITEM,
      '../outside.json': DELETE_ITEM,
      '.gitignore': 'private/\n',
      'private/p.json': DELETE_ITEM,
    })
    symlinkSync(join(root, '../outside.json'), join(root, 'link.json'))
    symlinkSync(join(root, '..'), join(root, 'linked'))
    const walked = fromRoot(root)
    assert.deepEqual(opsOf(walked), ['DELETE /ok'])
    assert.equal(walked.diagnostics.unresolvedPathRefs, 9)
    // The list names the symlinks outright: still refused.
    const listed = fromList(root, ['openapi.json', 'ok.json', 'link.json', 'linked/outside.json'])
    assert.deepEqual(opsOf(listed), ['DELETE /ok'])
    assert.equal(listed.diagnostics.unresolvedPathRefs, 9)
  })

  it('terminates on a reference cycle and counts it', () => {
    const root = repo({
      'openapi.json': spec({ '/loop': { $ref: 'a.json' } }),
      'a.json': JSON.stringify({ $ref: 'b.json' }),
      'b.json': JSON.stringify({ $ref: 'a.json' }),
    })
    const ir = fromRoot(root)
    assert.deepEqual(ir.records, [])
    assert.ok(ir.diagnostics.unresolvedPathRefs > 0)
  })

  it('charges a referenced file to the walk budget and reports the drop', () => {
    const root = repo({ 'openapi.json': spec({ '/x': { $ref: 'x.json' } }), 'x.json': DELETE_ITEM })
    const budget = { ...DECLARED_SPEC_ROUTE_IR_BUDGET, maxFiles: 2 }
    for (const walk of [
      walkRouteIRFiles(root, budget),
      readRouteIRPaths(root, ['openapi.json', 'x.json'], budget),
    ]) {
      assert.deepEqual(
        walk.files.map(f => f.path),
        ['openapi.json'],
      )
      assert.equal(walk.readReferenced('x.json'), DELETE_ITEM)
      assert.equal(walk.truncated.length, 0)
      assert.equal(walk.readReferenced('x.json'), null)
      assert.deepEqual(
        walk.truncated.map(t => [t.budget, t.dropped]),
        [['maxFiles', 1]],
      )
    }
  })

  it('counts a file reference of an in-memory document, which has no repo to read', () => {
    const files = Object.entries(MULTI).map(([path, content]) => ({ path, content }))
    const ir = extractDeclaredRouteIR({ source: { kind: 'files', files }, signal: null })
    assert.deepEqual(ir.records, [])
    assert.equal(ir.diagnostics.unresolvedPathRefs, 2)
    const body = spec({ '/a': { get: {} }, '/b': { $ref: 'b.json' } })
    const served = servedSpecRoutesOf(
      body,
      '/kovo-scratch/exchanges/x.body',
      'https://app.example.test',
    )
    assert.equal(served.rows.length, 1)
    assert.equal(served.unresolvedPathRefs, 1)
  })

  it('reaches the production surface counters', () => {
    const root = repo({
      ...MULTI,
      'broken.json': spec({ '/gone': { $ref: 'gone.json' } }),
    })
    const topology = buildSurfaceTopology(root)
    assert.deepEqual(opsOf(topology.openapiRoutes), ['DELETE /users/:id', 'POST /orders'])
    const counters: Record<string, number> = {}
    bumpSurfaceTopology((name, delta = 1) => {
      counters[name] = (counters[name] ?? 0) + delta
    }, topology)
    assert.equal(counters['surface.openapi_routes.unresolved_path_refs'], 1)
  })
})
