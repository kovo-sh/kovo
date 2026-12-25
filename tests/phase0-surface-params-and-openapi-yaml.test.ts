/**
 * Phase-0 parameter-name and OpenAPI YAML regressions (Deep Audit R2 L05 P0-2 / P0-4) (Rung-1, hermetic, < 5s):
 *   1. the Phase-0 surface classifier admits Rails / PHP / JSON:API bracket parameters (`user[role]`,
 *      `filter[author_id]`, `ids[]`) and OData `$filter` instead of silently dropping them before `endpoint_params`,
 *      while still rejecting control chars, whitespace, wire delimiters, and prototype-accessor segments;
 *   2. OpenAPI YAML parses through the YAML 1.2 engine: zero-indent block sequences (`security:\n- bearerAuth: []`)
 *      keep their declared `security` requirements and every sibling `paths` entry.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  declaredSpecDocumentOperations,
  isOpenApiDocument,
} from '../src/server/discovery/graph/world-graph-openapi.ts'
import type { ParamLocation } from '../src/domain.ts'
import { upsertSurfaceParam } from '../src/server/discovery/providers/phase0/surface-classifier.ts'
import { parseJsonOrYaml } from '../src/server/discovery/providers/phase0/surface-parsers.ts'
import { extractDeclaredRouteIR } from '../src/server/discovery/route-ir/declared-spec-routes.ts'

/** Wire-safety verdict of the ONE Phase-0 param write (a recording store; `true` = the row was persisted). */
function isUseful(name: string, location: ParamLocation): boolean {
  const storage = { upsertEndpointParam: () => undefined as never }
  return upsertSurfaceParam(storage, {
    runId: 'r',
    endpointId: 'e',
    name,
    location,
    source: 'test',
  })
}

describe('surface classifier: structural parameter-name check', () => {
  test('bracket and `$` parameter names survive', () => {
    for (const name of [
      'user[role]',
      'filter[author_id]',
      'ids[]',
      'page[size]',
      '$filter',
      '$top',
      'a[b][0][c]',
    ]) {
      assert.equal(isUseful(name, 'query'), true, `query ${name}`)
      assert.equal(isUseful(name, 'form'), true, `form ${name}`)
    }
    assert.equal(isUseful('user[role]', 'json'), true)
    assert.equal(isUseful('X-Request-Id', 'header'), true)
  })

  test('control chars, whitespace, delimiters, oversize, and prototype accessors are rejected', () => {
    for (const name of [
      '',
      'a b',
      'a\tb',
      'a\u0000b',
      'a\u0085b',
      'a&b',
      'a=b',
      'a?b',
      'a#b',
      'a/b',
      'a;b',
      'a%20',
    ]) {
      assert.equal(isUseful(name, 'query'), false, JSON.stringify(name))
    }
    assert.equal(isUseful('x'.repeat(129), 'query'), false)
    assert.equal(isUseful('x'.repeat(128), 'query'), true)
    for (const name of ['user[__proto__]', 'a[constructor][prototype]', '__proto__']) {
      assert.equal(isUseful(name, 'json'), false, name)
    }
    assert.equal(isUseful('filter.status', 'query'), true)
    assert.equal(isUseful('a.b', 'json'), true)
  })
})

const OPENAPI_YAML = [
  'openapi: 3.0.0',
  'info:',
  '  title: t',
  '  version: "1"',
  'security:',
  '- bearerAuth: []',
  'paths:',
  '  /posts:',
  '    get:',
  '      parameters:',
  '      - name: filter[author_id]',
  '        in: query',
  '      - name: $filter',
  '        in: query',
  '      - name: ids[]',
  '        in: query',
  '      responses: {}',
  '  /admin/users/{id}:',
  '    patch:',
  '      security:',
  '      - apiKey: []',
  '        oauth: [admin]',
  '      parameters:',
  '      - name: id',
  '        in: path',
  '        required: true',
  '      requestBody:',
  '        content:',
  '          application/x-www-form-urlencoded:',
  '            schema:',
  '              type: object',
  '              properties:',
  '                user[role]: {type: string}',
  '      responses: {}',
  '  /public:',
  '    get:',
  '      security: []',
  '      responses: {}',
  '',
].join('\n')

describe('OpenAPI YAML: declared security and bracket params preserved', () => {
  test('zero-indent sequences keep document + operation security and every path', () => {
    const doc = parseJsonOrYaml(OPENAPI_YAML)
    assert.ok(isOpenApiDocument(doc))
    assert.deepEqual(doc.security, [{ bearerAuth: [] }])
    const ops = new Map(
      declaredSpecDocumentOperations(doc).map(op => [`${op.method} ${op.rawPath}`, op]),
    )
    assert.deepEqual([...ops.keys()].sort(), [
      'GET /posts',
      'GET /public',
      'PATCH /admin/users/{id}',
    ])
    assert.deepEqual(ops.get('GET /posts')?.securitySchemes, ['bearerAuth'])
    assert.deepEqual(ops.get('PATCH /admin/users/{id}')?.securitySchemes, ['apiKey', 'oauth'])
    assert.deepEqual(ops.get('GET /public')?.securitySchemes, [])
    const postsParams = ops.get('GET /posts')?.params ?? []
    assert.deepEqual(
      postsParams.map(p => p.name),
      ['filter[author_id]', '$filter', 'ids[]'],
    )
    assert.ok(postsParams.every(p => isUseful(p.name, 'query')))
    assert.deepEqual(ops.get('PATCH /admin/users/{id}')?.bodyKeys, ['user[role]'])
  })

  test('route IR carries the declared security as the guard chain', () => {
    const ir = extractDeclaredRouteIR({
      source: { kind: 'files', files: [{ path: 'openapi.yaml', content: OPENAPI_YAML }] },
      signal: null,
    })
    assert.equal(ir.diagnostics.parseFailures, 0)
    const guards = new Map(ir.records.map(r => [`${r.method} ${r.pathTemplate}`, r.guardChain]))
    assert.equal(guards.size, 3)
    assert.deepEqual([...guards.values()].map(g => [...g].sort()).sort(), [
      [],
      ['apiKey', 'oauth'],
      ['bearerAuth'],
    ])
  })

  test('malformed YAML fails closed as null and is counted', () => {
    const bad = 'openapi: 3.0.0\npaths:\n  /a: [unterminated\n'
    assert.equal(parseJsonOrYaml(bad), null)
    const ir = extractDeclaredRouteIR({
      source: { kind: 'files', files: [{ path: 'bad.yaml', content: bad }] },
      signal: null,
    })
    assert.equal(ir.diagnostics.parseFailures, 1)
    assert.equal(ir.records.length, 0)
  })
})
