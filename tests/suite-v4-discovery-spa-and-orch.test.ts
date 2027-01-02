/**
 * v4 M7 discovery suite: request path normalization and the ONE canonical declared-spec reader
 * (`readDeclaredSpecDocument`: YAML, `$ref`, composition, servers base path, Swagger 2 bodies) that Phase-0
 * declared-surface ingestion and the repo route IR share.
 *
 * Consolidates the former tests/v4-m7-discovery, tests/v4-m7-heldout2 and tests/v4-m7-spa files.
 */

import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { normalizeEndpointTemplate } from '../src/server/core/dedup/finding-fingerprint.ts'
import { readDeclaredSpecDocument } from '../src/server/discovery/graph/world-graph-openapi.ts'
import { declaredBodyFieldPaths } from '../src/server/discovery/graph/world-graph-openapi-body.ts'
import { parseJsonOrYaml } from '../src/server/discovery/providers/phase0/surface-parsers.ts'
import { extractDeclaredRouteIR } from '../src/server/discovery/route-ir/declared-spec-routes.ts'
import {
  readRouteIRPaths,
  selectRouteIRFiles,
  walkRouteIRFiles,
} from '../src/server/discovery/route-ir/walker.ts'

// Consolidated from tests/v4-m7-heldout2.test.ts.
describe('v4-m7 held-out2: path normalization', () => {
  /**
   * M7 held-out climb (second stream): case-preserving request path normalization (Next.js
   * server actions).
   *
   * The procedural spec-synthesis / patch-attribution cases were removed with the frozen
   * harness (`benchmark-specs*` / `benchmark-live`) in Benchmarks v2 Phase 1a.
   */

  describe('M7 held-out2: request path normalization', () => {
    test('preserves case for request paths but lowercases fingerprints', () => {
      assert.equal(normalizeEndpointTemplate('/_actions/updateOrgPlan', { preserveCase: true }), '/_actions/updateOrgPlan')
      assert.equal(normalizeEndpointTemplate('/_actions/updateOrgPlan'), '/_actions/updateorgplan')
    })
  })
})

// Consolidated from tests/v4-m7-spa.test.ts.
describe('v4-m7 declared spec reader', () => {
  const asDoc = (raw: string): Record<string, unknown> => parseJsonOrYaml(raw) as Record<string, unknown>

  describe('M7 SPA: OpenAPI depth (YAML, $ref, composition, servers)', () => {
    test('resolves nested local $ref and prefixes the servers base path', () => {
      const yaml = `openapi: 3.0.3
servers:
  - url: https://api.example.test/v2
paths:
  /profiles/{profileId}:
    parameters:
      - $ref: "#/components/parameters/ProfileId"
    patch:
      requestBody:
        $ref: "#/components/requestBodies/ProfileBody"
components:
  parameters:
    ProfileId:
      name: profileId
      in: path
      schema:
        type: string
  requestBodies:
    ProfileBody:
      content:
        application/json:
          schema:
            $ref: "#/components/schemas/Profile"
  schemas:
    Profile:
      allOf:
        - properties:
            displayName:
              type: string
        - properties:
            address:
              $ref: "#/components/schemas/Address"
    Address:
      properties:
        city:
          type: string
`
      const ops = readDeclaredSpecDocument(asDoc(yaml), { kind: 'single_document' }).operations
      assert.equal(ops.length, 1)
      const op = ops[0]!
      assert.equal(op.method, 'PATCH')
      assert.equal(op.routePath, '/v2/profiles/{profileId}', 'servers base path is prefixed; {param} preserved')
      assert.deepEqual(op.params, [{ name: 'profileId', location: 'path' }])
      const keys = declaredBodyFieldPaths(op.bodies).map(b => b.name).sort()
      assert.deepEqual(keys, ['address', 'address.city', 'displayName'], 'allOf + $ref body keys resolve')
    })

    test('extracts Swagger 2 body and formData parameters through definitions', () => {
      const doc = {
        swagger: '2.0',
        paths: {
          '/api/items': {
            post: {
              parameters: [
                { in: 'body', name: 'payload', schema: { $ref: '#/definitions/Item' } },
                { in: 'formData', name: 'attachment', type: 'file' },
              ],
            },
          },
        },
        definitions: { Item: { properties: { title: { type: 'string' }, price: { type: 'number' } } } },
      }
      const [op] = readDeclaredSpecDocument(doc, { kind: 'single_document' }).operations
      assert.ok(op)
      assert.deepEqual([...declaredBodyFieldPaths(op.bodies).map(b => b.name)].sort(), ['price', 'title'])
      assert.deepEqual(op.params, [{ name: 'attachment', location: 'form' }], 'Swagger 2 formData maps to form')
    })

    test('parses YAML mappings/sequences without a YAML dependency', () => {
      const parsed = parseJsonOrYaml('a:\n  - b: 1\n    c: two\n  - plain\nd:\n  - "quoted # not a comment"\n')
      assert.deepEqual(parsed, { a: [{ b: 1, c: 'two' }, 'plain'], d: ['quoted # not a comment'] })
    })
  })
})

describe('declared specs committed under a build-output or vendor directory name', () => {
  const specFor = (path: string): string =>
    `openapi: 3.0.3\npaths:\n  ${path}:\n    get:\n      responses: {}\n`
  const repo = (
    t: { after: (fn: () => void) => void },
    files: Readonly<Record<string, string>>,
  ): string => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-committed-spec-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    for (const [rel, content] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), content)
    }
    return root
  }

  test('a committed dist/openapi.yaml is read by the disk walk, the listed read and the in-memory selection', t => {
    const files = {
      'dist/openapi.yaml': specFor('/orders'),
      'node_modules/dep/openapi.yaml': specFor('/dep'),
      'src/api/vendor/openapi.yaml': specFor('/payouts'),
    }
    const root = repo(t, files)
    const expected = ['dist/openapi.yaml', 'src/api/vendor/openapi.yaml']
    const memory = Object.entries(files).map(([path, content]) => ({ path, content }))
    for (const walk of [
      walkRouteIRFiles(root),
      readRouteIRPaths(root, Object.keys(files)),
      selectRouteIRFiles(memory),
    ]) {
      assert.deepEqual(
        walk.files.map(f => f.path),
        expected,
      )
    }
    const { records } = extractDeclaredRouteIR({ source: { kind: 'root', root }, signal: null })
    assert.deepEqual(records.map(r => r.sourceFile).sort(), expected)
  })

  test('clean twin: gitignored build output, node_modules and .git specs stay skipped', t => {
    const root = repo(t, {
      '.gitignore': 'dist/\n/build\nout/\ncoverage/\nvendor/\n',
      '.git/openapi.yaml': specFor('/git'),
      'api/openapi.yaml': specFor('/orders'),
      'build/openapi.yaml': specFor('/build'),
      'coverage/openapi.yaml': specFor('/coverage'),
      'node_modules/dep/openapi.yaml': specFor('/dep'),
      'out/openapi.yaml': specFor('/out'),
      'packages/web/dist/openapi.yaml': specFor('/dist'),
      'vendor/openapi.yaml': specFor('/vendor'),
    })
    assert.deepEqual(
      walkRouteIRFiles(root).files.map(f => f.path),
      ['api/openapi.yaml'],
    )
  })
})
