/**
 * v4 M7 discovery suite: request path normalization and the ONE canonical declared-spec reader
 * (`declaredSpecDocumentOperations`: YAML, `$ref`, composition, servers base path, Swagger 2 bodies) that Phase-0
 * declared-surface ingestion and the repo route IR share.
 *
 * Consolidates the former tests/v4-m7-discovery, tests/v4-m7-heldout2 and tests/v4-m7-spa files.
 * (tests/v4-m7-orch stays standalone: it is pinned in scripts/test-tiers.ts CORE_GATE_INVARIANT_TESTS.)
 */

import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { normalizeEndpointTemplate } from '../src/server/core/dedup/dedupe.ts'
import { declaredSpecDocumentOperations } from '../src/server/discovery/graph/world-graph-openapi.ts'
import { parseJsonOrYaml } from '../src/server/discovery/providers/phase0/surface-parsers.ts'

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
      const ops = declaredSpecDocumentOperations(asDoc(yaml))
      assert.equal(ops.length, 1)
      const op = ops[0]!
      assert.equal(op.method, 'PATCH')
      assert.equal(op.routePath, '/v2/profiles/{profileId}', 'servers base path is prefixed; {param} preserved')
      assert.deepEqual(op.params, [{ name: 'profileId', location: 'path' }])
      assert.deepEqual([...op.bodyKeys].sort(), ['address', 'displayName'], 'allOf + $ref body keys resolve')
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
      const [op] = declaredSpecDocumentOperations(doc)
      assert.ok(op)
      assert.deepEqual([...op.bodyKeys].sort(), ['price', 'title'])
      assert.deepEqual(op.params, [{ name: 'attachment', location: 'form' }], 'Swagger 2 formData maps to form')
    })

    test('parses YAML mappings/sequences without a YAML dependency', () => {
      const parsed = parseJsonOrYaml('a:\n  - b: 1\n    c: two\n  - plain\nd:\n  - "quoted # not a comment"\n')
      assert.deepEqual(parsed, { a: [{ b: 1, c: 'two' }, 'plain'], d: ['quoted # not a comment'] })
    })
  })
})
