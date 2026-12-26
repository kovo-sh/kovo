/**
 * pmr-338415b74eb2 (Rung 1, hermetic, `$0`): a runtime-served OpenAPI / Swagger body reaches `openapi-routes.jsonl`
 * through the ONE declared-spec codec (`extractDeclaredRouteIR`) and the ONE `openapiRouteRow` projection the repo
 * walk writes, so the same document yields the same rows (request-body param slots, `:param` templates) on both
 * paths; YAML is parsed, and the registered per-file ceiling reports a truncation row instead of reading on.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { DECLARED_SPEC_MAX_FILE_BYTES } from '../src/server/core/budgets/run-safety-budgets-repo-topology.ts'
import { extractDeclaredRouteIR } from '../src/server/discovery/route-ir/declared-spec-routes.ts'
import { placeDeclaredRoute } from '../src/server/discovery/graph/world-graph-openapi.ts'
import { openapiRouteRow } from '../src/server/engine/coding-swarm/seam-surface.ts'
import { servedSpecRoutesOf } from '../src/server/engine/coding-swarm/served-openapi-ops.ts'

const TARGET = 'http://127.0.0.1:9'
const AT = { served: TARGET, target: TARGET }
const ARTIFACT = '/kovo-scratch/exchanges/r1-e1.body'

const SPEC = {
  openapi: '3.0.3',
  info: { title: 'app-a', version: '1' },
  servers: [{ url: '/api' }],
  paths: {
    '/items/{id}': {
      patch: {
        parameters: [
          { name: 'id', in: 'path' },
          { name: 'dryRun', in: 'query' },
        ],
        requestBody: {
          content: {
            'application/json': {
              schema: { type: 'object', properties: { title: { type: 'string' } } },
            },
          },
        },
        security: [{ bearer: [] }],
      },
    },
  },
}

describe('servedSpecRoutesOf (one declared-spec codec)', () => {
  it('yields exactly the repo-walk openapiRouteRow projection (body slots kept), sourced at the archive', () => {
    const body = JSON.stringify(SPEC)
    const served = servedSpecRoutesOf(body, ARTIFACT, AT)
    const repo = extractDeclaredRouteIR({
      source: { kind: 'files', files: [{ path: 'openapi.json', content: body }] },
      signal: null,
    }).records.flatMap(r =>
      placeDeclaredRoute(r, [TARGET], () => false).routes.map(p => openapiRouteRow(r, p, TARGET)),
    )
    assert.deepEqual(
      served.rows.map(r => r.row),
      repo.map(r => ({ ...r, sourceFile: ARTIFACT })),
    )
    assert.deepEqual(served.rows[0]!.row.paramSlots, [
      { name: 'id', location: 'path' },
      { name: 'dryRun', location: 'query' },
      { name: 'title', location: 'body' },
    ])
    assert.equal(served.rows[0]!.op, 'PATCH /api/items/:id')
  })

  it('parses a served YAML Swagger document through the same codec', () => {
    const yaml = [
      "swagger: '2.0'",
      'info: { title: app-b, version: "1" }',
      'basePath: /v2',
      'paths:',
      '  /orders/{orderId}:',
      '    delete: {}',
    ].join('\n')
    const served = servedSpecRoutesOf(yaml, ARTIFACT, AT)
    assert.deepEqual(
      served.rows.map(r => r.op),
      ['DELETE /v2/orders/:orderId'],
    )
  })

  it('keeps a cross-origin server origin on the ledger key and the row template', () => {
    const doc = { ...SPEC, servers: [{ url: 'http://127.0.0.2:8080/api' }] }
    const [r] = servedSpecRoutesOf(JSON.stringify(doc), ARTIFACT, AT).rows
    assert.equal(r!.op, 'PATCH http://127.0.0.2:8080/api/items/:id')
    assert.equal(r!.row.pathTemplate, 'http://127.0.0.2:8080/api/items/:id')
  })

  it('rebinds an out-of-scope server origin to the target, keeping its mounted pathname', () => {
    const doc = { ...SPEC, servers: [{ url: 'https://placeholder.invalid/app-context/api' }] }
    const served = servedSpecRoutesOf(JSON.stringify(doc), ARTIFACT, AT, new Set([TARGET]))
    assert.equal(served.rebound, true)
    assert.equal(served.rows[0]!.op, 'PATCH /app-context/api/items/:id')
    assert.equal(served.rows[0]!.row.pathTemplate, '/app-context/api/items/:id')
    assert.equal(served.rows[0]!.row.opKey, 'http:PATCH /app-context/api/items/:id')
  })

  it('keeps an in-scope cross-origin server origin when allowedOrigins names it', () => {
    const doc = { ...SPEC, servers: [{ url: 'http://127.0.0.2:8080/api' }] }
    const scope = new Set([TARGET, 'http://127.0.0.2:8080'])
    const served = servedSpecRoutesOf(JSON.stringify(doc), ARTIFACT, AT, scope)
    assert.equal(served.rebound, false)
    assert.equal(served.rows[0]!.op, 'PATCH http://127.0.0.2:8080/api/items/:id')
  })

  it('an operation server names its own in-scope origin; the document mount is unchanged', () => {
    const files = 'http://127.0.0.2:8080'
    const doc = {
      ...SPEC,
      paths: { '/up': { get: {}, put: { servers: [{ url: `${files}/v2` }] } } },
    }
    const served = servedSpecRoutesOf(JSON.stringify(doc), ARTIFACT, AT, new Set([TARGET, files]))
    assert.deepEqual(served.rows.map(r => r.op).sort(), ['GET /api/up', `PUT ${files}/v2/up`])
    assert.equal(served.mount, '/api')
    const blocked = servedSpecRoutesOf(JSON.stringify(doc), ARTIFACT, AT, new Set([TARGET]))
    assert.deepEqual(blocked.rows.map(r => r.op).sort(), ['GET /api/up', 'PUT /v2/up'])
    assert.equal(blocked.rebound, true)
  })

  it('a body over the registered per-file ceiling is a truncation row, never parsed', () => {
    const pad = ' '.repeat(DECLARED_SPEC_MAX_FILE_BYTES)
    const served = servedSpecRoutesOf(`${JSON.stringify(SPEC)}${pad}`, ARTIFACT, AT)
    assert.deepEqual(served.rows, [])
    assert.ok(served.truncated.some(t => t.budget === 'maxFileBytes' && t.dropped > 0))
  })

  it('a non-spec body declares nothing', () => {
    const served = servedSpecRoutesOf(JSON.stringify({ items: [], paths: {} }), ARTIFACT, AT)
    assert.deepEqual(served.rows, [])
  })
})
