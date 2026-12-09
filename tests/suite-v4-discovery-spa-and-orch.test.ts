/**
 * v4 M7 discovery suite: generic Phase-0 parameter extraction, path normalization, and SPA/API
 * discovery primitives (module/manifest recursion, OpenAPI depth, XHR shapes, soft-404 calibration).
 *
 * Consolidates the former tests/v4-m7-discovery, tests/v4-m7-heldout2 and tests/v4-m7-spa files.
 * Each former file lives in its own `describe` block with its original cases and assertions unchanged.
 * (tests/v4-m7-orch stays standalone: it is pinned in scripts/test-tiers.ts CORE_GATE_INVARIANT_TESTS.)
 */

import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { normalizeEndpointTemplate } from '../src/server/core/dedup/dedupe.ts'
import {
  bodyStructuralSignature,
  extractAssetReferences,
  extractHtmlLinksAndScripts,
  extractJsModuleImports,
  extractJsonFieldNames,
  extractJsonLinkTargets,
  extractJsonRecordIds,
  isSoftNotFound,
  normalizeDiscoveryTemplate,
  parseJsonOrYaml,
  parseOpenApiDoc,
} from '../src/server/discovery/providers/phase0-recon.ts'
import { Store } from '../src/server/store.ts'
import { makeStore, makeTempDir } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// Consolidated from tests/v4-m7-discovery.test.ts.
describe('v4-m7 discovery: generic parameter extraction', () => {
  /**
   * M7 discovery stream: generic parameter extraction (OpenAPI / HTML / JS / XML shape probes)
   * in the live Phase-0 recon provider. (The route-semantics -> hypothesis mapping cases covered the
   * procedural harness deleted in Benchmarks v2 Phase 1a.)
   *
   * These tests use synthetic fixtures only; no benchmark challenge identifiers or endpoint
   * literals from any manifest appear in engine-facing assertions.
   */

  function makeRunStore(t: TestContext): { storage: Store; runId: string; origin: string; scopeRevision: number } {
    const dir = makeTempDir(t, 'kovo-m7-discovery-')
    const storage = new Store(dir)
    t.after(() => {
      try { storage.close() } catch { /* already closed */ }
    })
    const origin = 'https://app.fixture.test'
    const { id: projectId } = storage.createProject({
      requestId: randomUUID(), name: 'M7 discovery fixtures', environment: 'local-lab', seeds: [origin],
    } as unknown as Parameters<Store['createProject']>[0])
    const { id: runId } = storage.createRun({
      requestId: randomUUID(), projectId, goal: 'M7 discovery unit fixtures', sourceMode: 'prepared',
      capabilityTier: 3, budgetUsd: 1, budgetRequests: 500, maxRpsPerOrigin: 10, workerConcurrency: 2, workerMaxTurns: 20,
    } as unknown as Parameters<Store['createRun']>[0])
    storage.command({ requestId: randomUUID(), runId, action: 'discover', consent: true })
    const assetIds = storage.runDetail(runId).run.candidates.map(c => c.id)
    storage.command({ requestId: randomUUID(), runId, action: 'scope', expectedScopeRevision: 0, assetIds, consent: true } as unknown as Parameters<Store['command']>[0])
    return { storage, runId, origin, scopeRevision: storage.runDetail(runId).run.scopeRevision }
  }

  describe('M7 discovery: HTML form/control/link extraction', () => {
    test('records link query parameters, form enctype, and standalone controls', () => {
      const html = `<!doctype html><html><body>
      <a href="/greet?name=guest&lang=en">Greeting</a>
      <a href="/assets/app.css">asset</a>
      <form method="POST" action="/account/search" enctype="multipart/form-data">
        <input type="hidden" name="_csrf" value="tok">
        <input type="text" name="q" value="invoices">
        <select name="scope"><option>all</option></select>
      </form>
      <section>
        <input id="display-name" name="display-name" type="text">
        <button id="continue" type="button">Continue</button>
      </section>
    </body></html>`
      const parsed = extractHtmlLinksAndScripts(html, 'https://app.fixture.test')
      assert.deepEqual(parsed.links, ['/greet?name=guest&lang=en'])
      assert.equal(parsed.forms.length, 1)
      assert.equal(parsed.forms[0].action, '/account/search')
      assert.equal(parsed.forms[0].method, 'POST')
      assert.equal(parsed.forms[0].enctype, 'multipart/form-data')
      assert.deepEqual(parsed.forms[0].inputs, ['_csrf', 'q', 'scope'])
      const names = parsed.inputs.map(i => i.name)
      assert.ok(names.includes('display-name'), 'standalone named control must be recorded')
      assert.ok(names.includes('q'), 'in-form controls must also appear in the control inventory')
      const display = parsed.inputs.find(i => i.name === 'display-name')
      assert.equal(display?.id, 'display-name')
      assert.equal(display?.type, 'text')
    })
  })

  describe('M7 discovery: OpenAPI parameter extraction', () => {
    test('extracts query/header params and JSON, XML and urlencoded body properties', t => {
      const { storage, runId, origin, scopeRevision } = makeRunStore(t)
      const doc = {
        openapi: '3.0.3',
        paths: {
          '/api/search': {
            post: {
              parameters: [
                { name: 'trace', in: 'header', schema: { type: 'string' } },
                { name: 'ref', in: 'query', schema: { type: 'string' } },
              ],
              requestBody: {
                content: {
                  'application/json': { schema: { properties: { term: { type: 'string' }, filter: { type: 'string' } } } },
                  'application/xml': { schema: { properties: { criteria: { type: 'string', xml: { name: 'query' } } } } },
                  'application/x-www-form-urlencoded': { schema: { properties: { page: { type: 'integer' } } } },
                },
              },
            },
          },
          '/api/legacy': {
            post: {
              parameters: [{ in: 'body', name: 'payload', schema: { properties: { title: { type: 'string' } } } }],
            },
          },
        },
      }
      const dynamicPaths = new Set<string>()
      const dynamicParams = new Set<string>()
      const res = parseOpenApiDoc(JSON.stringify(doc), origin, storage, runId, scopeRevision, dynamicPaths, dynamicParams)
      assert.equal(res.endpoints, 2)
      assert.ok(dynamicPaths.has('/api/search') && dynamicPaths.has('/api/legacy'))

      const endpoints = storage.listEndpoints(runId, { origin })
      const search = endpoints.find(e => e.pathTemplate === '/api/search' && e.method === 'POST')
      assert.ok(search)
      const params = storage.listEndpointParams(runId).filter(p => p.endpointId === search.id)
      const seen = params.map(p => `${p.name}@${p.location}`).sort()
      assert.deepEqual(seen, [
        'filter@json', 'page@form', 'query@xml', 'ref@query', 'term@json', 'trace@header',
      ].sort())
      const legacy = endpoints.find(e => e.pathTemplate === '/api/legacy')
      assert.ok(legacy)
      assert.ok(storage.listEndpointParams(runId).some(p => p.endpointId === legacy.id && p.name === 'title' && p.location === 'json'))
    })
  })
})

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
describe('v4-m7 SPA/API discovery', () => {
  /**
   * M7/v5-M2 SPA/API discovery stream: JS module/manifest recursion, deep OpenAPI (YAML +
   * `$ref`/composition + servers), JSON navigation / XHR response shapes, and soft-404 calibration.
   *
   * Fixtures are synthetic; no benchmark challenge literals appear in engine-facing assertions.
   */

  function makeRunStore(t: TestContext): { storage: Store; runId: string; origin: string; scopeRevision: number } {
    const { storage } = makeStore(t, 'kovo-m7-spa-')
    const origin = 'https://spa.fixture.test'
    const { id: projectId } = storage.createProject({
      requestId: randomUUID(), name: 'M7 SPA fixtures', environment: 'local-lab', seeds: [origin],
    } as unknown as Parameters<Store['createProject']>[0])
    const { id: runId } = storage.createRun({
      requestId: randomUUID(), projectId, goal: 'M7 SPA discovery unit fixtures', sourceMode: 'prepared',
      capabilityTier: 3, budgetUsd: 1, budgetRequests: 900, maxRpsPerOrigin: 10, workerConcurrency: 2, workerMaxTurns: 20,
    } as unknown as Parameters<Store['createRun']>[0])
    storage.command({ requestId: randomUUID(), runId, action: 'discover', consent: true })
    const assetIds = storage.runDetail(runId).run.candidates.map(c => c.id)
    storage.command({ requestId: randomUUID(), runId, action: 'scope', expectedScopeRevision: 0, assetIds, consent: true } as unknown as Parameters<Store['command']>[0])
    return { storage, runId, origin, scopeRevision: storage.runDetail(runId).run.scopeRevision }
  }

  describe('M7 SPA: module and manifest recursion', () => {
    test('follows module imports, manifests and build chunk references', () => {
      const code = `
      import { loadConfig } from '/api.js'
      export { call } from './client.ts'
      import('/lazy/chunk.js')
      import 'https://cdn.example.invalid/lib.js'
      self.__BUILD_MANIFEST = { "/dashboard": ["static/pages/dashboard-abc.js"] }
    `
      assert.deepEqual(extractJsModuleImports(code), ['/api.js', './client.ts', '/lazy/chunk.js'])
      const assets = extractAssetReferences(code)
      assert.ok(assets.includes('static/pages/dashboard-abc.js') === false, 'relative chunk paths are resolved by the caller, not emitted bare')
      assert.ok(extractAssetReferences(`const m = { "/app.js": "/assets/app-123.js", "/app.css": "/assets/app.css" }`).includes('/assets/app-123.js'))
    })
  })

  describe('M7 SPA: discovery template normalization', () => {
    test('preserves named parameters and casing, normalizing only token shapes', () => {
      assert.equal(normalizeDiscoveryTemplate('/api/orgs/:orgId/invoices/:invoiceId'), '/api/orgs/:orgId/invoices/:invoiceId')
      assert.equal(normalizeDiscoveryTemplate('/api/getInvoice'), '/api/getInvoice')
      assert.equal(normalizeDiscoveryTemplate('/trpc/user.getById'), '/trpc/user.getById')
      assert.equal(normalizeDiscoveryTemplate('/api/items/[id]'), '/api/items/:id')
      assert.equal(normalizeDiscoveryTemplate('/api/items/{id}'), '/api/items/:id')
      assert.equal(normalizeDiscoveryTemplate('/api/items/<int:id>/view/'), '/api/items/:id/view')
    })
  })

  describe('M7 SPA: OpenAPI depth (YAML, $ref, composition, servers)', () => {
    test('resolves nested local $ref and prefixes the servers base path', t => {
      const { storage, runId, origin, scopeRevision } = makeRunStore(t)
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
      const res = parseOpenApiDoc(yaml, origin, storage, runId, scopeRevision, new Set(), new Set())
      assert.equal(res.endpoints, 1)
      const ep = storage.listEndpoints(runId, { origin })[0]
      assert.ok(ep)
      assert.equal(ep.pathTemplate, '/v2/profiles/{profileId}', 'servers base path is prefixed; {param} preserved')
      const params = storage.listEndpointParams(runId).map(p => `${p.name}@${p.location}`)
      for (const expected of ['profileId@path', 'displayName@json', 'address.city@json']) {
        assert.ok(params.includes(expected), `missing ${expected} in ${params.join(',')}`)
      }
    })

    test('extracts Swagger 2 body and formData parameters through definitions', t => {
      const { storage, runId, origin, scopeRevision } = makeRunStore(t)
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
      parseOpenApiDoc(JSON.stringify(doc), origin, storage, runId, scopeRevision, new Set(), new Set())
      const ep = storage.listEndpoints(runId, { origin }).find(e => e.method === 'POST')
      assert.ok(ep)
      const params = storage.listEndpointParams(runId).filter(p => p.endpointId === ep.id).map(p => `${p.name}@${p.location}`)
      assert.ok(params.includes('title@json'))
      assert.ok(params.includes('price@json'))
      assert.ok(params.includes('attachment@form'))
    })

    test('parses YAML mappings/sequences without a YAML dependency', () => {
      const parsed = parseJsonOrYaml('a:\n  - b: 1\n    c: two\n  - plain\nd:\n  - "quoted # not a comment"\n')
      assert.deepEqual(parsed, { a: [{ b: 1, c: 'two' }, 'plain'], d: ['quoted # not a comment'] })
    })
  })

  describe('M7 SPA: JSON navigation, XHR shapes and soft-404 calibration', () => {
    test('collects HATEOAS links, record ids and response field names', () => {
      const body = JSON.stringify({
        items: [
          { ext_id: 'TK-7', subject: 'Printer', status: 'open', _links: { self: { href: '/api/tickets/TK-7' } } },
        ],
        next: '/api/tickets?page=2',
      })
      const links = extractJsonLinkTargets(body, 'https://spa.fixture.test')
      assert.ok(links.includes('/api/tickets/TK-7'))
      assert.ok(links.includes('/api/tickets?page=2'))
      assert.deepEqual(extractJsonRecordIds(body), ['TK-7'])
      const fields = extractJsonFieldNames(body)
      assert.ok(fields.includes('subject'))
      assert.ok(fields.includes('status'))
    })

    test('soft-404 calibration rejects structurally identical catch-all responses only', () => {
      const shell = '<html><body><div id="app">Loading…</div><script src="/app.js"></script></body></html>'
      const calibration = {
        statuses: [200, 200],
        mediaTypes: ['text/html', 'text/html'],
        lengths: [shell.length, shell.length],
        signatures: [bodyStructuralSignature(shell), bodyStructuralSignature(shell)],
      }
      assert.ok(isSoftNotFound(calibration, { status: 200, mediaType: 'text/html', body: shell }))
      assert.ok(!isSoftNotFound(calibration, { status: 200, mediaType: 'application/json', body: '{"items":[]}' }))
      assert.ok(!isSoftNotFound(calibration, { status: 404, mediaType: 'text/html', body: shell }))
    })
  })
})
