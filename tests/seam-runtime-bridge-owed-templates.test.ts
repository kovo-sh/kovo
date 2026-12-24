/**
 * Post-merge P0 pmr-9678f5d42a78: only wire operations the host captured are owed coverage. Declared spec / catalog
 * rows (uploaded OpenAPI, Phase-0 runtime catalogs) and host placeholders never seed the ledger unless the broker's
 * wire catalog really captured them; an undeployed declared row would otherwise hold `coverage_converged` open.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { owedTemplates } from '../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import type { GridRoute, GridRouteProvenance } from '../src/server/engine/proxy-grid.ts'
import { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'

const ORIGIN = 'http://127.0.0.1:4100'

const route = (
  method: string,
  pathTemplate: string,
  provenance: GridRouteProvenance,
): GridRoute => ({
  routeKey: `${ORIGIN} ${method} ${pathTemplate}`,
  origin: ORIGIN,
  method,
  pathTemplate,
  authSchemes: [],
  isMutation: method !== 'GET',
  isAuthInfra: false,
  authoritative: true,
  provenance,
})

const keys = (templates: readonly { method: string; pathTemplate: string }[]) =>
  templates.map(t => `${t.method} ${t.pathTemplate}`).sort()

test('declared spec/catalog rows and placeholders are never owed; captured rows are', () => {
  const routes = [
    route('GET', '/api/orders/{id}', 'captured'),
    route('DELETE', '/api/admin/purge', 'declared'), // uploaded spec row, never deployed
    route('POST', '/api/v2/export', 'declared'), // runtime catalog row
    route('GET', '/', 'placeholder'),
  ]
  assert.deepEqual(keys(owedTemplates({ routes, wireCatalog: null }, [ORIGIN])), [
    'GET /api/orders/{id}',
  ])
})

test('a declared row the broker really captured is owed through the wire catalog', t => {
  const wireCatalog = new WireTemplateCatalog()
  t.after(() => wireCatalog.dispose())
  assert.ok(
    wireCatalog.record({
      origin: ORIGIN,
      method: 'POST',
      path: '/api/v2/export',
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: '{}',
      responseStatus: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{}',
      personaLabel: 'alice',
    }),
  )
  const routes = [route('POST', '/api/v2/export', 'declared'), route('GET', '/', 'placeholder')]
  assert.deepEqual(keys(owedTemplates({ routes, wireCatalog }, [ORIGIN])), ['POST /api/v2/export'])
})
