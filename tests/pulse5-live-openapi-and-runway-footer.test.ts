/**
 * PULSE5-P0 stream 3 (Rung 1, hermetic, `$0`):
 *
 *   - live wire OpenAPI feedback: a `2xx` explore exchange whose archived JSON body is an OpenAPI 3.x (`servers[0].url`
 *     pathname mounted) or Swagger 2.x (`basePath` mounted) document seeds `RunSurfaceAdapter` `discoveredRoutes` and
 *     appends its rows to the published `openapi-routes.jsonl`; non-spec JSON, non-2xx and clipped bodies are ignored;
 *   - `renderRootFooterDelta` keeps the `left=` runway on every per-turn delta while unchanged non-`left` segments
 *     stay elided.
 */
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, it } from 'node:test'

import {
  FRESH_ROOT_FOOTER,
  renderRootFooterDelta,
  type RootFooterSegment,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import { OPENAPI_ROUTES_DOC } from '../src/server/engine/coding-swarm/seam-surface.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import type { ProveExploreExchange } from '../src/server/verify/coding-prove/prove-explore.ts'
import { discoveredOps } from './helpers/route-coverage.ts'

const TARGET = 'http://127.0.0.1:9'
const dirs: string[] = []
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true })
})

function harness() {
  const root = mkdtempSync(join(tmpdir(), 'pulse5-openapi-'))
  dirs.push(root)
  const exchangesDir = join(root, 'scratch', 'exchanges')
  const plane = join(root, 'shared')
  mkdirSync(exchangesDir, { recursive: true })
  mkdirSync(plane, { recursive: true })
  const counts = new Map<string, number>()
  const ledger = new RunSurfaceAdapter({
    ledger: new RunSurfaceLedger(),
    target: TARGET,
    counter: (n, d = 1) => void counts.set(n, (counts.get(n) ?? 0) + d),
    personas: [{ id: 'owner', authenticated: true }],
    onAnomaly: () => assert.fail('a served spec route is raw telemetry, never a lead'),
  })
  let seq = 0
  /** One archived exchange: its body lands in `exchangesDir` under the archive artifact's basename. */
  const ex = (
    path: string,
    status: number,
    body: string,
    archive: 'archived' | 'truncated' | 'none' = 'archived',
  ): ProveExploreExchange => {
    seq += 1
    const stem = `r1-e${seq}`
    writeFileSync(join(exchangesDir, `${stem}.body`), body)
    const ref = {
      origin: TARGET,
      artifact: `/kovo-scratch/exchanges/${stem}.body`,
      meta: `/kovo-scratch/exchanges/${stem}.meta.json`,
      contentType: 'application/json',
      bodyBytes: Buffer.byteLength(body),
      bodyDigest: `sha256:${seq}`,
      bodyTruncated: archive === 'truncated',
    }
    return {
      exchangeId: `e${seq}`,
      persona: 'owner',
      method: 'GET',
      path,
      status,
      bytes: Buffer.byteLength(body),
      preview: body.slice(0, 1024),
      bodyDigest: `sha256:body-${seq}`,
      universe: { kind: 'canonical' as const },
      foreignCanaryHits: [],
      ...(archive === 'none' ? {} : { archive: ref }),
    }
  }
  const fold = (exchanges: ProveExploreExchange[]): void =>
    ledger.foldServedSpecs({ exchanges, exchangesDir, plane })
  return { ledger, counts, ex, fold, plane }
}

const OPENAPI3 = JSON.stringify({
  openapi: '3.0.3',
  info: { title: 'app-a', version: '1' },
  servers: [{ url: 'http://127.0.0.1:9/app-context/api/v1' }],
  paths: {
    '/items/{id}': { get: {}, delete: { security: [{ bearer: [] }] } },
    '/items': { post: {} },
  },
})

const SWAGGER2 = JSON.stringify({
  swagger: '2.0',
  info: { title: 'app-b', version: '1' },
  basePath: '/v2',
  paths: { '/orders/{orderId}': { put: { parameters: [{ name: 'orderId', in: 'path' }] } } },
})

describe('live wire OpenAPI feedback', () => {
  it('a 2xx OpenAPI 3.x document seeds discoveredRoutes under its servers[0].url pathname', () => {
    const h = harness()
    writeFileSync(join(h.plane, OPENAPI_ROUTES_DOC), '')
    h.fold([h.ex('/openapi.json', 200, OPENAPI3)])
    assert.deepEqual(discoveredOps(h.ledger), [
      'DELETE /app-context/api/v1/items/:id',
      'GET /app-context/api/v1/items/:id',
      'POST /app-context/api/v1/items',
    ])
    const rows = readFileSync(join(h.plane, OPENAPI_ROUTES_DOC), 'utf8').trim().split('\n')
    assert.equal(rows.length, 3)
    const del = JSON.parse(rows[0]!) as {
      method: string
      pathTemplate: string
      security: unknown
    }
    assert.deepEqual(
      [del.method, del.pathTemplate, del.security],
      [
        'DELETE',
        '/app-context/api/v1/items/:id',
        {
          kind: 'required',
          alternatives: [[{ scheme: 'bearer', scopes: [] }]],
          allowsAnonymous: false,
        },
      ],
    )
    assert.equal(h.counts.get('route_ledger.served_spec_documents'), 1)
    assert.equal(h.counts.get('route_ledger.served_spec_ops'), 3)
    // The same document seen again is folded once; a probe of the mounted path clears it.
    h.fold([h.ex('/openapi.json', 200, OPENAPI3)])
    assert.equal(h.counts.get('route_ledger.served_spec_ops'), 3)
    assert.equal(
      readFileSync(join(h.plane, OPENAPI_ROUTES_DOC), 'utf8').trim().split('\n').length,
      3,
    )
  })

  it('publishes every multiplexed sibling once, and the ledger keys each as its own operation', () => {
    const h = harness()
    const post = (name: string) => ({ post: { parameters: [{ name, in: 'query' }] } })
    const get = (name: string) => ({ get: { parameters: [{ name, in: 'query' }] } })
    const spec = JSON.stringify({
      openapi: '3.0.3',
      paths: {
        '/index.php?action=approve': post('invoiceId'),
        '/index.php?action=export': post('format'),
        '/reports?view=own': get('page'),
        '/reports?view=all': get('orgId'),
      },
    })
    h.fold([h.ex('/openapi.json', 200, spec)])
    h.fold([h.ex('/openapi.json', 200, spec)])
    assert.deepEqual(discoveredOps(h.ledger), [
      'GET /reports?view=all',
      'GET /reports?view=own',
      'POST /index.php?action=approve',
      'POST /index.php?action=export',
    ])
    const rows = readFileSync(join(h.plane, OPENAPI_ROUTES_DOC), 'utf8').trim().split('\n')
    assert.deepEqual(
      rows.map(line => (JSON.parse(line) as { opKey: string }).opKey),
      [
        'http:GET /reports?view=all',
        'http:GET /reports?view=own',
        'http:POST /index.php?action=approve',
        'http:POST /index.php?action=export',
      ],
    )
  })

  it('a 2xx Swagger 2.x document seeds its basePath-mounted operations', () => {
    const h = harness()
    h.fold([h.ex('/v2/swagger.json', 201, SWAGGER2)])
    assert.deepEqual(discoveredOps(h.ledger), ['PUT /v2/orders/:id'])
  })

  it('non-spec JSON, non-2xx, non-JSON and clipped or unarchived bodies are ignored cleanly', () => {
    const h = harness()
    writeFileSync(join(h.plane, OPENAPI_ROUTES_DOC), '')
    h.fold([
      h.ex('/api/items', 200, JSON.stringify({ items: [], paths: {} })),
      h.ex('/api/items', 200, JSON.stringify({ openapi: '3.1.0' })),
      h.ex('/openapi.json', 404, OPENAPI3),
      h.ex('/', 200, '<html>{</html>'),
      h.ex('/broken', 200, '{"openapi": "3.0.0", "paths": {'),
      h.ex('/openapi.json', 200, OPENAPI3, 'truncated'),
      h.ex('/openapi.json', 200, OPENAPI3, 'none'),
    ])
    assert.deepEqual(discoveredOps(h.ledger), [])
    assert.equal(readFileSync(join(h.plane, OPENAPI_ROUTES_DOC), 'utf8'), '')
    assert.equal(h.counts.get('route_ledger.served_body_truncated'), 1)
    assert.equal(h.counts.get('route_ledger.served_body_unarchived'), 1)
    assert.equal(h.counts.get('route_ledger.served_spec_documents'), undefined)
  })

  it('an unpublished openapi-routes.jsonl is created while discovered still grows', () => {
    const h = harness()
    h.fold([h.ex('/openapi.json', 200, OPENAPI3)])
    assert.equal(discoveredOps(h.ledger).length, 3)
    assert.equal(
      readFileSync(join(h.plane, OPENAPI_ROUTES_DOC), 'utf8').trim().split('\n').length,
      3,
    )
  })
})

describe('renderRootFooterDelta runway', () => {
  const footer = (left: string, active: number): readonly RootFooterSegment[] => [
    { key: 'left', text: `left=${left}` },
    { key: 'active_children', text: `active_children=${active}` },
    { key: 'idle_worker_slots', text: 'idle_worker_slots=1' },
  ]

  it('keeps left= and the worker counts on every turn while other unchanged segments stay elided', () => {
    const first = renderRootFooterDelta(footer('$4.56 (76%) / 890s', 0), FRESH_ROOT_FOOTER)
    assert.equal(first.text, 'left=$4.56 (76%) / 890s active_children=0 idle_worker_slots=1')
    const same = renderRootFooterDelta(footer('$4.56 (76%) / 890s', 0), first.state)
    assert.equal(same.text, first.text, 'the runway and the worker counts ride')
    const moved = renderRootFooterDelta(footer('$3.10 (52%) / 600s', 2), same.state)
    assert.equal(moved.text, 'left=$3.10 (52%) / 600s active_children=2 idle_worker_slots=1')
    assert.equal(
      moved.state.prev.has('left'),
      false,
      'left never enters the baseline, so never reads none',
    )
  })
})
