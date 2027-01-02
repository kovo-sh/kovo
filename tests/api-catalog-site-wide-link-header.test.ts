/**
 * A site-wide `Link: rel="api-catalog"` header never costs the RFC 9727 catalog its linkset read (Rung 1, `$0`): real
 * loopback HTTP, the real broker and `Store`, and the real Phase-0 -> runtime spec discovery hand-off. A page linking the
 * catalog must not spend the catalog's single fetch as a plain spec location.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'

import { newRun } from '../src/domain.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import { runRuntimeDeclaredSpecDiscovery } from '../src/server/discovery/providers/runtime-spec-discovery.ts'
import { hideSecrets } from '../src/server/core/redact/hidden-text.ts'
import { StepAttempt } from '../src/server/observability/run-timeline-tracer.ts'
import { Store } from '../src/server/store.ts'
import { recordWireExchange } from '../src/server/verify/exchange-recorder.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { withEnv } from './helpers/with-env.ts'

interface Reply {
  readonly status?: number
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string
}

/** A loopback app serving `routes` (404 elsewhere); `sent` records every request path. */
async function app(t: TestContext, routes: Readonly<Record<string, Reply>>) {
  const sent: string[] = []
  const server = createServer((req, res) => {
    const path = req.url ?? '/'
    sent.push(path)
    const { status = 200, headers = {}, body = '' } = routes[path] ?? { status: 404 }
    res.writeHead(status, headers).end(body)
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, sent }
}

const spec = (...paths: string[]): Reply => ({
  body: JSON.stringify({
    openapi: '3.0.3',
    info: { title: 'app-a', version: '1' },
    paths: Object.fromEntries(paths.map(p => [p, { get: {} }])),
  }),
})
const CATALOG = '/.well-known/api-catalog'
const catalog = (...items: string[]): Reply => ({
  headers: { 'content-type': 'application/linkset+json' },
  body: JSON.stringify({ linkset: [{ anchor: CATALOG, item: items.map(href => ({ href })) }] }),
})
const page = (link: string): Reply => ({ headers: { link }, body: '<html>home</html>' })
const SITE_LINK = `</schema>; rel="service-desc", <${CATALOG}>; rel="api-catalog"`

/** Phase-0, then runtime spec discovery over its real hand-off; the sorted endpoint paths it persisted. */
async function discover(t: TestContext, origin: string) {
  const dir = mkdtempSync(join(tmpdir(), 'catalog-site-link-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const project = storage.createProject({
    requestId: randomUUID(),
    name: 'api catalog',
    seeds: ['https://app-a.example.test'],
  })
  const { id: runId } = storage.createRun(
    newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 'api catalog' }),
  )
  const run = storage.run(runId)
  const worker = storage.makeWorker(run, 'threat_model', run.candidates[0], 'w', 'phase-0')
  const grant: Grant = {
    origin,
    tier: 1,
    allowLocalLab: true,
    maxRpsPerOrigin: 1_000,
    canRead: o => o === origin,
    audit: () => {},
  }
  await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
    const broker = new SealedRunBroker({
      resolve: async () => [{ address: '127.0.0.1', family: 4 }],
      transportConfig: { http2: false },
    })
    const shared = {
      storage,
      runId,
      scopeRevision: run.scopeRevision,
      tier: 1 as const,
      budgetRequests: 0,
      broker,
      grant,
      signal: AbortSignal.timeout(4_000),
      assignmentId: worker.id,
      onExchange: (exchange: Parameters<typeof recordWireExchange>[1]['exchange']) =>
        recordWireExchange(storage, { run, assignmentId: worker.id, exchange, secrets: [] }).id,
      requestTimeoutMs: 1_000,
    }
    try {
      const recon = await runPhase0Recon({
        ...shared,
        origins: [origin],
        reposDir: undefined,
        timeline: new StepAttempt(storage, runId, 'surface_map', text => hideSecrets(text, [])),
      })
      await runRuntimeDeclaredSpecDiscovery({ ...shared, handoff: recon.activeDiscovery })
    } finally {
      await broker.closeTransport()
    }
  })
  return storage
    .listEndpoints(runId)
    .map(e => e.pathTemplate)
    .sort()
}

describe('API catalog named by a site-wide Link header', () => {
  it('reads the linkset when a root-declared location links the catalog', async t => {
    const a = await app(t, {
      '/': page('</schema>; rel="service-desc"'),
      '/schema': page(SITE_LINK),
      [CATALOG]: catalog('/svc/description'),
      '/svc/description': spec('/orders'),
    })
    assert.deepEqual(await discover(t, a.origin), ['/orders'])
    assert.equal(a.sent.filter(p => p === CATALOG).length, 1, 'the catalog is fetched once')
  })

  it('reads the whole item -> service-desc chain when every page, the root included, links it', async t => {
    const a = await app(t, {
      '/': page(SITE_LINK),
      '/schema': page(SITE_LINK),
      [CATALOG]: { ...catalog('/svc'), headers: { link: SITE_LINK } },
      '/svc': page(`${SITE_LINK}, </svc/description>; rel="service-desc"`),
      '/svc/description': spec('/orders'),
    })
    assert.deepEqual(await discover(t, a.origin), ['/orders'])
    assert.equal(new Set(a.sent.slice(1)).size, a.sent.length - 1, 'each location is fetched once')
  })

  it('reads the linkset when only a conventional location links the catalog', async t => {
    const a = await app(t, {
      '/': { body: '<html>home</html>' },
      '/openapi.json': page(SITE_LINK),
      [CATALOG]: catalog('/svc/description'),
      '/svc/description': spec('/orders'),
    })
    assert.deepEqual(await discover(t, a.origin), ['/orders'])
  })

  it('clean twin: a linked soft-404 catalog names no location', async t => {
    const a = await app(t, {
      '/': page(SITE_LINK),
      '/schema': page(SITE_LINK),
      [CATALOG]: page(SITE_LINK),
      '/svc/description': spec('/orders'),
    })
    assert.deepEqual(await discover(t, a.origin), [])
    assert.ok(!a.sent.includes('/svc/description'))
  })
})
