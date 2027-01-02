/**
 * Served API documents are never suppressed (Rung 1, `$0`): real loopback HTTP, the real `RequestBroker` and `Store`, and
 * the real Phase-0 -> runtime spec discovery hand-off.
 *   - static rows on an origin never stop its served documents from being read;
 *   - a document at one conventional location never hides a different one at a later location;
 *   - a document under an observed mount never hides the one at the root;
 *   - the root `GET /` `Link: rel="service-desc"` target is read, on a self-served 2xx root only.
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
import type { Phase0ActiveDiscoveryHandoff } from '../src/server/discovery/providers/phase0/types.ts'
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
const HOME = '<html>home</html>'
const linking = (link: string, status = 200): Reply => ({ status, headers: { link }, body: HOME })

/** Phase-0, then runtime spec discovery over its hand-off (`amend`ed as the planner would). */
async function discover(
  t: TestContext,
  origins: readonly string[],
  amend: (handoff: Phase0ActiveDiscoveryHandoff) => Phase0ActiveDiscoveryHandoff = h => h,
) {
  const dir = mkdtempSync(join(tmpdir(), 'spec-suppression-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const project = storage.createProject({
    requestId: randomUUID(),
    name: 'served documents',
    seeds: ['https://app-a.example.test'],
  })
  const { id: runId } = storage.createRun(
    newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 'served documents' }),
  )
  const run = storage.run(runId)
  const worker = storage.makeWorker(run, 'threat_model', run.candidates[0], 'w', 'phase-0')
  const grant: Grant = {
    origin: origins[0]!,
    tier: 1,
    allowLocalLab: true,
    maxRpsPerOrigin: 1_000,
    canRead: o => origins.includes(o),
    audit: () => {},
  }
  const handoff = await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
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
        origins,
        reposDir: undefined,
        timeline: new StepAttempt(storage, runId, 'surface_map', text => hideSecrets(text, [])),
      })
      const amended = amend(recon.activeDiscovery)
      await runRuntimeDeclaredSpecDiscovery({ ...shared, handoff: amended })
      return amended
    } finally {
      await broker.closeTransport()
    }
  })
  const endpoints = storage
    .listEndpoints(runId)
    .map(e => `${e.origin} ${e.pathTemplate}`)
    .sort()
  return { handoff, endpoints }
}

describe('former suppression gates', () => {
  it('reads the served document of an origin that has static rows', async t => {
    const a = await app(t, { '/': { body: HOME }, '/openapi.json': spec('/orders') })
    const { endpoints } = await discover(t, [a.origin], h => ({
      ...h,
      staticRowsByOrigin: { [a.origin]: 7 },
    }))
    assert.deepEqual(endpoints, [`${a.origin} /orders`])
  })

  it('reads a later conventional location after an earlier one served a document', async t => {
    const a = await app(t, {
      '/': { body: HOME },
      '/openapi.json': spec('/orders'),
      '/v3/api-docs': spec('/admin/users'),
    })
    const { endpoints } = await discover(t, [a.origin])
    assert.deepEqual(endpoints, [`${a.origin} /admin/users`, `${a.origin} /orders`])
  })

  it('reads the root document after the observed root-redirect mount served one', async t => {
    const a = await app(t, {
      '/': { status: 302, headers: { location: '/app-ctx/login' } },
      '/app-ctx/login': { body: HOME },
      '/app-ctx/openapi.json': spec('/app-ctx/orders'),
      '/openapi.json': spec('/health'),
    })
    const { endpoints } = await discover(t, [a.origin])
    assert.deepEqual(endpoints, [`${a.origin} /app-ctx/orders`, `${a.origin} /health`])
  })
})

describe('root `GET /` Link: rel="service-desc"', () => {
  it('reads the declared location first, and the conventional ones after it', async t => {
    const a = await app(t, {
      '/': linking('</contract/v1>; rel="service-desc", </docs>; rel="service-doc"'),
      '/contract/v1': spec('/orders'),
      '/docs': spec('/never'),
      '/openapi.json': spec('/items'),
    })
    const { handoff, endpoints } = await discover(t, [a.origin])
    assert.deepEqual(handoff.rootServiceDescPathsByOrigin, { [a.origin]: ['/contract/v1'] })
    assert.deepEqual(a.sent.slice(0, 3), ['/', '/contract/v1', '/openapi.json'])
    assert.deepEqual(endpoints, [`${a.origin} /items`, `${a.origin} /orders`])
  })

  it('resolves a relative target against the same-origin landing URL', async t => {
    const a = await app(t, {
      '/': { status: 302, headers: { location: '/app-ctx/' } },
      '/app-ctx/': linking('<contract>; rel="service-desc"'),
      '/app-ctx/contract': spec('/app-ctx/orders'),
    })
    const { endpoints } = await discover(t, [a.origin])
    assert.deepEqual(endpoints, [`${a.origin} /app-ctx/orders`])
  })

  it('reads a declared well-known API catalog as a catalog', async t => {
    const a = await app(t, {
      '/': linking('</.well-known/api-catalog>; rel="api-catalog"'),
      '/.well-known/api-catalog': {
        body: JSON.stringify({ linkset: [{ anchor: '/', item: [{ href: '/svc.json' }] }] }),
      },
      '/svc.json': spec('/orders'),
    })
    const { endpoints } = await discover(t, [a.origin])
    assert.deepEqual(endpoints, [`${a.origin} /orders`])
  })

  it('clean twin: a non-2xx, cross-origin-target or foreign landing root names no location', async t => {
    const foreign = await app(t, { '/': linking('</hidden>; rel="service-desc"') })
    const hidden = spec('/never')
    const walled = await app(t, {
      '/': linking('</hidden>; rel="service-desc"', 401),
      '/hidden': hidden,
    })
    const crossTarget = await app(t, {
      '/': linking(`<${walled.origin}/hidden>; rel="service-desc"`),
      '/hidden': hidden,
    })
    const redirected = await app(t, {
      '/': { status: 302, headers: { location: `${foreign.origin}/` } },
      '/hidden': hidden,
    })
    const asked = [walled, crossTarget, redirected]
    // `foreign` is readable (the redirect is followed) but serves no document at its own declared location.
    const { handoff, endpoints } = await discover(
      t,
      [...asked, foreign].map(a => a.origin),
    )
    for (const { origin, sent } of asked) {
      assert.deepEqual(handoff.rootServiceDescPathsByOrigin[origin], [])
      assert.ok(!sent.includes('/hidden'))
    }
    assert.deepEqual(endpoints, [])
  })
})
