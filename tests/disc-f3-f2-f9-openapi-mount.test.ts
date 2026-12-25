/**
 * Discovery seams F3 / F2 / F9 (Rung 1, `$0`, real loopback HTTP + real `Store`):
 *   F3: only `captured` templates are mount evidence and `wire` lines; declared GETs stay on the floor's list;
 *   F2: a spec Phase-0 fetched at the root reaches `openapi-routes.jsonl` with its param slots and guards;
 *   F9: each explicit mount is probed on its own, while plain root resources never become mounts.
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
import {
  inferObservedLiveMountPrefixes,
  inferSpecProbeMountPrefixes,
  type MountPrefixEvidence,
} from '../src/server/core/url/mount-prefix.ts'
import {
  runRuntimeDeclaredSpecDiscovery,
  type RuntimeSpecDiscoveryParams,
} from '../src/server/discovery/providers/runtime-spec-discovery.ts'
import { bootMountEvidenceOf } from '../src/server/engine/coding-swarm/boot-mount-evidence.ts'
import { phase0ServedSpecsOf } from '../src/server/engine/coding-swarm/phase0-served-spec-rows.ts'
import { bootMountPrefixesOf } from '../src/server/engine/coding-swarm/route-mount-prefix.ts'
import {
  createSeamSurface,
  planeOpenapiRoutesOf,
} from '../src/server/engine/coding-swarm/seam-surface.ts'
import {
  mountSpecProbePortOf,
  type MountSpecProbePort,
} from '../src/server/engine/coding-swarm/served-openapi-ops.ts'
import {
  buildRootOrientationCard,
  observedSurfaceLines,
} from '../src/server/engine/coding-swarm/shared-plane-surface.ts'
import { runSwarmDeterministicFloor } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { Store } from '../src/server/store.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

/** A loopback target serving `served` (404 elsewhere); `sent` records every request path. */
async function target(t: TestContext, served: Readonly<Record<string, string>>) {
  const sent: string[] = []
  const server = createServer((req, res) => {
    const path = req.url ?? '/'
    sent.push(path)
    const body = served[path]
    res.writeHead(body === undefined ? 404 : 200, { 'content-type': 'application/json' })
    res.end(body ?? '{"error":"not found"}')
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, sent }
}

const tmp = (t: TestContext): string => {
  const dir = mkdtempSync(join(tmpdir(), 'disc-f3-f2-f9-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const specOf = (title: string, paths: Record<string, unknown>, server?: string): string =>
  JSON.stringify({
    openapi: '3.0.3',
    info: { title, version: '1' },
    ...(server === undefined ? {} : { servers: [{ url: server }] }),
    components: { securitySchemes: { bearer: { type: 'http', scheme: 'bearer' } } },
    paths,
  })

const live = (...paths: string[]): MountPrefixEvidence[] =>
  paths.map(path => ({ kind: 'live_shape', path }))

describe('F3: template provenance', () => {
  const CAPTURED = ['/ctx/items', '/ctx/orders', '/ctx/users']
  const DECLARED = ['a', 'b', 'c', 'd', 'e', 'f'].map(r => `/api/v1/${r}`)

  it('declared and placeholder templates never become mount evidence or wire lines; the floor keeps declared GETs', async t => {
    const h = await target(t, Object.fromEntries(CAPTURED.map(p => [p, '[]'])))
    const rt = await createSeamScanRuntime({
      target: h.origin,
      personas: { alice: { headers: { 'x-persona': 'alice' }, tenant: 't1', role: 'member' } },
      seedTemplates: [
        { method: 'GET', pathTemplate: '/', provenance: 'placeholder' },
        // The stronger provenance wins, whichever row comes first.
        { method: 'GET', pathTemplate: CAPTURED[0]!, provenance: 'declared' },
        ...DECLARED.map(p => ({
          method: 'GET',
          pathTemplate: p,
          provenance: 'declared' as const,
        })),
        ...CAPTURED.map(p => ({
          method: 'GET',
          pathTemplate: p,
          provenance: 'captured' as const,
        })),
      ],
    })
    t.after(() => rt.dispose())

    const evidence = bootMountEvidenceOf({
      target: h.origin,
      vault: rt.vault,
      ok2xxOps: [],
      healthPath: null,
    })
    assert.deepEqual(evidence.map(e => e.path).sort(), CAPTURED)
    assert.deepEqual(bootMountPrefixesOf([], evidence), ['/ctx'])

    const lines = observedSurfaceLines(rt)
    const pathsOf = (source: string) =>
      lines
        .flatMap(l =>
          l.record.source === source && 'pathTemplate' in l.record ? [l.record.pathTemplate] : [],
        )
        .sort()
    assert.deepEqual(pathsOf('wire'), CAPTURED)
    assert.deepEqual(pathsOf('surface'), CAPTURED)
    assert.deepEqual(pathsOf('declared'), DECLARED)

    const { text } = buildRootOrientationCard({
      whitebox: false,
      planeHostDir: tmp(t),
      observed: lines,
      bootEvidence: evidence,
      authPaths: [],
      floorSummary: 'floor ok',
      personas: [],
      maxBytes: 16_384,
    })
    assert.match(text, /^Observed live base prefix\(es\): \/ctx$/m)
    assert.match(text, /\(3 distinct route\(s\)\)/)
    assert.match(text, /^Declared, not observed on the wire: 6 route\(s\)/m)
    assert.ok(!text.includes('/api/v1'), text)

    const templates = rt.vault.listTemplates()
    for (const p of DECLARED)
      assert.ok(
        templates.some(x => x.pathTemplate === p),
        p,
      )
    await runSwarmDeterministicFloor({
      rt,
      personas: [{ id: 'alice', authenticated: true, tenant: 't1', role: 'member' }],
      target: h.origin,
      ledger: {
        sends: 0,
        sends2xx: 0,
        sends403: 0,
        sendsByPersona: new Map(),
        ok2xxOps: new Set(),
        confirmedByOracle: {},
      },
      shouldStop: () => false,
      counterPrefix: 't',
    })
    for (const p of DECLARED) assert.ok(h.sent.includes(p), `floor probed ${p}`)
  })
})

/** One real Phase-0 runtime discovery pass over loopback HTTP, recorded in a real `Store`. */
async function phase0(
  t: TestContext,
  origin: string,
  observed: readonly MountPrefixEvidence[] = [],
) {
  const storage = new Store(tmp(t))
  t.after(() => storage.close())
  const project = storage.createProject({
    requestId: randomUUID(),
    name: 'served spec',
    seeds: ['https://app-a.example.test'],
    environment: 'public',
  })
  const { id: runId } = storage.createRun(
    newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 'served spec' }),
  )
  const run = storage.run(runId)
  const worker = storage.makeWorker(run, 'threat_model', run.candidates[0], 'w', 'phase-0')
  const params = {
    storage,
    runId,
    scopeRevision: run.scopeRevision,
    tier: 1,
    budgetRequests: 0,
    broker: {
      async executeHttp(req: { origin: string; pathAndQuery: string }) {
        const res = await fetch(`${req.origin}${req.pathAndQuery}`)
        const body = await res.text()
        return {
          status: res.status,
          respHeaders: Object.fromEntries(res.headers),
          body,
          bodyBytes: Buffer.byteLength(body),
          bodyTruncated: false,
          pathAndQuery: req.pathAndQuery,
        }
      },
    },
    grant: { canRead: (o: string) => o === origin },
    signal: AbortSignal.timeout(4_000),
    assignmentId: worker.id,
    onExchange: (ex: { pathAndQuery: string; status: number; body: string }) =>
      storage.recordExchange({
        runId,
        assignmentId: worker.id,
        scopeRevision: run.scopeRevision,
        origin,
        finalOrigin: origin,
        redirectOrigins: [],
        method: 'GET',
        pathAndQuery: ex.pathAndQuery,
        status: ex.status,
        mediaType: 'application/json',
        reqHeaders: {},
        respHeaders: {},
        body: ex.body,
        durationMs: 1,
      }).id,
    requestTimeoutMs: 1_000,
    handoff: {
      liveOrigins: [origin],
      staticRowsByOrigin: {},
      prepassRequestsUsed: 0,
      observedPathsByOrigin: { [origin]: observed },
    },
  } as unknown as RuntimeSpecDiscoveryParams
  await runRuntimeDeclaredSpecDiscovery(params)
  return { storage, runId }
}

const ORDERS = specOf('app-a', {
  '/api/orders/{orderId}': {
    patch: {
      security: [{ bearer: [] }],
      parameters: [{ name: 'orderId', in: 'path', required: true, schema: { type: 'string' } }],
      requestBody: {
        content: {
          'application/json': {
            schema: { type: 'object', properties: { note: { type: 'string' } } },
          },
        },
      },
    },
  },
})

describe('F2: a Phase-0 served spec reaches openapi-routes.jsonl', () => {
  it('publishes the root-served operations with declared param names, body slots and guards', async t => {
    const h = await target(t, { '/openapi.json': ORDERS })
    const { storage, runId } = await phase0(t, h.origin)
    const rows = phase0ServedSpecsOf(storage, runId, [h.origin]).rows
    const plane = tmp(t)
    const surface = createSeamSurface({
      runtime: liveHostRuntime,
      repoRoot: null,
      externalReport: null,
      runtimeSpecRows: rows,
      listTemplates: () => [],
      rolePairs: () => [],
      bump: () => {},
    })
    await surface.seedSharedPlane(plane, new AbortController().signal)
    const [row, ...rest] = planeOpenapiRoutesOf(plane)
    assert.deepEqual(rest, [])
    assert.equal(row!.opKey, 'http:PATCH /api/orders/:orderId')
    assert.deepEqual(row!.guardChain, ['bearer'])
    assert.deepEqual(row!.paramSlots, [
      { name: 'orderId', location: 'path' },
      { name: 'note', location: 'body' },
    ])
    assert.equal(row!.sourceFile, `${h.origin}/openapi.json`)
    const ledger = ledgerOf(h.origin)
    ledger.seedDeclaredRoutes(planeOpenapiRoutesOf(plane))
    assert.deepEqual(ledger.probeCoverage().unprobedRoutes, ['PATCH /api/orders/:orderId'])
  })

  it('keeps the serving origin on a secondary-origin row and drops an unapproved origin', async t => {
    const h = await target(t, { '/openapi.json': ORDERS })
    const { storage, runId } = await phase0(t, h.origin)
    const primary = 'http://127.0.0.1:9'
    assert.deepEqual(
      phase0ServedSpecsOf(storage, runId, [primary, h.origin]).rows.map(r => r.opKey),
      [`http:PATCH ${h.origin}/api/orders/:orderId`],
    )
    assert.deepEqual(phase0ServedSpecsOf(storage, runId, [primary]).rows, [])
  })
})

const ledgerOf = (origin: string) =>
  new SwarmRouteLedger({
    target: origin,
    counter: () => {},
    personas: [],
    onAnomaly: () => {},
  })

const portOf = (authPaths: readonly string[]): MountSpecProbePort =>
  mountSpecProbePortOf(
    {
      broker: {
        send: async (_persona, req) => {
          const res = await fetch(req.url)
          return {
            status: res.status,
            headers: Object.fromEntries(res.headers),
            body: await res.text(),
          }
        },
        factLogCount: () => 0,
      },
      personas: [],
      authPaths,
    },
    new AbortController().signal,
  )

describe('F9: every explicit mount is probed on its own', () => {
  const MOUNTS = {
    '/svc-a/openapi.json': specOf('a', { '/items': { get: {} } }, '/svc-a/api'),
    '/svc-b/v3/api-docs': specOf('b', { '/orders': { post: {} } }, '/svc-b/api'),
  }

  it('the swarm probe folds both mounted specs although a root spec already declared routes', async t => {
    const h = await target(t, MOUNTS)
    const plane = tmp(t)
    const ledger = ledgerOf(h.origin)
    ledger.seedDeclaredRoutes([{ method: 'GET', pathTemplate: '/api/health' }])
    await ledger.probeMountSpecs(portOf(['/svc-a/api/auth/login']), plane, [
      { kind: 'health_path', path: '/svc-b/health' },
    ])
    assert.deepEqual(
      planeOpenapiRoutesOf(plane).map(r => `${r.method} ${r.pathTemplate}`),
      ['GET /svc-a/api/items', 'POST /svc-b/api/orders'],
    )
    assert.equal(new Set(h.sent).size, h.sent.length, 'each location is sent once')
  })

  it('Phase-0 projects both mounted specs too', async t => {
    const h = await target(t, MOUNTS)
    const { storage, runId } = await phase0(t, h.origin, [
      { kind: 'auth_path', path: '/svc-a/api/auth/login' },
      { kind: 'health_path', path: '/svc-b/health' },
    ])
    assert.deepEqual(
      phase0ServedSpecsOf(storage, runId, [h.origin]).rows.map(r => r.opKey),
      ['http:GET /svc-a/api/items', 'http:POST /svc-b/api/orders'],
    )
  })

  it('disjoint multi-segment subtrees are probe prefixes, never an observed base prefix', () => {
    const evidence = live(
      ...['items', 'users', 'tags'].map(r => `/svc-a/api/${r}`),
      ...['orders', 'bills', 'carts'].map(r => `/svc-b/api/${r}`),
    )
    assert.deepEqual(inferSpecProbeMountPrefixes(evidence), ['/svc-a/api', '/svc-b/api'])
    assert.deepEqual(inferObservedLiveMountPrefixes(evidence), [])
    // One direct root route: the API is root-mounted, no subtree is a mount.
    assert.deepEqual(inferSpecProbeMountPrefixes([...evidence, ...live('/orders')]), [])
  })

  it('plain root resources stay under the 60% rule: zero prefixes, zero sends', async t => {
    const resources = live(
      ...['/users/7', '/users/me', '/users/search', '/orders/9', '/orders/new', '/orders/export'],
      ...['/admin/users', '/admin/settings', '/admin/audit'],
    )
    assert.deepEqual(inferSpecProbeMountPrefixes(resources), [])
    const h = await target(t, {})
    await ledgerOf(h.origin).probeMountSpecs(portOf([]), tmp(t), resources)
    assert.deepEqual(h.sent, [])
  })
})
