/**
 * Runtime served-spec discovery reads every API document an app names, from the origin that answered (Rung 1, `$0`):
 * real loopback HTTP servers, the real `RequestBroker` (redirects followed on the wire) and a real `Store`.
 *   - a URL segment named like a vendored / build directory never hides a served document;
 *   - every document one swagger-config or API catalog names is read, and a stop part-way is reported;
 *   - a linked location the gate refuses is skipped, and the other ones are still read;
 *   - a redirected document belongs to the origin and path that served it, never to the one first asked.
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
import type { MountPrefixEvidence } from '../src/server/core/url/mount-prefix.ts'
import { runRuntimeDeclaredSpecDiscovery } from '../src/server/discovery/providers/runtime-spec-discovery.ts'
import { NOISE_DIRS, PRUNED_DIRS } from '../src/server/discovery/route-ir/walker.ts'
import { phase0ServedSpecsOf } from '../src/server/engine/coding-swarm/phase0-served-spec-rows.ts'
import { resolvePrepassRequestCeiling } from '../src/server/run-safety-budgets.ts'
import { Store } from '../src/server/store.ts'
import { recordWireExchange } from '../src/server/verify/exchange-recorder.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { withEnv } from './helpers/with-env.ts'

type Reply =
  | { readonly body: string; readonly link?: string }
  | { readonly redirect: string; readonly link?: string }

/** A loopback app serving `routes` (404 elsewhere); `sent` records every request path. */
async function app(t: TestContext, routes: Record<string, Reply>) {
  const sent: string[] = []
  const server = createServer((req, res) => {
    const path = req.url ?? '/'
    sent.push(path)
    const reply = routes[path]
    if (reply === undefined) return void res.writeHead(404).end('not found')
    if (reply.link !== undefined) res.setHeader('link', reply.link)
    if ('redirect' in reply) return void res.writeHead(302, { location: reply.redirect }).end()
    res.writeHead(200, { 'content-type': 'application/json' }).end(reply.body)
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
const json = (value: unknown): Reply => ({ body: JSON.stringify(value) })

interface Coverage {
  readonly static_coverage: string
  readonly specs: readonly { readonly origin: string; readonly path: string }[]
  readonly stops: readonly { readonly origin: string; readonly reason: string }[]
  readonly transportErrors: number
}

interface Discovery {
  readonly live: readonly string[]
  /** Origins the grant may read (default: `live`). */
  readonly inScope?: readonly string[]
  readonly observed?: Readonly<Record<string, readonly MountPrefixEvidence[]>>
  /** Tier of the grant (default: 1). */
  readonly tier?: 1 | 3
  /** Requests left under the pre-pass ceiling (default: no run budget, so no ceiling). */
  readonly requestsLeft?: number
}

/** One runtime discovery pass; `endpoints` are the persisted `<origin> <METHOD> <template>` rows. */
async function discover(t: TestContext, input: Discovery) {
  const { live, inScope = live, observed = {}, tier = 1, requestsLeft } = input
  const budgetRequests = requestsLeft === undefined ? 0 : 1_000
  const ceiling = resolvePrepassRequestCeiling({ runBudgetRequests: budgetRequests })?.ceiling ?? 0
  const dir = mkdtempSync(join(tmpdir(), 'served-api-docs-'))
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
    origin: live[0]!,
    tier,
    allowLocalLab: true,
    maxRpsPerOrigin: 1_000,
    canRead: o => inScope.includes(o),
    audit: () => {},
  }
  const details = await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
    const broker = new SealedRunBroker({
      resolve: async () => [{ address: '127.0.0.1', family: 4 }],
      transportConfig: { http2: false },
    })
    try {
      await runRuntimeDeclaredSpecDiscovery({
        storage,
        runId,
        scopeRevision: run.scopeRevision,
        budgetRequests,
        broker,
        grant,
        signal: AbortSignal.timeout(4_000),
        assignmentId: worker.id,
        onExchange: exchange =>
          recordWireExchange(storage, { run, assignmentId: worker.id, exchange, secrets: [] }).id,
        requestTimeoutMs: 1_000,
        handoff: {
          liveOrigins: [...live],
          staticRowsByOrigin: {},
          prepassRequestsUsed: requestsLeft === undefined ? 0 : ceiling - requestsLeft,
          observedPathsByOrigin: observed,
          rootServiceDescPathsByOrigin: {},
        },
      })
    } finally {
      await broker.closeTransport()
    }
    return storage.client
      .prepare(`SELECT detail FROM events WHERE run_id = ? AND kind = 'discovery.static_coverage'`)
      .all(runId) as { detail: string }[]
  })
  assert.equal(details.length, 1)
  const coverage = JSON.parse(details[0]!.detail) as Coverage
  const endpoints = storage
    .listEndpoints(runId)
    .map(e => `${e.origin} ${e.method} ${e.pathTemplate}`)
    .sort()
  return { coverage, endpoints, storage, runId }
}

describe('a served document under a URL segment named like a pruned directory', () => {
  it('reads the document under every such segment', async t => {
    const expected: string[] = []
    const observed: Record<string, readonly MountPrefixEvidence[]> = {}
    for (const segment of [...PRUNED_DIRS, ...NOISE_DIRS]) {
      const { origin } = await app(t, { [`/${segment}/openapi.json`]: spec(`/${segment}/orders`) })
      observed[origin] = [{ kind: 'root_redirect', path: `/${segment}/login` }]
      expected.push(`${origin} GET /${segment}/orders`)
    }
    const { coverage, endpoints } = await discover(t, { live: Object.keys(observed), observed })
    assert.equal(coverage.static_coverage, 'runtime_spec')
    assert.deepEqual(endpoints, expected.sort())
  })
})

describe('every document one linking body names', () => {
  const STUB = spec()
  const grouped = {
    '/v3/api-docs': STUB,
    '/v3/api-docs/swagger-config': json({
      urls: [{ url: '/v3/api-docs/public' }, { url: '/v3/api-docs/admin' }],
    }),
    '/v3/api-docs/public': spec('/items'),
    '/v3/api-docs/admin': spec('/admin/users'),
  }

  it('reads both groups of a swagger-config', async t => {
    const a = await app(t, grouped)
    const { coverage, endpoints } = await discover(t, { live: [a.origin] })
    assert.deepEqual(
      coverage.specs.map(s => s.path),
      ['/v3/api-docs/public', '/v3/api-docs/admin'],
    )
    assert.deepEqual(endpoints, [`${a.origin} GET /admin/users`, `${a.origin} GET /items`])
    assert.equal(new Set(a.sent).size, a.sent.length, 'each location is fetched once')
  })

  it('reads every API of an RFC 9727 catalog, at either link depth', async t => {
    const a = await app(t, {
      '/.well-known/api-catalog': json({
        linkset: [
          {
            anchor: '/.well-known/api-catalog',
            item: [{ href: '/svc-a.json' }, { href: '/svc-b' }],
          },
        ],
      }),
      '/svc-a.json': spec('/a'),
      '/svc-b': { body: '{}', link: '</svc-b/contract.json>; rel="service-desc"' },
      '/svc-b/contract.json': spec('/b'),
    })
    const { endpoints } = await discover(t, { live: [a.origin] })
    assert.deepEqual(endpoints, [`${a.origin} GET /a`, `${a.origin} GET /b`])
  })

  it('keeps the first document and reports the stop when the request ceiling cuts the second', async t => {
    const full = await app(t, grouped)
    await discover(t, { live: [full.origin] })
    const a = await app(t, grouped)
    const { coverage, endpoints } = await discover(t, {
      live: [a.origin],
      requestsLeft: full.sent.indexOf('/v3/api-docs/admin'),
    })
    assert.equal(a.sent.at(-1), '/v3/api-docs/public')
    assert.deepEqual(endpoints, [`${a.origin} GET /items`])
    assert.deepEqual(coverage.stops, [{ origin: a.origin, reason: 'request_ceiling' }])
  })

  it('reads every conventional location, also after one served a document', async t => {
    const a = await app(t, { '/openapi.json': spec('/items'), '/swagger.json': spec('/orders') })
    const { endpoints } = await discover(t, { live: [a.origin] })
    assert.deepEqual(endpoints, [`${a.origin} GET /items`, `${a.origin} GET /orders`])
    assert.equal(new Set(a.sent).size, a.sent.length, 'each location is fetched once')
  })
})

describe('a linked location the gate refuses', () => {
  const refused = {
    'an encoded separator': '/docs%2Fa.json',
    'two leading slashes': '/.//a.json',
    'nothing but two slashes': '/.//',
    'a word on the list of destructive commands': '/a.json?view=reboot',
    'a query that reads as a write': '/a.json?_method=DELETE',
  }
  for (const tier of [1, 3] as const)
    for (const [what, href] of Object.entries(refused))
      it(`tier ${tier}: ${what} hides no other document of the origin`, async t => {
        const a = await app(t, {
          '/.well-known/api-catalog': json({
            linkset: [{ anchor: '/', item: [{ href }, { href: '/svc-b.json' }] }],
          }),
          '/svc-b.json': spec('/b'),
        })
        const { coverage, endpoints } = await discover(t, { live: [a.origin], tier })
        assert.deepEqual(endpoints, [`${a.origin} GET /b`])
        assert.deepEqual(coverage.stops, [])
        assert.deepEqual(
          a.sent.slice(a.sent.indexOf('/.well-known/api-catalog') + 1),
          ['/svc-b.json'],
          'the refused location is never sent',
        )
      })
})

describe('a redirected document belongs to the origin and path that served it', () => {
  it('attributes a cross-origin document to the serving origin and keeps walking the asked one', async t => {
    const api = await app(t, { '/contracts/main.json': spec('/orders') })
    const web = await app(t, {
      '/openapi.json': { redirect: `${api.origin}/contracts/main.json` },
      '/v3/api-docs': spec('/pages'),
    })
    const { coverage, endpoints, storage, runId } = await discover(t, {
      live: [web.origin, api.origin],
    })
    assert.deepEqual(endpoints, [`${api.origin} GET /orders`, `${web.origin} GET /pages`].sort())
    assert.deepEqual(
      coverage.specs.map(s => `${s.origin}${s.path}`).sort(),
      [`${api.origin}/contracts/main.json`, `${web.origin}/v3/api-docs`].sort(),
    )
    assert.deepEqual(
      phase0ServedSpecsOf(storage, runId, [web.origin, api.origin])
        .rows.map(r => r.pathTemplate)
        .sort(),
      ['/pages', `${api.origin}/orders`],
    )
  })

  it('reports one document once when its own origin is walked too', async t => {
    const api = await app(t, { '/openapi.json': spec('/orders') })
    const web = await app(t, { '/openapi.json': { redirect: `${api.origin}/openapi.json` } })
    const { coverage, endpoints } = await discover(t, { live: [web.origin, api.origin] })
    assert.deepEqual(endpoints, [`${api.origin} GET /orders`])
    assert.deepEqual(
      coverage.specs.map(s => `${s.origin}${s.path}`),
      [`${api.origin}/openapi.json`],
    )
  })

  it('never resolves a cross-origin response link against the asked origin', async t => {
    const api = await app(t, {
      '/docs': { body: '<html>docs</html>', link: '</hidden.json>; rel="service-desc"' },
    })
    const web = await app(t, {
      '/api-docs': { redirect: `${api.origin}/docs` },
      '/hidden.json': spec('/unrelated'),
    })
    const { endpoints } = await discover(t, { live: [web.origin, api.origin] })
    assert.ok(!web.sent.includes('/hidden.json'))
    assert.deepEqual(endpoints, [])
  })

  it('resolves a relative service-desc link against the final same-origin URL', async t => {
    const a = await app(t, {
      '/api-docs': { redirect: '/docs/v3/' },
      '/docs/v3/': { body: '<html>docs</html>', link: '<spec.json>; rel="service-desc"' },
      '/docs/v3/spec.json': spec('/orders'),
    })
    const { coverage, endpoints } = await discover(t, { live: [a.origin] })
    assert.ok(!a.sent.includes('/spec.json'))
    assert.deepEqual(
      coverage.specs.map(s => s.path),
      ['/docs/v3/spec.json'],
    )
    assert.deepEqual(endpoints, [`${a.origin} GET /orders`])
  })

  it('neither fetches nor persists an out-of-scope redirect target', async t => {
    const outside = await app(t, { '/openapi.json': spec('/orders') })
    const web = await app(t, { '/openapi.json': { redirect: `${outside.origin}/openapi.json` } })
    const { coverage, endpoints } = await discover(t, { live: [web.origin] })
    assert.deepEqual(outside.sent, [])
    assert.deepEqual(endpoints, [])
    assert.equal(coverage.static_coverage, 'none')
    assert.deepEqual(coverage.stops, [])
  })

  it('reads a later location after an earlier one redirects out of scope', async t => {
    const sso = await app(t, { '/login': spec('/foreign') })
    const web = await app(t, {
      '/openapi.json': { redirect: `${sso.origin}/login` },
      '/v3/api-docs': spec('/orders'),
    })
    const { coverage, endpoints } = await discover(t, { live: [web.origin] })
    assert.deepEqual(sso.sent, [])
    assert.deepEqual(endpoints, [`${web.origin} GET /orders`])
    assert.deepEqual(coverage.stops, [])
  })

  it('still stops at the first location when the asked origin itself is out of scope', async t => {
    const web = await app(t, { '/v3/api-docs': spec('/orders') })
    const { coverage, endpoints } = await discover(t, { live: [web.origin], inScope: [] })
    assert.deepEqual(web.sent, [])
    assert.deepEqual(endpoints, [])
    assert.deepEqual(coverage.stops, [{ origin: web.origin, reason: 'broker_denied' }])
  })
})
