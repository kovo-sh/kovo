/**
 * PULSE26-5 W2 (Rung 1, hermetic, `$0`, synthetic `app-a` names only):
 *
 *   (a) live white-box scans populate `sourceModules` at bridge bind time (`bindSeamCoverage` -> the binding's
 *       `seedSourceModules`), idempotent with a later `/surface/` projection seed (`seedFromProjection`);
 *   (b) the route ledger's `probeMountSpecs` merges floor-observed `extra` paths as live mount evidence, and the
 *       coordinator runs that probe BEFORE the Root's Turn 0, so the first LLM call already sees the context-mounted
 *       `openapi-routes.jsonl` rows and a `route-coverage.json` carrying real `untouchedDirs`; a stopped run's signal
 *       cancels the walk before any GET;
 *   (c) a Basic-Auth target with no auth path, no floor `2xx` and a `404` root still mounts the boot probe from the
 *       Phase-0 vault's same-origin concrete GETs, or from a non-root target pathname alone;
 *   (d) the same target with an empty vault mounts the boot probe from the lab health check's recorded health pathname
 *       (`recordOriginBootFacts`), walking a real loopback RFC 8631 `service-desc` Link chain (docs -> config -> spec) pre-Turn-0;
 *   (e) an ATTACHED stack (no lab booted) records that health pathname from its container's declared raw-HTTP
 *       healthcheck (`Config.Healthcheck.Test`, read through the container-engine argv edge) before Turn 0.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, it } from 'node:test'

import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import {
  originBootFactsOf,
  recordOriginBootFacts,
} from '../src/server/boundary/transport/origin-recovery-probe.ts'
import { seedAttachBootFacts } from '../src/server/orchestration/run-attach-boot-facts.ts'
import { deriveHealthPathFromHealthcheck } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { createCodingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { buildCodingSwarmRuntimeFromSeam } from '../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import { OPENAPI_ROUTES_DOC } from '../src/server/engine/coding-swarm/seam-surface.ts'
import {
  mountSpecProbePortOf,
  type MountSpecProbePort,
} from '../src/server/engine/coding-swarm/served-openapi-ops.ts'
import { mountedOnlySpecProbePlan } from '../src/server/discovery/providers/runtime-spec-discovery.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { createRuntimeCoverageBinding } from '../src/server/engine/runtime-coverage-binding.ts'
import type { HostFactLog } from '../src/server/host-fact-log.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { unwiredPremiseQuery } from './helpers/kernel-port-test-factory.ts'

const TARGET = 'http://127.0.0.1:9'
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
const tmp = (tag: string): string => {
  const d = mkdtempSync(join(tmpdir(), `kovo-p26w2-${tag}-`))
  dirs.push(d)
  return d
}

/** A tiny synthetic repo: two source directories, three modules. */
function syntheticRepo(): string {
  const repo = tmp('repo')
  mkdirSync(join(repo, 'src', 'routes'), { recursive: true })
  mkdirSync(join(repo, 'src', 'lib'), { recursive: true })
  writeFileSync(join(repo, 'src', 'routes', 'items.ts'), "app.get('/api/items/:id', h)\n")
  writeFileSync(join(repo, 'src', 'routes', 'orders.ts'), "app.post('/api/orders', h)\n")
  writeFileSync(join(repo, 'src', 'lib', 'db.ts'), 'export const db = 1\n')
  return repo
}

const inertFactLog = {
  size: 0,
  orderedExchanges: () => [],
  getExchange: () => undefined,
} as unknown as HostFactLog

describe('live source modules: seeded at bind time, idempotent with the projection seed', () => {
  it('the seam bridge seeds sourceModules on a white-box live scan before any projection', () => {
    const repo = syntheticRepo()
    const seam = {
      hostRuntime: liveHostRuntime,
      storage: {
        event: () => {},
        listEndpoints: () => [],
        run: (id: string) => ({ id, budgetUsd: 5, spentUsd: 0 }),
      },
      v9Transport: async () => ({ status: 200, exchangeId: 'ex-1', headers: {}, bodyText: '' }),
      v9Llm: null,
      browser: null,
      v9RepoDir: repo,
      allowedOrigins: [TARGET],
      swarmRuntime: { persistSwarmLead: () => {}, factLog: inertFactLog },
      transcript: { directory: tmp('tx'), sessionId: 'session-1' },
    } as unknown as V9Option7ExecutionSeam
    const bridge = buildCodingSwarmRuntimeFromSeam(seam, { id: 'run-p26w2' })
    after(() => bridge.close())
    const summary = bridge.runtime.getCoverageSummary()
    assert.ok('sourceModules' in summary, 'live summary carries source-module progress')
    const { sourceModules } = summary as unknown as {
      sourceModules: { total: number; untouchedDirs: readonly string[] }
    }
    assert.equal(sourceModules.total, 3)
    assert.deepEqual(sourceModules.untouchedDirs, ['src/lib/', 'src/routes/'])
    assert.equal(bridge.snapshot().counters['coverage.seeded.source_modules'], 3)
  })

  it('seedSourceModules then seedFromProjection of the same modules never double-counts', () => {
    const counters = new Map<string, number>()
    const binding = createRuntimeCoverageBinding({
      personas: [{ id: 'alice', authenticated: true }],
      whiteBox: true,
      factLog: inertFactLog,
      bump: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
    })
    after(() => binding.dispose())
    const mod = (rel: string) => ({
      rel,
      ext: '.ts',
      score: 1,
      routeRegistrations: 0,
      pathLiteralCalls: 1,
    })
    const modules = [mod('src/routes/items.ts'), mod('src/lib/db.ts')]
    binding.seedSourceModules(modules)
    binding.seedSourceModules(modules)
    const surface = tmp('surface')
    writeFileSync(join(surface, 'source-modules.json'), JSON.stringify({ modules }))
    binding.seedFromProjection({ dir: surface, sourceModules: {} }, { templates: [] })
    const total = (binding.port.getSummary() as unknown as { sourceModules: { total: number } })
      .sourceModules.total
    assert.equal(total, 2)
    assert.equal(counters.get('coverage.seeded.source_modules'), 2)
  })
})

const SPEC = JSON.stringify({
  openapi: '3.0.3',
  info: { title: 'app-a', version: '1' },
  servers: [{ url: '/app-ctx/api/v1' }],
  paths: { '/items/{id}': { get: {} }, '/items': { post: {} } },
})
const LIVE = ['/app-ctx/api/v1/items', '/app-ctx/api/v1/orders', '/app-ctx/api/v1/users']
const LIVE_EVIDENCE = LIVE.map(path => ({ kind: 'live_shape' as const, path }))

/** Loopback broker: the floor's three live routes 2xx, the mounted spec served, every other path 404. */
function loopbackBroker(order: string[], liveStatus = 200) {
  const send: MountSpecProbePort['send'] = async (_persona, req) => {
    const path = new URL(req.url).pathname
    order.push(`send ${path}`)
    if (LIVE.includes(path)) return { status: liveStatus, headers: {}, body: '[]' }
    if (path === '/app-ctx/v3/api-docs') {
      const headers = { 'content-length': String(Buffer.byteLength(SPEC)) }
      return { status: 200, headers, body: SPEC }
    }
    return { status: 404, headers: {}, body: 'not found' }
  }
  return send
}

describe('probeMountSpecs: floor-observed extra paths', () => {
  const ledgerOf = () =>
    new SwarmRouteLedger({
      target: TARGET,
      counter: () => {},
      personas: [{ id: 'alice', authenticated: true, tenant: 't1', role: null }],
      onAnomaly: () => {},
    })

  it('merges extra live paths as mount evidence and folds the mounted spec', async () => {
    const order: string[] = []
    const port = mountSpecProbePortOf(
      {
        broker: { send: loopbackBroker(order), factLogCount: () => 0 },
        personas: [],
        authPaths: [],
      },
      new AbortController().signal,
    )
    const plane = tmp('plane')
    const ledger = ledgerOf()
    await ledger.probeMountSpecs(port, plane)
    assert.equal(order.length, 0, 'no round sighting and no auth path: nothing to probe')
    await ledger.probeMountSpecs(port, plane, LIVE_EVIDENCE)
    assert.ok(order.includes('send /app-ctx/v3/api-docs'))
    assert.ok(
      order.every(s => s.startsWith('send /app-ctx/')),
      `root location sent: ${order}`,
    )
    const rows = readFileSync(join(plane, OPENAPI_ROUTES_DOC), 'utf8').trim().split('\n')
    assert.equal(rows.length, 2)
  })

  it('a stopped signal cancels the walk before any GET', async () => {
    const order: string[] = []
    const ctl = new AbortController()
    ctl.abort()
    const port = mountSpecProbePortOf(
      {
        broker: { send: loopbackBroker(order), factLogCount: () => 0 },
        personas: [],
        authPaths: [],
      },
      ctl.signal,
    )
    await ledgerOf().probeMountSpecs(port, tmp('plane'), LIVE_EVIDENCE)
    assert.deepEqual(order, [])
  })
})

/** Every file named `name` under `root` (recursive). */
const findAll = (root: string, name: string): string[] =>
  readdirSync(root, { recursive: true, encoding: 'utf8' })
    .filter(rel => rel.split('/').at(-1) === name)
    .map(rel => join(root, rel))

/** What the Root's Turn 0 saw: plane rows, `route-coverage.json` dirs, and the run counters recorded before it. */
interface Turn0View {
  readonly opening: string
  readonly openapiRows: number
  readonly untouchedDirs: unknown
  readonly counters: ReadonlyMap<string, number>
}

/** Run the coordinator until the Root's first LLM call, recording `order` (broker sends, `llm turn0`). */
async function runToTurn0(o: {
  order: string[]
  target: string
  send: MountSpecProbePort['send']
  vault: Pick<MinimalSwarmRuntime['vault'], 'listTemplates' | 'listConcreteGets'>
}): Promise<Turn0View | null> {
  const runScratch = tmp('scratch')
  const coverage = createRuntimeCoverageBinding({
    personas: [{ id: 'alice', authenticated: true }],
    whiteBox: true,
    factLog: inertFactLog,
    bump: () => {},
  })
  after(() => coverage.dispose())
  const mod = (rel: string) => ({
    rel,
    ext: '.ts',
    score: 1,
    routeRegistrations: 1,
    pathLiteralCalls: 0,
  })
  coverage.seedSourceModules([mod('src/routes/items.ts'), mod('src/lib/db.ts')])
  const ctl = new AbortController()
  const counters = new Map<string, number>()
  let turn0: Turn0View | null = null
  const stop: SwarmLlmResponse = {
    text: 'stopping',
    toolCalls: [],
    finishReason: 'stop',
    usage: { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 },
    model: 'mock',
  }
  const llm: SwarmLlmPort = {
    model: 'mock',
    contextWindow: 200_000,
    calls: () => 0,
    spendUsd: () => 0,
    async complete(req) {
      if (turn0 === null) {
        o.order.push('llm turn0')
        const [routes] = findAll(runScratch, OPENAPI_ROUTES_DOC)
        const [cov] = findAll(runScratch, 'route-coverage.json')
        turn0 = {
          opening: req.messages.map(m => m.content ?? '').join('\n'),
          openapiRows: routes ? readFileSync(routes, 'utf8').trim().split('\n').length : 0,
          untouchedDirs: cov ? JSON.parse(readFileSync(cov, 'utf8')).untouchedDirs : null,
          counters: new Map(counters),
        }
      }
      ctl.abort()
      return stop
    },
  }
  const rt = {
    ...inertScanRuntimePorts(),
    coverage: coverage.port,
    getCoverageSummary: () => coverage.port.getSummary(),
    allowedOrigins: [TARGET],
    llm,
    runScratchDir: runScratch,
    personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
    authPaths: [],
    broker: { send: o.send, factLogCount: () => 0 },
    kernel: {
      queryRbacPremise: unwiredPremiseQuery,
      postSourceLead: () => {},
      prove: async (input: { oracle: string }) => ({
        confirmed: false,
        oracle: input.oracle,
        reasonCode: 'insufficient',
      }),
      listOracles: () => ['cross_tenant_read'],
    },
    vault: { ...o.vault, roleDenialCount: () => 0 },
    surface: { read: () => null },
    repo: null,
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: (name: string, delta = 1) =>
        void counters.set(name, (counters.get(name) ?? 0) + delta),
      spendUsd: () => 0,
      elapsedSec: () => 1,
    },
  } as unknown as MinimalSwarmRuntime
  await createCodingSwarmEngine('skip')
    .run(rt, { target: o.target, budgetUsd: 5, signal: ctl.signal })
    .catch(() => null) // the stop's settlement is not under test; Turn 0's view is
  return turn0
}

/** The boot probe GET of the mounted spec precedes the Root's Turn 0. */
function assertProbeBeforeTurn0(order: readonly string[]): void {
  const probeAt = order.indexOf('send /app-ctx/v3/api-docs')
  const llmAt = order.indexOf('llm turn0')
  assert.ok(llmAt > 0, `the Root ran: ${order}`)
  assert.ok(probeAt >= 0 && probeAt < llmAt, `boot probe precedes Turn 0: ${order}`)
}

describe('coordinator: the boot mount-spec probe runs before the Root Turn 0', () => {
  it('Turn 0 sees context-mounted openapi-routes.jsonl and route-coverage.json untouchedDirs', async () => {
    const order: string[] = []
    const templates = LIVE.map(pathTemplate => ({
      method: 'GET',
      pathTemplate,
      provenance: 'captured' as const,
    }))
    const turn0 = await runToTurn0({
      order,
      target: `${TARGET}/`,
      send: loopbackBroker(order),
      vault: { listTemplates: () => templates, listConcreteGets: () => [] },
    })
    assertProbeBeforeTurn0(order)
    assert.equal(turn0?.openapiRows, 2)
    assert.deepEqual(turn0?.untouchedDirs, ['src/lib/', 'src/routes/'])
    // The black-box Root's opening counts the served spec and still names the live mount.
    assert.match(turn0?.opening ?? '', /declared_routes=2 \(openapi-routes\.jsonl\)/)
    assert.match(turn0?.opening ?? '', /Observed live base prefix\(es\): \/app-ctx/)
  })

  it('Basic-Auth, no auth path, no floor 2xx: Phase-0 vault concrete GETs mount the probe before Turn 0', async () => {
    const order: string[] = []
    // The floor replays draw no 2xx and `GET /` is a 404: only the Phase-0 vault frames carry the mount.
    const concrete = [...LIVE, 'http://127.0.0.2:9/app-other/a/b'].map(path => ({
      method: 'GET' as const,
      origin: path.startsWith('/') ? TARGET : new URL(path).origin,
      pathAndQuery: path.startsWith('/') ? `${path}?page=1` : new URL(path).pathname,
      pathTemplate: path,
    }))
    const turn0 = await runToTurn0({
      order,
      target: `${TARGET}/`,
      send: loopbackBroker(order, 404),
      vault: { listTemplates: () => [], listConcreteGets: () => concrete },
    })
    assertProbeBeforeTurn0(order)
    assert.ok(
      order.every(s => !s.startsWith('send /app-other')),
      `off-origin frame probed: ${order}`,
    )
    assert.equal(turn0?.openapiRows, 2)
    assert.equal(turn0?.counters.get('coding_swarm.route_ledger.served_spec_ops'), 2)
  })

  it('a non-root target pathname alone mounts the boot probe before Turn 0', async () => {
    const order: string[] = []
    const turn0 = await runToTurn0({
      order,
      target: `${TARGET}/app-ctx/`,
      send: loopbackBroker(order, 404),
      vault: { listTemplates: () => [], listConcreteGets: () => [] },
    })
    assertProbeBeforeTurn0(order)
    assert.equal(turn0?.counters.get('coding_swarm.route_ledger.served_spec_ops'), 2)
  })
})

/** Serve a context-mounted RFC 8631 `service-desc` chain on loopback, seed its boot facts via `seed`, walk it pre-Turn-0. */
async function walkServiceDescChainFromBootFacts(
  seed: (origin: string) => Promise<void>,
): Promise<void> {
  // A context-mounted target whose only pre-Turn-0 fact is its health path; the spec sits at a non-conventional
  // location, so only the docs -> api root -> spec `Link: rel="service-desc"` chain under the health-derived mount
  // reaches it.
  const served: Record<string, { type: string; body: string; link?: string }> = {
    '/app-ctx/api-docs': {
      type: 'text/html',
      body: '<html>docs</html>',
      link: '</app-ctx/ui-config/app-a>; rel="service-desc service-doc"',
    },
    '/app-ctx/ui-config/app-a': {
      type: 'application/json',
      body: '{}',
      link: '<../specs/app-a.json>; rel=service-desc',
    },
    '/app-ctx/specs/app-a.json': { type: 'application/json', body: SPEC },
  }
  const server = createServer((req, res) => {
    const hit = served[new URL(req.url ?? '/', 'http://x').pathname]
    res.writeHead(hit ? 200 : 404, {
      'content-type': hit?.type ?? 'text/plain',
      ...(hit?.link === undefined ? {} : { link: hit.link }),
    })
    res.end(hit?.body ?? 'not found')
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  after(() => {
    server.closeAllConnections()
    server.close()
  })
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  await seed(origin)
  const order: string[] = []
  const send: MountSpecProbePort['send'] = async (_persona, req) => {
    order.push(`send ${new URL(req.url).pathname}`)
    const res = await fetch(req.url)
    return {
      status: res.status,
      headers: Object.fromEntries(res.headers),
      body: await res.text(),
    }
  }
  const turn0 = await runToTurn0({
    order,
    target: `${origin}/`,
    send,
    vault: { listTemplates: () => [], listConcreteGets: () => [] },
  })
  const at = (s: string): number => order.indexOf(`send ${s}`)
  const llmAt = order.indexOf('llm turn0')
  const chain = ['/app-ctx/api-docs', '/app-ctx/ui-config/app-a', '/app-ctx/specs/app-a.json'].map(
    at,
  )
  assert.ok(llmAt > 0, `the Root ran: ${order}`)
  assert.ok(
    chain.every((i, k) => i >= 0 && (k === 0 || i > chain[k - 1]!)),
    `chain order: ${order}`,
  )
  assert.ok(chain[2]! < llmAt, `spec fetched before Turn 0: ${order}`)
  const rootPlan = mountedOnlySpecProbePlan([''])
  const rootSends = [...rootPlan.directPaths, ...rootPlan.linksetPaths].map(path => `send ${path}`)
  const offMount = order.filter(
    s => s !== 'llm turn0' && s !== 'send /' && !s.startsWith('send /app-ctx/'),
  )
  assert.deepEqual(offMount, rootSends, 'off the mount: only the root plan, Phase-0 read no spec')
  assert.ok(
    at(offMount[0]!.slice('send '.length)) > chain[2]!,
    'the root is probed after the mount',
  )
  assert.equal(turn0?.openapiRows, 2)
  assert.equal(turn0?.counters.get('coding_swarm.route_ledger.served_spec_ops'), 2)
}

/** The container-engine argv edge of ONE attached container publishing `origin`'s port with `Healthcheck.Test`. */
function attachedEngine(origin: string, test: readonly string[], argvs: string[][]) {
  const port = new URL(origin).port
  return {
    run: async (argv: readonly string[]): Promise<string> => {
      argvs.push([...argv])
      if (argv[0] === 'ps') return 'c-app-a\n'
      if (argv[2] === '{{json .Config.Healthcheck}}')
        return JSON.stringify({ Test: test, Interval: 10_000_000_000 })
      const ports = { '8080/tcp': [{ HostIp: '127.0.0.1', HostPort: port }] }
      return JSON.stringify(['c-app-a', ports, { 'com.docker.compose.project': 'app-a' }]) + '\n'
    },
  }
}

describe('attach health path: the declared container healthcheck yields the context mount', () => {
  it('deriveHealthPathFromHealthcheck reads raw HTTP request lines and URLs, never a bare TCP check', () => {
    const derive = (test: string[]) => deriveHealthPathFromHealthcheck({ test })
    const raw =
      'exec 3<>/dev/tcp/127.0.0.1/8080 && printf "GET /app-ctx/actuator/health HTTP/1.0\\r\\n\\r\\n" >&3'
    assert.equal(derive(['CMD-SHELL', raw]), '/app-ctx/actuator/health')
    assert.equal(
      derive(['CMD', 'curl', '-fsS', 'http://localhost:8080/app-ctx/health?full=1']),
      '/app-ctx/health',
    )
    assert.equal(
      derive(['CMD-SHELL', "wget -qO- 'http://localhost:${PORT}/app-ctx/ready' || exit 1"]),
      '/app-ctx/ready',
    )
    assert.equal(derive(['CMD-SHELL', 'curl -f http://localhost:8080 || exit 1']), '/')
    assert.equal(derive(['CMD-SHELL', 'nc -z 127.0.0.1 8080']), undefined)
    assert.equal(
      deriveHealthPathFromHealthcheck({ test: ['CMD-SHELL', raw], disabled: true }),
      undefined,
    )
  })
})

describe('coordinator: a recorded lab health path mounts the boot probe (real loopback HTTP)', () => {
  it('Basic-Auth, `/` root 404, no auth path, empty vault: the health path walks the service-desc chain pre-Turn-0', async () => {
    await walkServiceDescChainFromBootFacts(async origin => {
      recordOriginBootFacts(origin, {
        healthPath: '/app-ctx/actuator/health',
        observedColdBootMs: 1,
      })
    })
  })

  it("attach mode: the attached container's raw-HTTP healthcheck seeds the same walk before Turn 0", async () => {
    await walkServiceDescChainFromBootFacts(async origin => {
      assert.equal(originBootFactsOf(origin), null, 'nothing recorded before the attach step')
      const argvs: string[][] = []
      const events: string[] = []
      const test = [
        'CMD-SHELL',
        'printf "GET /app-ctx/actuator/health HTTP/1.0\\r\\n\\r\\n" | nc 127.0.0.1 8080',
      ]
      const outcome = await seedAttachBootFacts({
        runId: 'run-p26w2-attach',
        primaryOrigin: origin,
        labBooted: false,
        deadlineMs: Date.now() + 60_000,
        signal: new AbortController().signal,
        execFor: () => attachedEngine(origin, test, argvs),
        event: kind => void events.push(kind),
      })
      assert.deepEqual(outcome, {
        kind: 'recorded',
        container: 'c-app-a',
        healthPath: '/app-ctx/actuator/health',
      })
      assert.deepEqual(events, ['lab.attach.boot_facts'])
      assert.deepEqual(originBootFactsOf(origin), {
        healthPath: '/app-ctx/actuator/health',
        observedColdBootMs: 0,
      })
      assert.ok(
        argvs.some(a => a.includes('c-app-a') && a.includes('{{json .Config.Healthcheck}}')),
      )
    })
  })

  it('a booted lab or a remote origin is not attached: no engine read, nothing recorded', async () => {
    const execFor = () => {
      throw new Error('no engine read expected')
    }
    const base = {
      runId: 'r',
      deadlineMs: Date.now() + 60_000,
      signal: new AbortController().signal,
      execFor,
      event: () => undefined,
    }
    const booted = await seedAttachBootFacts({
      ...base,
      primaryOrigin: 'http://127.0.0.1:1',
      labBooted: true,
    })
    const remote = await seedAttachBootFacts({
      ...base,
      primaryOrigin: 'https://app-a.example',
      labBooted: false,
    })
    assert.deepEqual([booted, remote], [{ kind: 'not_attached' }, { kind: 'not_attached' }])
    assert.equal(originBootFactsOf('https://app-a.example'), null)
  })
})
