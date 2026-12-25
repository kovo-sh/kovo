/**
 * PULSE26-5 W2 (Rung 1, hermetic, `$0`, synthetic `app-a` names only):
 *
 *   (a) live white-box scans populate `sourceModules` at bridge bind time (`bindSeamCoverage` -> the binding's
 *       `seedSourceModules`), idempotent with a later `/surface/` projection seed (`seedFromProjection`);
 *   (b) `route-coverage.json` carries real `untouchedDirs` before the Root's Turn 0, and the host sends nothing first;
 *   (c) an ATTACHED stack (no lab booted) records its health pathname from its container's declared raw-HTTP
 *       healthcheck (`Config.Healthcheck.Test`, read through the container-engine argv edge).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'

import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { originBootFactsOf } from '../src/server/boundary/transport/origin-recovery-probe.ts'
import { seedAttachBootFacts } from '../src/server/orchestration/run-attach-boot-facts.ts'
import { deriveHealthPathFromHealthcheck } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { buildCodingSwarmRuntimeFromSeam } from '../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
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
    const mod = (rel: string) => ({ rel, ext: '.ts' })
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

/** Every file named `name` under `root` (recursive). */
const findAll = (root: string, name: string): string[] =>
  readdirSync(root, { recursive: true, encoding: 'utf8' })
    .filter(rel => rel.split('/').at(-1) === name)
    .map(rel => join(root, rel))

/** Run the coordinator until the Root's first LLM call, recording `order` (broker sends, `llm turn0`). */
async function runToTurn0(order: string[]): Promise<unknown> {
  const runScratch = tmp('scratch')
  const coverage = createRuntimeCoverageBinding({
    personas: [{ id: 'alice', authenticated: true }],
    whiteBox: true,
    factLog: inertFactLog,
    bump: () => {},
  })
  after(() => coverage.dispose())
  const mod = (rel: string) => ({ rel, ext: '.ts' })
  coverage.seedSourceModules([mod('src/routes/items.ts'), mod('src/lib/db.ts')])
  const ctl = new AbortController()
  let untouchedDirs: unknown = null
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
    async complete() {
      order.push('llm turn0')
      const [cov] = findAll(runScratch, 'route-coverage.json')
      untouchedDirs = cov ? JSON.parse(readFileSync(cov, 'utf8')).untouchedDirs : null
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
    broker: {
      send: async (_persona: string, req: { url: string }) => {
        order.push(`send ${new URL(req.url).pathname}`)
        return { status: 404, headers: {}, body: 'not found' }
      },
      factLogCount: () => 0,
    },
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
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    surface: { read: () => null },
    repo: null,
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: () => undefined,
      spendUsd: () => 0,
      elapsedSec: () => 1,
    },
  } as unknown as MinimalSwarmRuntime
  await codingSwarmEngine
    .run(rt, { target: `${TARGET}/`, budgetUsd: 5, signal: ctl.signal })
    .catch(() => null) // the stop's settlement is not under test; Turn 0's view is
  return untouchedDirs
}

describe('coordinator: what exists before the Root Turn 0', () => {
  it('route-coverage.json names the untouched directories, and the host sent no request of its own', async () => {
    const order: string[] = []
    assert.deepEqual(await runToTurn0(order), ['src/lib/', 'src/routes/'])
    assert.deepEqual(order, ['llm turn0'])
  })
})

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

describe('attach mode boot facts', () => {
  it("the attached container's raw-HTTP healthcheck records its health pathname", async () => {
    const origin = 'http://127.0.0.1:18089'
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
