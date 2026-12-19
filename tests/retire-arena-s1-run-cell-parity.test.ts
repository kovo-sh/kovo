/**
 * Production-spine benchmark parity of `runCell` (the ONE in-process cell the arena / experiment-smoke runners cut over
 * to): a loopback app reached through the real `RequestBroker` with a vault persona, the live LLM binding served by the
 * production `providerPool` failing over from an exhausted (HTTP 402) profile to a healthy one, and the run's terminal
 * engine report — measured role cost, broker refusals and the durable SQLite transcript — surfaced on the typed result.
 *
 * Stage 2a runner hooks (arena / experiment-smoke cut-over): a declared `mounted_lab` FS sentinel reaches the seam
 * kernel port (a minted sentinel plants under the lab mount and resolves at its container path), seed templates
 * project identically to the adapter (`surface.templates_projected`), the live counters reader serves real bridge
 * counters mid-run, and the coverage snapshot exports at settle and resumes fail-closed on the next cell.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import type { InProcessPersonaConfig } from '../src/server/app/in-process-execution-seam.ts'
import {
  runCell,
  type CellRuntime,
  type LiveCellCounters,
  type RunCellOptions,
  type RunCellResult,
} from '../src/server/app/run-cell.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type {
  KovoEngine,
  KovoEngineResult,
  KovoScanRuntime,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { labFsSentinelPortOf } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'
import { createMockResponsesServer, type MockResponsesServer } from './sim/mock-provider.ts'

const env = withEnv({
  KOVO_ALLOW_LOCAL_LAB: '1',
  KOVO_ALLOW_LOCAL_MODEL: '1',
  KOVO_OFFLINE: undefined,
  KOVO_SCA_TRIVY: 'off',
})

const TOKEN = `tok-cell-${randomUUID()}`
const REPLY = `cell-reply-${randomUUID().slice(0, 8)}`
const PERSONA: InProcessPersonaConfig = {
  id: 'cell_owner',
  tenantId: 'org-cell',
  role: 'owner',
  privilegeTier: 'high',
  authKind: 'bearer',
  secret: TOKEN,
}

const profile = (name: string, endpoint: string, priority: number) => ({
  name,
  endpoint,
  model: `kovo-${name.toLowerCase()}`,
  protocol: 'responses' as const,
  key: `sk-${name.toLowerCase()}-${randomUUID().replace(/-/g, '')}`,
  priority,
  enabled: true,
  contextWindow: 128_000,
  maxTokens: 1024,
  thinkingLevel: 'medium' as const,
  roleAffinity: 'tactical' as const,
  inputCostPerMtok: 0,
  cachedInputCostPerMtok: 0,
  outputCostPerMtok: 0,
})

let app: Server
let exhausted: Server
let healthy: MockResponsesServer
let origin = ''
let exhaustedUrl = ''
let exhaustedCalls = 0
const appHits: string[] = []
const dirs: string[] = []

const listen = async (server: Server): Promise<string> => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

before(async () => {
  app = createServer((req, res) => {
    const authed = req.headers.authorization === `Bearer ${TOKEN}`
    appHits.push(`${authed ? 'owner' : 'anonymous'} ${req.url}`)
    res.writeHead(authed ? 200 : 401, { 'content-type': 'application/json' })
    res.end(JSON.stringify(authed ? { id: 'owner' } : { error: 'unauthenticated' }))
  })
  origin = await listen(app)
  // Account-exhausted provider: every call is HTTP 402 (quota), which the production pool fails over from.
  exhausted = createServer((req, res) => {
    exhaustedCalls += 1
    req.resume()
    res.writeHead(402, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ error: { type: 'insufficient_quota', code: 'credits_exhausted' } }))
  })
  exhaustedUrl = `${await listen(exhausted)}/v1`
  healthy = await createMockResponsesServer({ strategy: () => ({ kind: 'text', text: REPLY }) })
})

after(async () => {
  app.closeAllConnections()
  await new Promise<void>(r => app.close(() => r()))
  exhausted.closeAllConnections()
  await new Promise<void>(r => exhausted.close(() => r()))
  await healthy.close()
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
  env[Symbol.dispose]()
})

/** One broker GET as the declared persona, one LLM call and one durable transcript turn; `fail` throws after them. */
function spineEngine(fail: boolean): KovoEngine {
  return {
    id: 'spine-parity-engine',
    async run(rt, cfg) {
      const res = await rt.broker.send(PERSONA.id, { method: 'GET', url: `${origin}/items` })
      const { llm } = rt as CellRuntime
      const reply = llm
        ? await llm.complete({ messages: [{ role: 'user', content: 'ping' }] })
        : { text: '' }
      await rt.transcript?.recordTurn({
        sessionId: 'spine-parity',
        turnIndex: 0,
        role: 'assistant',
        content: reply.text,
      })
      await rt.transcript?.flush()
      if (fail) throw new Error('spine parity engine failed after its turn')
      return {
        engineId: 'spine-parity-engine',
        target: cfg.target,
        confirmedCount: 0,
        nonAuthzConfirmedCount: 0,
        confirmedByOracle: {},
        distinct2xxOps: res.status === 200 && reply.text === REPLY ? 1 : 0,
        twoXxRate: res.status === 200 ? 1 : 0,
        turnsUsed: 1,
        spendUsd: rt.telemetry.spendUsd(),
        elapsedSec: rt.telemetry.elapsedSec(),
      }
    },
  }
}

type CellHooks = Partial<
  Pick<
    RunCellOptions,
    'fsSentinel' | 'seedTemplates' | 'onLiveCountersReady' | 'surfaceOutDir' | 'coverageResume'
  >
>

/** One cell over its own Store (exhausted profile ranked first) and app services, released before returning. */
async function cell(
  llm: RunCellOptions['llm'],
  fail: boolean,
  hooks: CellHooks = {},
  engine: KovoEngine = spineEngine(fail),
): Promise<RunCellResult> {
  const dir = mkdtempSync(join(tmpdir(), 'retire-arena-s1-'))
  dirs.push(dir)
  const storage = new Store(dir)
  await saveModelProfile(profile('Cell-Exhausted', exhaustedUrl, 100), storage, {
    skipConnectionCheck: true,
  })
  await saveModelProfile(profile('Cell-Healthy', healthy.baseUrl, 50), storage, {
    skipConnectionCheck: true,
  })
  const runtime = getAppRuntime({ dataDir: dir, store: storage })
  const broker = new RequestBroker({
    storage,
    canaryBroker: runtime.canaryBroker,
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
  })
  try {
    return await runCell({
      storage,
      repo: { kind: 'blackbox' },
      llm,
      services: {
        broker,
        personaAuth: new PersonaAuthManager(),
        canaryBroker: runtime.canaryBroker,
      },
      engine,
      target: origin,
      environment: 'local-lab',
      capabilityTier: 2,
      goal: 'Production spine benchmark parity cell',
      personas: [PERSONA],
      budgetUsd: 1,
      maxDurationMs: 30_000,
      signal: new AbortController().signal,
      ...hooks,
    })
  } finally {
    await runtime.dispose()
    storage.close()
  }
}

describe('runCell production-spine benchmark parity', () => {
  it('fails over 402 -> healthy profile on the production pool and reports role cost + durable transcript', async () => {
    const before402 = exhaustedCalls
    const result = await cell({ kind: 'live' }, false)
    assert.equal(result.stopReason, 'completed', result.error ?? '')
    assert.equal(
      result.engine?.distinct2xxOps,
      1,
      'broker 2xx as the vault persona + healthy LLM reply',
    )
    assert.ok(appHits.includes('owner /items'), appHits.join('\n'))
    assert.ok(exhaustedCalls > before402, 'the higher-priority exhausted profile was dialled first')
    assert.ok(
      healthy.telemetry.requests.some(r => r.callIndex >= 0),
      'the healthy profile served',
    )
    assert.equal(result.tokenTelemetry.kind, 'measured')
    if (result.tokenTelemetry.kind === 'measured') {
      assert.equal(result.tokenTelemetry.summary.runId, result.runId)
      assert.ok(result.tokenTelemetry.summary.providerCalls >= 1)
    }
    assert.equal(result.hostCounters['run_cell.terminal_reported'], 1)
    const { terminal } = result
    assert.equal(terminal.kind, 'reported', JSON.stringify(terminal))
    if (terminal.kind !== 'reported') return
    assert.equal(terminal.outcome, 'completed')
    const b = terminal.roleCost.roleBreakdown
    assert.ok(b.coordinatorCalls + b.workerCalls + b.untaggedCalls >= 1, JSON.stringify(b))
    assert.equal(terminal.transcript.kind, 'durable', JSON.stringify(terminal.transcript))
    if (terminal.transcript.kind !== 'durable') return
    const { durability, directory, sessionId } = terminal.transcript
    assert.ok(durability.committed >= 1, JSON.stringify(durability))
    assert.equal(durability.committed, durability.recorded)
    assert.equal(durability.dropped, 0)
    assert.ok(existsSync(join(directory, 'agent-sessions', `${sessionId}.sqlite`)))
  })

  it('a failed no-LLM cell still reports its terminal engine report (never a silent zero)', async () => {
    const result = await cell({ kind: 'disabled_no_llm' }, true)
    assert.equal(result.stopReason, 'engine_error')
    assert.match(result.error ?? '', /failed after its turn/)
    const { terminal } = result
    assert.equal(terminal.kind, 'reported', JSON.stringify(terminal))
    if (terminal.kind !== 'reported') return
    assert.equal(terminal.outcome, 'failed')
    assert.equal(terminal.roleCost.coordinatorSpendUsd + terminal.roleCost.workerSpendUsd, 0)
    assert.equal(terminal.transcript.kind, 'durable', JSON.stringify(terminal.transcript))
  })
})

const tempDir = (prefix: string): string => {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(dir)
  return dir
}

/** A no-LLM engine that runs `body` on the cell runtime, then returns a zero-finding result. */
function probeEngine(body: (rt: KovoScanRuntime) => Promise<void>): KovoEngine {
  return {
    id: 'stage-2a-probe-engine',
    async run(rt, cfg): Promise<KovoEngineResult> {
      await body(rt)
      return {
        engineId: 'stage-2a-probe-engine',
        target: cfg.target,
        confirmedCount: 0,
        nonAuthzConfirmedCount: 0,
        confirmedByOracle: {},
        distinct2xxOps: 0,
        twoXxRate: 0,
        turnsUsed: 0,
        spendUsd: 0,
        elapsedSec: rt.telemetry.elapsedSec(),
      }
    },
  }
}

const SENTINEL_SCRIPT = `const s = kovo.mint('fsSentinel', { webRoot: '/srv/app/public' })
return { path: s.path, dir: s.dir }`

describe('runCell Stage 2a runner hooks', () => {
  it('a declared mounted_lab FS sentinel reaches the seam kernel port (plants under the lab mount)', async () => {
    const hostDir = tempDir('retire-arena-s2a-lab-')
    mkdirSync(join(hostDir, 'write'))
    const mount = { readPath: '/lab/read', readSecret: 'r', writeDir: '/lab/write', hostDir }
    let minted: unknown = null
    const result = await cell(
      { kind: 'disabled_no_llm' },
      false,
      { fsSentinel: { kind: 'mounted_lab', port: labFsSentinelPortOf(mount, 'unused') } },
      probeEngine(async rt => {
        const kernel = rt.kernel as CellRuntime['kernel'] & {
          runExploreScript(i: { script: string }): Promise<{ returnValue?: unknown }>
        }
        minted = (await kernel.runExploreScript({ script: SENTINEL_SCRIPT })).returnValue ?? null
      }),
    )
    assert.equal(result.stopReason, 'completed', result.error ?? '')
    assert.equal(result.hostCounters['seam.in_process.fs_sentinel_mounted_lab'], 1)
    assert.equal(result.engineCounters['kernel.fs_sentinel_mounted_lab'], 1)
    assert.equal(result.engineCounters['coding_prove.fs_sentinel.mounted_lab_minted'], 1)
    const { path } = minted as { path: string; dir: string }
    assert.ok(path.startsWith('/lab/write/kovo-fs-'), JSON.stringify(minted))
  })

  it('an undeclared sentinel is the explicit host-colocated default (counted, never silent)', async () => {
    const result = await cell({ kind: 'disabled_no_llm' }, false)
    assert.equal(result.hostCounters['seam.in_process.fs_sentinel_host_local_tmp'], 1)
    assert.equal(result.engineCounters['kernel.fs_sentinel_host_local_tmp'], 1)
    assert.equal(result.engineCounters['kernel.fs_sentinel_undeclared'], undefined)
  })

  it('seed templates reach the vault and the projected /surface/ (+3 templates_projected)', async () => {
    // The seam vault always lists the session's approved seed route(s); seeds add exactly their own rows.
    const baseline = await cell(
      { kind: 'disabled_no_llm' },
      false,
      { surfaceOutDir: join(tempDir('retire-arena-s2a-surface-'), 'surface') },
      probeEngine(async () => {}),
    )
    const base = baseline.hostCounters['surface.templates_projected'] ?? -1
    assert.ok(base >= 0, JSON.stringify(baseline.hostCounters))
    const outDir = join(tempDir('retire-arena-s2a-surface-'), 'surface')
    const seedTemplates = [
      { method: 'get', pathTemplate: '/api/items/{id}' },
      { method: 'POST', pathTemplate: '/api/items' },
      { method: 'DELETE', pathTemplate: '/api/items/{id}' },
    ]
    let listed = 0
    const result = await cell(
      { kind: 'disabled_no_llm' },
      false,
      { seedTemplates, surfaceOutDir: outDir },
      probeEngine(async rt => {
        listed = rt.vault.listTemplates().length
      }),
    )
    assert.equal(result.stopReason, 'completed', result.error ?? '')
    assert.equal(listed, base + 3)
    assert.equal(result.hostCounters['seam.in_process.seed_templates'], 3)
    assert.equal(result.hostCounters['surface.templates_projected'], base + 3)
    assert.equal(result.surface.kind, 'projected')
    if (result.surface.kind !== 'projected') return
    assert.equal(result.surface.projection.templatesProjected, base + 3)
    assert.ok(readdirSync(outDir).includes('wire-templates.json'), readdirSync(outDir).join(','))
  })

  it('seeds the coverage ledger from the projected /surface/ (adapter projectSurface parity)', async () => {
    // A multiplexed (GraphQL) operation: wire-template seeding owes obligations for protocol rows only.
    const seedTemplates = [{ method: 'POST', pathTemplate: '/api/graphql#gql:listItems' }]
    const run = (surfaceOutDir?: string) =>
      cell(
        { kind: 'disabled_no_llm' },
        false,
        { seedTemplates, ...(surfaceOutDir !== undefined ? { surfaceOutDir } : {}) },
        probeEngine(async () => {}),
      )
    const unprojected = await run()
    assert.equal(unprojected.engineCounters['coverage.seeded.wire_templates'], undefined)
    const projected = await run(join(tempDir('retire-arena-s2a5-seed-'), 'surface'))
    assert.equal(projected.stopReason, 'completed', projected.error ?? '')
    assert.equal(projected.surface.kind, 'projected')
    assert.equal(projected.engineCounters['coverage.seeded.wire_templates'], 1)
    const opRows = (r: RunCellResult) =>
      (r.coverageSnapshot?.obligations ?? []).filter(o => o.pathTemplate.includes('gql:listItems'))
    assert.equal(opRows(unprojected).length, 0)
    // One open obligation per actor (anonymous + the declared persona) for the seeded operation.
    const rows = opRows(projected)
    assert.deepEqual(rows.map(o => o.actorRole).sort(), ['anonymous', PERSONA.id].sort())
    assert.ok(
      rows.every(o => o.outcome === 'open'),
      JSON.stringify(rows),
    )
  })

  it('a malformed seed template fails the cell before any run exists', async () => {
    await assert.rejects(
      cell({ kind: 'disabled_no_llm' }, false, {
        seedTemplates: [{ method: 'GET', pathTemplate: 'not a path' }],
      }),
      /seed template/,
    )
  })

  it('the live counters reader serves real bridge counters mid-run, then the settled read', async () => {
    let reader: (() => LiveCellCounters) | null = null
    let mid: LiveCellCounters | null = null
    const result = await cell(
      { kind: 'disabled_no_llm' },
      false,
      { onLiveCountersReady: read => void (reader = read) },
      probeEngine(async rt => {
        await rt.broker.send(PERSONA.id, { method: 'GET', url: `${origin}/live` })
        rt.telemetry.recordCounter('stage2a.live_probe', 2)
        mid = reader?.() ?? null
      }),
    )
    assert.equal(result.stopReason, 'completed', result.error ?? '')
    const live = mid as LiveCellCounters | null
    assert.ok(live, 'reader handed to the caller before the engine ran')
    assert.equal(live.phase, 'running')
    assert.equal(live.engine.kind, 'live')
    if (live.engine.kind !== 'live') return
    assert.equal(live.engine.counters['stage2a.live_probe'], 2)
    assert.equal(live.engine.counters['kernel.fs_sentinel_host_local_tmp'], 1)
    assert.equal(live.host['seam.in_process.cells_bound'], 1)
    assert.equal(live.metrics.kind, 'measured')
    const settled = (reader as unknown as () => LiveCellCounters)()
    assert.equal(settled.phase, 'settled', 'post-run reads are the frozen terminal read')
    assert.equal(settled.engine.kind, 'live')
    if (settled.engine.kind === 'live')
      assert.equal(settled.engine.counters['stage2a.live_probe'], 2)
  })

  it('exports the coverage snapshot at settle and resumes its open obligations on the next cell', async () => {
    const signature = {
      origin,
      method: 'GET',
      pathTemplate: '/api/stage2a/{id}',
      actorRole: PERSONA.id,
      oracleFamily: 'cross_tenant_read',
      paramOrBodyShapeHash: 'shape-0',
    }
    let key = ''
    const first = await cell(
      { kind: 'disabled_no_llm' },
      false,
      {},
      probeEngine(async rt => {
        key = rt.coverage!.register(signature, 1).key
      }),
    )
    const snapshot = first.coverageSnapshot
    assert.ok(snapshot, 'snapshot exported at engine settle')
    assert.ok(snapshot.obligations.some(o => o.key === key && o.outcome === 'open'))
    let resumedOutcome: string | undefined
    const second = await cell(
      { kind: 'disabled_no_llm' },
      false,
      { coverageResume: JSON.parse(JSON.stringify(snapshot)) },
      probeEngine(async rt => {
        const port = rt.coverage as unknown as {
          exportSnapshot(): { obligations: readonly { key: string; outcome: string }[] }
        }
        resumedOutcome = port.exportSnapshot().obligations.find(o => o.key === key)?.outcome
      }),
    )
    assert.equal(second.stopReason, 'completed', second.error ?? '')
    assert.ok((second.hostCounters['run_cell.coverage_resumed'] ?? 0) >= 1)
    assert.equal(resumedOutcome, 'open')
    await assert.rejects(
      cell({ kind: 'disabled_no_llm' }, false, { coverageResume: { version: 99 } }),
    )
  })
})
