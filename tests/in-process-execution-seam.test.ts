/**
 * `runCell` over the production in-process seam against a loopback HTTP app —
 * `seam.in_process.cells_bound`, declared persona metadata (never handle-classified), the typed stop reason, the
 * typed provider `BudgetExceededError`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import { createInProcessExecutionSeam } from '../src/server/app/in-process-execution-seam.ts'
import type {
  InProcessExecutionSeamOptions,
  InProcessPersonaConfig,
} from '../src/server/app/in-process-execution-seam.ts'
import { runCell } from '../src/server/app/run-cell.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { KovoEngine } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { BudgetExceededError } from '../src/server/runtime/llm/provider-core-errors.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { SOURCE_REPO_DIR } from './helpers/source-repo.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
process.env.KOVO_SCA_TRIVY = 'off'

const TOKENS: Readonly<Record<string, string>> = {
  tenant_a_admin: `tok-a-${randomUUID()}`,
  org_b_member: `tok-b-${randomUUID()}`,
}

// Handles a name classifier would read as "admin" / "member"; the declared metadata says otherwise.
const PERSONAS: readonly InProcessPersonaConfig[] = [
  {
    id: 'tenant_a_admin',
    tenantId: 'org-z',
    role: 'auditor',
    privilegeTier: 'low',
    authKind: 'bearer',
    secret: TOKENS.tenant_a_admin!,
  },
  {
    id: 'org_b_member',
    tenantId: 'org-y',
    role: 'operator',
    privilegeTier: 'high',
    authKind: 'bearer',
    secret: TOKENS.org_b_member!,
  },
]

const INERT_PROFILE = {
  name: 'Cell-Inert',
  endpoint: 'http://127.0.0.1:9/v1',
  model: 'kovo-cell-inert',
  protocol: 'responses' as const,
  key: `sk-cell-${randomUUID().replace(/-/g, '')}`,
  priority: 100,
  enabled: true,
  contextWindow: 128_000,
  maxTokens: 4096,
  thinkingLevel: 'medium' as const,
  roleAffinity: 'tactical' as const,
  inputCostPerMtok: 0,
  cachedInputCostPerMtok: 0,
  outputCostPerMtok: 0,
}

let server: Server
let origin = ''
const seen: string[] = []
const dirs: string[] = []

before(async () => {
  const byToken = new Map(Object.entries(TOKENS).map(([id, t]) => [`Bearer ${t}`, id]))
  server = createServer((req, res) => {
    const who = byToken.get(req.headers.authorization ?? '') ?? 'anonymous'
    seen.push(`${who} ${req.method} ${req.url}`)
    const ok = who !== 'anonymous' && req.url === '/api/me'
    res.writeHead(ok ? 200 : 401, { 'content-type': 'application/json' })
    res.end(JSON.stringify(ok ? { id: who } : { error: 'unauthenticated' }))
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})

after(async () => {
  await new Promise<void>(r => server.close(() => r()))
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

async function dataDirWithProfile(): Promise<{ dir: string; storage: Store }> {
  const dir = mkdtempSync(join(tmpdir(), 'in-process-cell-'))
  dirs.push(dir)
  const storage = new Store(dir)
  await saveModelProfile(INERT_PROFILE, storage, { skipConnectionCheck: true })
  return { dir, storage }
}

async function withCell<T>(engine: KovoEngine, fn: (r: Awaited<ReturnType<typeof runCell>>) => T) {
  const { dir, storage } = await dataDirWithProfile()
  const runtime = getAppRuntime({ dataDir: dir, store: storage })
  const broker = new RequestBroker({
    storage,
    canaryBroker: runtime.canaryBroker,
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
  })
  try {
    const result = await runCell({
      storage,
      repo: { kind: 'whitebox', repoDir: SOURCE_REPO_DIR },
      llm: { kind: 'live' },
      services: {
        broker,
        personaAuth: new PersonaAuthManager(),
        canaryBroker: runtime.canaryBroker,
      },
      engine,
      target: origin,
      environment: 'local-lab',
      capabilityTier: 2,
      goal: 'In-process seam loopback cell',
      personas: PERSONAS,
      budgetUsd: 1,
      maxDurationMs: 30_000,
      signal: new AbortController().signal,
    })
    return fn(result)
  } finally {
    await runtime.dispose()
    storage.close()
  }
}

describe('runCell over createInProcessExecutionSeam', () => {
  it('binds a real seam, preserves declared personas, and completes with a typed stop reason', async () => {
    const enginePersonas: string[] = []
    const engine: KovoEngine = {
      id: 'cell-probe-engine',
      async run(rt, cfg) {
        const seamRt = rt as typeof rt & { personas: readonly { id: string }[] }
        enginePersonas.push(...seamRt.personas.map(p => p.id))
        let ok = 0
        for (const p of PERSONAS) {
          const res = await rt.broker.send(p.id, {
            method: 'GET',
            url: `${origin}/api/me`,
            round: { kind: 'no_round', reason: 'test' },
          })
          if (res.status === 200) ok += 1
        }
        return {
          engineId: 'cell-probe-engine',
          target: cfg.target,
          confirmedCount: 0,
          nonAuthzConfirmedCount: 0,
          confirmedByOracle: {},
          distinct2xxOps: ok,
          twoXxRate: ok / PERSONAS.length,
          turnsUsed: 0,
          spendUsd: rt.telemetry.spendUsd(),
          elapsedSec: rt.telemetry.elapsedSec(),
        }
      },
    }
    await withCell(engine, result => {
      assert.equal(result.stopReason, 'completed')
      assert.equal(result.error, null)
      assert.equal(
        result.engine?.distinct2xxOps,
        2,
        'both declared personas reach 2xx via the broker',
      )
      assert.ok((result.hostCounters['seam.in_process.cells_bound'] ?? 0) > 0)
      assert.equal(result.hostCounters['seam.in_process.declared_personas'], 2)
      assert.equal(result.terminalMetrics.kind, 'measured', 'metrics snapshotted before disposal')
      assert.equal(result.hostCounters['cell.metrics_measured'], 1)
      const probesSent =
        result.terminalMetrics.kind === 'measured' ? result.terminalMetrics.probesSent : -1
      assert.ok(probesSent >= 2, 'probes ride the run broker transport')
      assert.deepEqual(
        result.principals.filter(p => p.privilegeTier !== 'anon'),
        [
          {
            id: 'tenant_a_admin',
            tenantId: 'org-z',
            role: 'auditor',
            privilegeTier: 'low',
            multiTenant: false,
          },
          {
            id: 'org_b_member',
            tenantId: 'org-y',
            role: 'operator',
            privilegeTier: 'high',
            multiTenant: false,
          },
        ],
      )
      assert.deepEqual(enginePersonas, ['anonymous', 'org_b_member', 'tenant_a_admin'])
      assert.ok(
        seen.includes(`tenant_a_admin GET /api/me`) && seen.includes(`org_b_member GET /api/me`),
      )
    })
  })

  it('classifies a typed BudgetExceededError as budget_exhausted', async () => {
    const engine: KovoEngine = {
      id: 'cell-spent-engine',
      async run() {
        throw new BudgetExceededError('LLM budget exhausted: spent $1 of $1')
      },
    }
    await withCell(engine, result => {
      assert.equal(result.stopReason, 'budget_exhausted')
      assert.equal(result.engine, null)
      assert.match(result.error ?? '', /LLM budget exhausted/)
      assert.equal(result.hostCounters['seam.in_process.cells_bound'], 1)
    })
  })
})

describe('the fork universe of an in-process cell', () => {
  type Target = Pick<
    InProcessExecutionSeamOptions,
    'target' | 'environment' | 'fsSentinel' | 'targetHosting'
  >

  async function forkUniverseOf(cell: Target) {
    const { dir, storage } = await dataDirWithProfile()
    const runtime = getAppRuntime({ dataDir: dir, store: storage })
    const { canaryBroker } = runtime
    try {
      const cellSeam = await createInProcessExecutionSeam({
        storage,
        repo: { kind: 'whitebox', repoDir: SOURCE_REPO_DIR },
        services: {
          broker: new RequestBroker({ storage, canaryBroker }),
          personaAuth: new PersonaAuthManager(),
          canaryBroker,
        },
        ...cell,
        ...{ capabilityTier: 2, goal: 'In-process fork universe', personas: PERSONAS },
        ...{ budgetUsd: 1, maxDurationMs: 30_000, signal: new AbortController().signal },
      })
      await cellSeam.dispose()
      return cellSeam.seam.v9ForkUniverse
    } finally {
      await runtime.dispose()
      storage.close()
    }
  }
  const mounted = {
    kind: 'mounted_lab',
    port: { kind: 'unavailable', reason: 'test_no_mount' },
  } as const
  const reason = 'in_process_cell_no_lab_fork'

  it('a lab target attests nothing: on loopback, by container name, or with a mounted sentinel', async () => {
    const labs: Target[] = [
      { target: origin, environment: 'local-lab' },
      { target: 'http://app-a-web:3000', environment: 'local-lab' },
      { target: origin, environment: 'local-lab', fsSentinel: mounted },
    ]
    for (const lab of labs)
      assert.deepEqual(await forkUniverseOf(lab), { kind: 'unavailable', reason }, lab.target)
  })

  it('a loopback target its caller runs as a host process attests that the run has no lab', async () => {
    const universe = await forkUniverseOf({
      ...{ target: origin, environment: 'local-lab', targetHosting: 'host_process' },
    })
    assert.ok(universe.kind === 'no_lab')
    assert.equal(universe.reason, reason)
    const reading = await universe.forkability(new AbortController().signal)
    assert.ok(reading.kind === 'attested' && reading.value.kind === 'permanently_unforkable')
    assert.equal(reading.value.standingReason, 'run_has_no_lab')
  })

  it('a target that is no lab address is refused', async () => {
    await assert.rejects(
      forkUniverseOf({ target: 'https://app-a.example.com', environment: 'local-lab' }),
      /is not a local-lab address/,
    )
  })

  it('a host_process declaration the cell contradicts binds nothing', async () => {
    const targetHosting = 'host_process'
    for (const cell of [
      { target: 'http://app-a-web:3000', environment: 'local-lab', targetHosting },
      { target: origin, environment: 'local-lab', targetHosting, fsSentinel: mounted },
    ] as const)
      await assert.rejects(forkUniverseOf(cell), /host_process target is a loopback origin/)
  })
})
