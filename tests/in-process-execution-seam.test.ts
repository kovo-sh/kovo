/**
 * `runCell` over the production in-process seam against a loopback HTTP app —
 * `seam.in_process.cells_bound`, declared persona metadata (never handle-classified), the typed stop reason, the
 * canonical `LlmBudgetExceededError`, and the `scripts/run-cell.ts` CLI end to end in a real child process.
 */
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import type { InProcessPersonaConfig } from '../src/server/app/in-process-execution-seam.ts'
import { runCell } from '../src/server/app/run-cell.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import {
  LlmBudgetExceededError as PortLlmBudgetExceededError,
  type KovoEngine,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { LlmBudgetExceededError } from '../src/server/core/ports/llm-errors.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'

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
      repo: { kind: 'blackbox' },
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
          const res = await rt.broker.send(p.id, { method: 'GET', url: `${origin}/api/me` })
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

  it('classifies a canonical LlmBudgetExceededError as budget_exhausted', async () => {
    assert.equal(
      PortLlmBudgetExceededError,
      LlmBudgetExceededError,
      'the port re-exports the canonical class',
    )
    const engine: KovoEngine = {
      id: 'cell-spent-engine',
      async run() {
        throw new LlmBudgetExceededError(1, 1)
      },
    }
    await withCell(engine, result => {
      assert.equal(result.stopReason, 'budget_exhausted')
      assert.equal(result.engine, null)
      assert.match(result.error ?? '', /LLM budget exhausted/)
      assert.equal(result.hostCounters['seam.in_process.cells_bound'], 1)
    })
    const err = new PortLlmBudgetExceededError(2, 1)
    assert.ok(err instanceof LlmBudgetExceededError && err instanceof Error)
    assert.deepEqual([err.spendUsd, err.budgetUsd, err.name], [2, 1, 'LlmBudgetExceededError'])
  })
})

describe('scripts/run-cell.ts (real process)', () => {
  it('runs one cell end to end and prints a typed RunCellResult', async () => {
    const { dir, storage } = await dataDirWithProfile()
    storage.close()
    const cellJson = join(dir, 'cell.json')
    writeFileSync(
      cellJson,
      JSON.stringify({
        target: origin,
        environment: 'local-lab',
        capabilityTier: 2,
        personas: PERSONAS,
      }),
    )
    const child = spawn(
      process.execPath,
      ['scripts/run-cell.ts', '--cell-json', cellJson, '--data-dir', dir, '--duration-sec', '3'],
      { env: { ...process.env, KOVO_DATA_DIR: dir }, stdio: ['ignore', 'pipe', 'pipe'] },
    )
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', (c: Buffer) => (stdout += c.toString()))
    child.stderr.on('data', (c: Buffer) => (stderr += c.toString()))
    const code = await new Promise<number | null>(r => child.on('close', r))
    const result = JSON.parse(stdout) as Record<string, unknown>
    // The production swarm's first LLM turn hits the refused inert profile: a typed engine error, exit 1.
    assert.equal(result.stopReason, 'engine_error', stderr)
    assert.equal(code, 1)
    assert.match(String(result.error), /ECONNREFUSED/)
    assert.equal(result.engineId, 'coding-swarm-coordinator')
    const counters = result.hostCounters as Record<string, number>
    assert.equal(counters['seam.in_process.cells_bound'], 1)
  })
})
