/**
 * Production-spine benchmark parity of `runCell` (the ONE in-process cell the arena / experiment-smoke runners cut over
 * to): a loopback app reached through the real `RequestBroker` with a vault persona, the live LLM binding served by the
 * production `providerPool` failing over from an exhausted (HTTP 402) profile to a healthy one, and the run's terminal
 * engine report — measured role cost, broker refusals and the durable SQLite transcript — surfaced on the typed result.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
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
  type RunCellOptions,
  type RunCellResult,
} from '../src/server/app/run-cell.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { KovoEngine } from '../src/server/core/ports/kovo-scan-runtime.ts'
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

/** One cell over its own Store (exhausted profile ranked first) and app services, released before returning. */
async function cell(llm: RunCellOptions['llm'], fail: boolean): Promise<RunCellResult> {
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
      engine: spineEngine(fail),
      target: origin,
      environment: 'local-lab',
      capabilityTier: 2,
      goal: 'Production spine benchmark parity cell',
      personas: [PERSONA],
      budgetUsd: 1,
      maxDurationMs: 30_000,
      signal: new AbortController().signal,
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
    assert.equal(result.tokenTelemetry.runId, result.runId)
    assert.ok(result.tokenTelemetry.providerCalls >= 1)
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
