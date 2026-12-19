/**
 * Dual-role reasoning-pool routing of the coding swarm (< 5s, loopback only, no Docker / live LLM):
 *   - `modelRoleOf` binds one immutable model role per session kind (source audit -> reasoning, Root / verify ->
 *     default);
 *   - a worker sends that same role on EVERY turn of its conversation, over an append-only message prefix (no KV
 *     prefix rewrite: the role never enters the messages);
 *   - the seam port forwards `reasoning` as the driver's `role: 'reasoning'`, and a `default` turn carries no role
 *     (byte-identical to the pre-dual-role tactical request);
 *   - the live seam's direct `reasoningPool` binding passes `reasoning` through only when a distinct reasoning pool is bound
 *     (else the role is dropped: the unassisted default is unchanged), and over a real `createV9TurnDriver` every turn
 *     of an admitted reasoning conversation lands on the reasoning pool, never demoted per turn;
 *   - the registered reasoning USD ceiling governs that production path: past it a new reasoning conversation rides
 *     the tactical pool for its whole life and an admitted one is refused (`SwarmTurnRefusedError`), both reported.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import type { Option7TurnRequest } from '../src/server/engine/engine-contracts.ts'
import {
  bindReasoningPoolTurnDriver,
  REASONING_POOL_TRUNCATED_EVENT,
} from '../src/server/engine/live-adapters.ts'
import { createV9TurnDriver } from '../src/server/engine/live-turn-driver.ts'
import { createSeamLlmPort } from '../src/server/engine/coding-swarm/seam-llm-port.ts'
import { SwarmTurnRefusedError } from '../src/server/core/budgets/turn-gate.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { modelRoleOf } from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
  type SwarmLlmPort,
  type SwarmLlmRequest,
  type SwarmLlmResponse,
  type SwarmLlmToolCall,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { testRunHorizon } from './helpers/synth-turn-driver.ts'
import { withEnv } from './helpers/with-env.ts'

const TARGET = 'http://app.test'
const dataDir = mkdtempSync(join(tmpdir(), 'kovo-dual-role-routing-'))
// Loopback plaintext providers are a local-lab model endpoint (the egress gate refuses them otherwise).
const env = withEnv({
  KOVO_DATA_DIR: dataDir,
  KOVO_OFFLINE: undefined,
  KOVO_ALLOW_LOCAL_LAB: '1',
  KOVO_ALLOW_LOCAL_MODEL: '1',
})
after(() => {
  env[Symbol.dispose]()
  rmSync(dataDir, { recursive: true, force: true })
})

const usage = { inputTokens: 10, cachedInputTokens: 0, outputTokens: 2, costUsd: 0 }
const bash = (id: string, command: string): SwarmLlmToolCall => ({
  id,
  type: 'function',
  function: { name: 'bash', arguments: JSON.stringify({ command }) },
})
const reply = (text: string, toolCalls: SwarmLlmToolCall[] = []): SwarmLlmResponse => ({
  text,
  toolCalls,
  finishReason: toolCalls.length > 0 ? 'tool_calls' : 'stop',
  usage,
  model: 'mock',
})

function workerRuntime(): MinimalSwarmRuntime {
  return {
    ...inertScanRuntimePorts(),
    allowedOrigins: [TARGET],
    personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
    kernel: testKernelPort({
      prove: async input => ({ confirmed: false, oracle: input.oracle, reasonCode: 'no_diff' }),
      listOracles: () => ['bola'],
    }),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    surface: { read: () => null },
    repo: null,
    sandbox: {
      execBash: async ({ command }) => ({ exitCode: 0, stdout: `out:${command}`, stderr: '' }),
    },
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: { recordCounter: () => {}, spendUsd: () => 0, elapsedSec: () => 0 },
  }
}

/** Run one child worker of `mode` over a three-turn script; returns every request the port saw. */
async function runChild(mode: 'audit' | 'verify'): Promise<SwarmLlmRequest[]> {
  const seen: SwarmLlmRequest[] = []
  const script = [reply('a', [bash('c0', 'ls a')]), reply('b', [bash('c1', 'ls b')]), reply('done')]
  const llm: SwarmLlmPort = {
    model: 'mock',
    calls: () => seen.length,
    spendUsd: () => 0,
    async complete(req) {
      seen.push({ ...req, messages: req.messages.map(m => ({ ...m })) })
      return script[seen.length - 1] ?? reply('done')
    },
  }
  const root = mkdtempSync(join(dataDir, `worker-${mode}-`))
  const r = await runMinimalCodingWorker({
    role: { kind: 'child', mode, brief: '' } as const,
    rt: workerRuntime(),
    llm,
    board: new SwarmBoard(() => {}),
    ledger: createSwarmRunLedger(),
    workerId: `w-${mode}`,
    area: 'repo:svc',
    target: TARGET,
    sessionId: `s-${mode}`,
    scratchDir: join(root, 'w'),
    signal: new AbortController().signal,
    admitTurn: () => true,
    contextWindow: 64_000,
    toolOutputMaxBytes: 16_384,
    nowMs: () => 0,
  })
  assert.equal(r.stopReason, 'finished')
  return seen
}

describe('modelRoleOf', () => {
  test('binds one immutable role per session kind', () => {
    assert.equal(modelRoleOf('child_audit'), 'reasoning')
    assert.equal(modelRoleOf('child_verify'), 'default')
    assert.equal(modelRoleOf('root'), 'default')
  })
})

describe('worker conversation role binding', () => {
  for (const [mode, want] of [
    ['audit', 'reasoning'],
    ['verify', 'default'],
  ] as const) {
    test(`a ${mode} worker sends ${want} on every turn over an append-only prefix`, async () => {
      const seen = await runChild(mode)
      assert.equal(seen.length, 3)
      assert.deepEqual(
        seen.map(r => r.modelRole),
        [want, want, want],
      )
      assert.deepEqual(
        seen.map(r => r.conversation),
        [0, 1, 2].map(turn => ({ id: `w-${mode}`, turn })),
      )
      // Zero KV prefix invalidation: each request extends the previous one verbatim (role never rewrites history).
      for (let i = 1; i < seen.length; i += 1) {
        const prev = seen[i - 1]!.messages
        assert.deepEqual(seen[i]!.messages.slice(0, prev.length), prev, `turn ${i} prefix`)
        assert.ok(seen[i]!.messages.length > prev.length)
      }
      for (const r of seen) assert.ok(!JSON.stringify(r.messages).includes(`"${want}"`))
    })
  }
})

describe('seam port forwarding', () => {
  test('reasoning -> role reasoning on every turn; default -> no role key', async () => {
    const reqs: Option7TurnRequest[] = []
    const llm = {
      model: 'seam-model',
      contextWindow: 128_000,
      turnDriver: async (req: Option7TurnRequest) => {
        reqs.push(req)
        return [{ tool: 'final_answer', text: 'ok' }] as never
      },
    }
    const port = createSeamLlmPort(llm, [TARGET], () => undefined)
    const ask = { messages: [{ role: 'user', content: 'hi' }] } as const
    for (const turn of [0, 1, 2])
      await port.complete({ ...ask, modelRole: 'reasoning', conversation: { id: 'a', turn } })
    await port.complete({ ...ask, modelRole: 'default', conversation: { id: 'v', turn: 0 } })
    await port.complete(ask)
    assert.deepEqual(
      reqs.slice(0, 3).map(r => r.role),
      ['reasoning', 'reasoning', 'reasoning'],
    )
    for (const r of reqs.slice(3)) assert.equal(Object.hasOwn(r, 'role'), false)
  })
})

describe('live seam reasoning-pool binding', () => {
  const req = (role?: 'reasoning'): Option7TurnRequest => ({
    asset: { assetId: 'coding-swarm' } as never,
    branchId: 'w1',
    turn: 0,
    messages: [],
    toolNames: ['bash'],
    ...(role ? { role } : {}),
  })

  test('a reasoning conversation is served by the reasoning pool on every turn (real driver)', async () => {
    const tactical = await countingProvider()
    const reasoning = await countingProvider()
    try {
      const deps = {
        tactical: profile('tac', tactical.baseUrl),
        reasoning: profile('rsn', reasoning.baseUrl),
      }
      const port = (bound: boolean) => seamPort([deps.tactical], bound ? [deps.reasoning] : [])
      const bound = port(true)
      for (const turn of [0, 1, 2]) await settle(bound, 'reasoning', turn)
      assert.equal(tactical.calls(), 0, 'never demoted to the tactical pool mid-conversation')
      const reasoned = reasoning.calls()
      assert.ok(reasoned >= 3, `reasoning pool served ${reasoned}`)
      await settle(bound, 'default', 0)
      assert.ok(tactical.calls() > 0, 'default conversations stay on the tactical pool')
      assert.equal(reasoning.calls(), reasoned)
      const before = tactical.calls()
      await settle(port(false), 'reasoning', 0)
      assert.ok(tactical.calls() > before, 'no distinct reasoning pool: served as a default turn')
      assert.equal(reasoning.calls(), reasoned)
    } finally {
      await Promise.all([tactical.close(), reasoning.close()])
    }
  })

  test('the reasoning USD ceiling governs production reasoning traffic per conversation (real driver)', async () => {
    const metrics = { costUsd: 0, tokens: 0, terminationReason: 'completed' }
    // Each reasoning-pool request bills $1 while in flight (a $5 run => $1 reasoning ceiling).
    const tactical = await countingProvider()
    const reasoning = await countingProvider(() => (metrics.costUsd += 1))
    try {
      const events: Array<[string, Record<string, unknown>]> = []
      const port = seamPort(
        [profile('tac', tactical.baseUrl)],
        [profile('rsn', reasoning.baseUrl)],
        { metrics, onEvent: (kind, _m, detail) => events.push([kind, detail]) },
      )
      await settle(port, 'reasoning', 0, 'audit-1')
      const reasoned = reasoning.calls()
      assert.ok(
        reasoned >= 1 && metrics.costUsd >= 1,
        'admitted, and its spend reached the ceiling',
      )
      await port
        .complete({
          messages: [{ role: 'user', content: 'turn 1' }],
          modelRole: 'reasoning',
          conversation: { id: 'c-audit-1', turn: 1 },
        })
        .then(
          () => assert.fail('an admitted conversation past the ceiling is refused'),
          err => assert.ok(err instanceof SwarmTurnRefusedError, String(err)),
        )
      const before = tactical.calls()
      for (const turn of [0, 1]) await settle(port, 'reasoning', turn, 'audit-2')
      assert.ok(
        tactical.calls() > before,
        'a conversation denied at admission rides the tactical pool',
      )
      assert.equal(reasoning.calls(), reasoned, 'no reasoning-pool request past the ceiling')
      assert.deepEqual(
        events
          .filter(([k]) => k === REASONING_POOL_TRUNCATED_EVENT)
          .map(([, d]) => [d.conversationId, d.outcome]),
        [
          ['c-audit-1', 'refused_at_ceiling'],
          ['c-audit-2', 'denied_at_admission'],
        ],
      )
    } finally {
      await Promise.all([tactical.close(), reasoning.close()])
    }
  })
})

/** One turn that the provider rejects (400 fails closed): only which pool received it matters here. */
async function settle(
  port: SwarmLlmPort,
  modelRole: 'reasoning' | 'default',
  turn: number,
  id: string = modelRole,
) {
  const messages = [{ role: 'user', content: `turn ${turn}` }] as const
  await port.complete({ messages, modelRole, conversation: { id: `c-${id}`, turn } }).then(
    () => assert.fail('the loopback provider never serves a turn'),
    () => undefined,
  )
}

/** The production binding: `bindReasoningPoolTurnDriver` resolves both pools and governs the driver it builds. */
function seamPort(
  pool: readonly ResolvedModelProfile[],
  reasoningPool: readonly ResolvedModelProfile[],
  opts: {
    metrics?: { costUsd: number; tokens: number; terminationReason: string }
    onEvent?: (kind: string, message: string, detail: Record<string, unknown>) => void
  } = {},
): SwarmLlmPort {
  const metrics = opts.metrics ?? { costUsd: 0, tokens: 0, terminationReason: 'completed' }
  const tacticalPool = pool.map(p => ({ ...p, roleAffinity: 'tactical' as const }))
  const reasoningProfiles = reasoningPool.map(p => ({ ...p, roleAffinity: 'reasoning' as const }))
  const run = {
    id: `run-${randomUUID()}`,
    projectId: 'p',
    budgetUsd: 5,
    candidates: [],
    approved: [],
  }
  const bound = bindReasoningPoolTurnDriver(
    [...tacticalPool, ...reasoningProfiles],
    run,
    metrics,
    opts.onEvent ?? (() => undefined),
    deps =>
      createV9TurnDriver({
        storage: { event: () => undefined, recordLlmSpend: () => undefined } as never,
        signal: new AbortController().signal,
        run: run as never,
        ...deps,
        secrets: [],
        metrics: metrics as never,
        horizon: testRunHorizon(Date.now() + 30_000),
        turnTimeouts: { firstEventTimeoutMs: 1_000, idleTimeoutMs: 1_000, totalTimeoutMs: 2_000 },
        checkRunLimit: () => null,
        assertRunLimit: () => undefined,
      }),
  )
  assert.deepEqual(
    bound.pool.map(p => p.id),
    pool.map(p => p.id),
  )
  const turnDriver = bound.turnDriver
  return createSeamLlmPort(
    { turnDriver, model: 'seam-model', contextWindow: 128_000 },
    [TARGET],
    () => {},
  )
}

/** A loopback provider answering every request 400 (non-retryable), counting the requests it received. */
async function countingProvider(onRequest: () => void = () => undefined): Promise<{
  baseUrl: string
  calls: () => number
  close: () => Promise<void>
}> {
  let calls = 0
  const server: Server = createServer((req, res) => {
    calls += 1
    onRequest()
    req.resume()
    res.writeHead(400, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ error: { message: 'upstream 400' } }))
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const port = (server.address() as AddressInfo).port
  return {
    baseUrl: `http://127.0.0.1:${port}/v1`,
    calls: () => calls,
    close: async () => {
      server.closeAllConnections?.()
      await new Promise<void>(resolve => server.close(() => resolve()))
    },
  }
}

function profile(id: string, endpoint: string): ResolvedModelProfile {
  return {
    id,
    name: id,
    endpoint,
    model: `${id}-model`,
    protocol: 'responses',
    key: `sk-${id}-${randomUUID().replace(/-/g, '')}`,
    enabled: true,
    priority: 1,
    contextWindow: 128_000,
    maxTokens: 2048,
    thinkingLevel: 'off',
    roleAffinity: 'any',
    inputCostPerMtok: 0,
    cachedInputCostPerMtok: 0,
    outputCostPerMtok: 0,
    healthState: 'closed',
    cooldownUntil: null,
    lastError: null,
  }
}
