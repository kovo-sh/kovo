/**
 * Cross-engine turn fairness + worker progress guards:
 *   (a) the shared turn gate reserves turns synchronously before `complete()` (no `maxTurns` overshoot under
 *       concurrency) and `isRunRefusal` is the one run-refusal classifier;
 *   (b) `high-coord` and `accelerated` treat a seam `SwarmTurnRefusedError` as a graceful stop, never `worker_failed`;
 *   (c) the minimal worker appends a host-attested progress line (append-only history), emits the explore-before-prove
 *       counters, and survives a throwing sandbox as a structured tool error;
 *   (d) the seam bridge threads the run deadline into the engine config and commits pending transcript turns before
 *       a (possibly hanging) sandbox shutdown.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import {
  createTurnGate,
  createTurnProgress,
  isRunRefusal,
  releaseTurn,
  reserveTurn,
  SwarmTurnRefusedError,
} from '../src/server/core/budgets/turn-gate.ts'
import type {
  KovoScanRuntime,
  RuntimeSurfaceSnapshot,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { MinimalSwarmBoard } from '../src/server/engine/coding-swarm/board.ts'
import { buildCodingSwarmRuntimeFromSeam } from '../src/server/engine/coding-swarm/index.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
  type SwarmLlmPort,
  type SwarmLlmRequest,
  type SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import '../src/server/experiments/coding-swarm-accelerated/index.ts'
import {
  callLlm,
  type SwarmContext,
} from '../src/server/experiments/coding-swarm-high-coord/escalation-swarm.ts'
import { resolveExperimentEngine } from '../src/server/experiments/registry.ts'

const TARGET = 'http://app.test'
const dirs: string[] = []
const fresh = (prefix: string): string => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(d)
  return d
}
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

const usage = { inputTokens: 10, cachedInputTokens: 0, outputTokens: 2, costUsd: 0 }
const counterMap = () => {
  const m = new Map<string, number>()
  return { m, bump: (n: string, d = 1) => void m.set(n, (m.get(n) ?? 0) + d) }
}

describe('shared turn gate', () => {
  test('reserves synchronously: concurrent workers never overshoot maxTurns', async () => {
    let refusals = 0
    const admit = createTurnGate({
      maxTurns: 3,
      withinBudget: () => true,
      onTurnBudget: () => void (refusals += 1),
    })
    let served = 0
    // Every worker checks admission, then awaits its (slow) completion: the reservation precedes the await.
    await Promise.all(
      Array.from({ length: 10 }, async () => {
        if (!admit()) return
        await new Promise(r => setTimeout(r, 2))
        served += 1
      }),
    )
    assert.equal(served, 3)
    assert.equal(refusals, 7)
  })

  test('the operator budget refuses without reserving; reserve/release keep an exact count', () => {
    let budget = false
    const admit = createTurnGate({
      maxTurns: 1,
      withinBudget: () => budget,
      onTurnBudget: () => assert.fail('budget refusal is not a turn-budget refusal'),
    })
    assert.equal(admit(), false)
    budget = true
    assert.equal(admit(), true, 'the earlier budget refusal reserved nothing')
    const st = { turns: 0 }
    assert.equal(reserveTurn(st, 1), true)
    assert.equal(reserveTurn(st, 1), false)
    releaseTurn(st)
    assert.equal(st.turns, 0)
    assert.equal(reserveTurn(st, undefined), true)
  })

  test('isRunRefusal: seam + hosted refusals are graceful; any other error is a failure', () => {
    assert.equal(isRunRefusal(new SwarmTurnRefusedError('refused')), true)
    const hosted = Object.assign(new Error('spent'), { name: 'LlmBudgetExceededError' })
    assert.equal(isRunRefusal(hosted), true)
    assert.equal(isRunRefusal(new Error('provider exploded')), false)
    assert.equal(isRunRefusal({ name: 'SwarmTurnRefusedError' }), false, 'non-Error never matches')
  })

  test('progress line: spend/budget, elapsed/deadline, turns and explores since the last prove', () => {
    const c = counterMap()
    const p = createTurnProgress({
      spendUsd: () => 0.5,
      elapsedSec: () => 30,
      budgetUsd: 2,
      deadlineMs: 100_000,
      now: () => 10_000,
      counter: c.bump,
    })
    p.noteExplore()
    p.noteExplore()
    assert.equal(
      p.line(4),
      '[host progress] spend $0.50/$2.00 · elapsed 30s/120s · turns 4 · explores_since_prove 2',
    )
    p.noteProve(4)
    p.noteExplore()
    p.noteProve(6)
    assert.equal(c.m.get('explore_since_prove'), 3)
    assert.equal(c.m.get('turns_to_first_prove'), 4, 'emitted once, at the first prove')
    const open = createTurnProgress({
      spendUsd: () => 0,
      elapsedSec: () => 1,
      budgetUsd: Number.POSITIVE_INFINITY,
      now: () => 0,
      counter: () => {},
    })
    assert.match(open.line(1), /spend \$0\.00\/unbounded · elapsed 1s\/none/)
  })
})

// ---- minimal worker ---------------------------------------------------------------------------------------------

const bash = (id: string, command: string, stdin?: string) => ({
  id,
  type: 'function' as const,
  function: { name: 'bash', arguments: JSON.stringify({ command, ...(stdin ? { stdin } : {}) }) },
})
const reply = (text: string, toolCalls: SwarmLlmResponse['toolCalls'] = []): SwarmLlmResponse => ({
  text,
  toolCalls,
  finishReason: toolCalls.length > 0 ? 'tool_calls' : 'stop',
  usage,
  model: 'mock',
})

function workerRuntime(llm: SwarmLlmPort) {
  const c = counterMap()
  const rt: MinimalSwarmRuntime = {
    allowedOrigins: [TARGET],
    llm,
    personas: [{ id: 'alice', authenticated: true }],
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
    kernel: {
      prove: async input => ({ confirmed: false, oracle: input.oracle, reasonCode: 'no_diff' }),
      listOracles: () => ['bola'],
      runExploreScript: async () => ({
        ok: true,
        exitCode: 0,
        consoleLines: [],
        notes: [],
        exchanges: [],
      }),
      runProofScript: async input => ({
        confirmed: false,
        oracle: input.oracle,
        round: 1,
        reasonCode: 'no_diff',
      }),
    },
    vault: { listTemplates: () => [], roleDenialCount: () => 0 },
    browser: { navigate: async () => ({ status: 200 }) },
    surface: { read: () => null },
    repo: null,
    sandbox: {
      execBash: async () => {
        throw new Error('container went away')
      },
    },
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: { recordCounter: c.bump, spendUsd: () => 0.25, elapsedSec: () => 12 },
  }
  return { rt, counters: c.m }
}

describe('minimal worker progress + sandbox resilience', () => {
  test('appends one host progress line per turn, keeps history append-only, survives sandbox errors', async () => {
    const seen: SwarmLlmRequest['messages'][] = []
    const script = [
      reply('explore', [bash('c1', 'kovo-run', "await kovo.get('alice', '/x')")]),
      reply('shell', [bash('c2', 'ls /repos')]),
      reply('prove', [bash('c3', 'kovo-run --prove bola --from r1')]),
      reply('done'),
    ]
    const llm: SwarmLlmPort = {
      model: 'mock',
      calls: () => seen.length,
      spendUsd: () => 0,
      async complete(req) {
        seen.push(req.messages.map(m => ({ ...m })))
        return script[seen.length - 1] ?? reply('done')
      },
    }
    const { rt, counters } = workerRuntime(llm)
    const r = await runMinimalCodingWorker({
      rt,
      llm,
      board: new MinimalSwarmBoard(() => {}),
      ledger: createSwarmRunLedger(),
      workerId: 'w1',
      area: 'repo:svc',
      target: TARGET,
      sessionId: 's-w1',
      scratchDir: join(fresh('progress-fairness-'), 'w1'),
      signal: new AbortController().signal,
      admitTurn: () => true,
      contextWindow: 64_000,
      toolOutputMaxBytes: 16_384,
      budgetUsd: 5,
      deadlineMs: 1_000_000,
      nowMs: () => 940_000,
    })
    assert.equal(r.stopReason, 'finished')
    assert.equal(r.turns, 4)
    // Append-only: every request extends the previous one byte-for-byte (no rewrite, no compaction).
    for (let i = 1; i < seen.length; i += 1) {
      const prev = JSON.stringify(seen[i - 1])
      assert.equal(JSON.stringify(seen[i]!.slice(0, seen[i - 1]!.length)), prev, `turn ${i}`)
    }
    assert.equal(seen[0]!.at(-1)!.role, 'user', 'the opening brief carries no progress line')
    const progress = seen.slice(1).map(m => m.at(-1)!)
    assert.ok(progress.every(m => m.role === 'user' && m.content!.startsWith('[host progress]')))
    assert.equal(
      progress[0]!.content,
      '[host progress] spend $0.25/$5.00 · elapsed 12s/72s · turns 1 · explores_since_prove 1',
    )
    assert.match(progress[2]!.content!, /turns 3 · explores_since_prove 0$/)
    const sandboxResult = seen[2]!.find(m => m.role === 'tool' && m.tool_call_id === 'c2')
    assert.match(sandboxResult!.content!, /^exit=1\nbash: sandbox error: .*container went away/)
    assert.equal(counters.get('coding_swarm_minimal.tool.sandbox_error'), 1)
    assert.equal(counters.get('coding_swarm_minimal.explore_since_prove'), 1)
    assert.equal(counters.get('coding_swarm_minimal.turns_to_first_prove'), 3)
  })
})

// ---- high-coord -------------------------------------------------------------------------------------------------

function highCoordContext(complete: () => Promise<unknown>, maxTurns?: number) {
  const c = counterMap()
  const ctx = {
    rt: {
      llm: { complete },
      telemetry: { recordCounter: c.bump, spendUsd: () => 0, elapsedSec: () => 1 },
    },
    budgetUsd: 5,
    ...(maxTurns !== undefined ? { maxTurns } : {}),
    turns: 0,
    budgetExhausted: false,
    recorded: new Map<string, number>(),
  } as unknown as SwarmContext
  return { ctx, counters: c.m }
}

describe('high-coord turn fairness', () => {
  test('concurrent escalation workers reserve before complete() and never exceed maxTurns', async () => {
    const { ctx } = highCoordContext(async () => {
      await new Promise(r => setTimeout(r, 2))
      return reply('ok')
    }, 2)
    const out = await Promise.all(
      Array.from({ length: 5 }, (_, i) => callLlm(ctx, [], [], 'high', `s${i}`)),
    )
    assert.equal(out.filter(r => r !== null).length, 2)
    assert.equal(ctx.turns, 2)
  })

  test('a seam SwarmTurnRefusedError is a graceful budget stop with the reservation released', async () => {
    const { ctx, counters } = highCoordContext(async () => {
      throw new SwarmTurnRefusedError('the run refused another LLM turn')
    })
    assert.equal(await callLlm(ctx, [], [], 'medium', 's0'), null)
    assert.equal(ctx.budgetExhausted, true)
    assert.equal(ctx.turns, 0, 'an unserved turn is not a used turn')
    assert.equal(counters.get('coding_swarm_high_coord.stop.budget'), 1)
  })
})

// ---- accelerated ------------------------------------------------------------------------------------------------

const SNAPSHOT: RuntimeSurfaceSnapshot = {
  templates: [
    { method: 'GET', pathTemplate: '/api/a/:id', sources: ['captured'], personas2xx: [] },
    { method: 'POST', pathTemplate: '/api/b', sources: ['captured'], personas2xx: [] },
  ],
  roleDenials: [],
  testRoutes: [],
  miningCoverage: null,
  priorityHints: { focus: [], variantLeads: [] },
}

describe('accelerated turn refusal', () => {
  test('a seam SwarmTurnRefusedError stops area workers gracefully (never worker_failed)', async () => {
    const c = counterMap()
    let refused = 0
    const rt = {
      allowedOrigins: [TARGET],
      personas: [{ id: 'alice', tenant: 't-a', role: 'member', authenticated: true }],
      llm: {
        model: 'mock',
        async complete() {
          refused += 1
          throw new SwarmTurnRefusedError('the run refused another LLM turn')
        },
      },
      broker: {
        send: async () => ({ status: 404, headers: {}, body: '{}' }),
        factLogCount: () => 0,
      },
      kernel: {
        listOracles: () => ['bola'],
        prove: async (input: { oracle: string }) => ({ confirmed: false, oracle: input.oracle }),
      },
      vault: { listTemplates: () => [], roleDenialCount: () => 0 },
      browser: { navigate: async () => ({ status: 200 }) },
      surface: { read: () => SNAPSHOT },
      repo: null,
      transcript: { recordTurn: () => {}, flush: async () => {} },
      telemetry: { recordCounter: c.bump, spendUsd: () => 0, elapsedSec: () => 1 },
    } as unknown as KovoScanRuntime
    const engine = resolveExperimentEngine('coding-swarm-accelerated').engine
    const res = await engine.run(rt, { target: TARGET, budgetUsd: 5 })
    assert.ok(refused >= 1, 'workers reached the refusing port')
    assert.equal(res.turnsUsed, 0)
    assert.equal(c.m.get('coding_swarm_accelerated.stop.worker_failed'), undefined)
    assert.ok((c.m.get('coding_swarm_accelerated.worker.stop.budget') ?? 0) >= 1)
  })
})

// ---- seam bridge ------------------------------------------------------------------------------------------------

function bridgeSeam(pool: unknown, turns: number[]) {
  const seam = {
    storage: {
      event: () => undefined,
      listEndpoints: () => [],
      run: (id: string) => ({ id, budgetUsd: 5, spentUsd: 0 }),
    },
    v9Transport: async () => ({ status: 200, exchangeId: 'ex-1', headers: {}, bodyText: '{}' }),
    allowedOrigins: [TARGET],
    hostRolePremises: [],
    principals: [],
    deadlineMs: 1_700_000_000_000,
    swarmRuntime: {
      factLog: { size: 0 },
      personas: new Map([['alice', {}]]),
      verifyFinding: async () => ({ verified: false, failureCode: 'x', rejectedBy: 'k' }),
      hostBreaker: { check: () => ({ quarantined: false }) },
      sandboxReplPool: pool,
    },
    transcript: { directory: fresh('bridge-close-'), sessionId: 'close-1' },
    onTurn: (record: { turnsExecuted: number }) => void turns.push(record.turnsExecuted),
  }
  return seam as unknown as V9Option7ExecutionSeam
}

describe('seam bridge deadline + shutdown order', () => {
  test('threads deadlineMs and commits pending turns before a hanging sandbox shutdown', async () => {
    let closing = false
    // Only shutdown hangs (a container that never stops within the SIGTERM deadline); live commands release.
    const hang = () => (closing ? new Promise<never>(() => {}) : Promise.resolve())
    const pool = {
      acquire: async () => ({
        server: {},
        session: {
          close: hang,
          shellExec: async () => ({
            exitCode: 0,
            signal: null,
            timedOut: false,
            durationMs: 1,
            stdout: 'ok',
            stderr: '',
            totalBytes: 2,
            truncated: false,
          }),
        },
        release: hang,
      }),
    }
    const turns: number[] = []
    const bridge = buildCodingSwarmRuntimeFromSeam(bridgeSeam(pool, turns), { id: 'run-close' })
    assert.equal(bridge.config.deadlineMs, 1_700_000_000_000)
    const ws = await bridge.runtime.openWorkspace!('w1', new AbortController().signal)
    await ws.sandbox.execBash({ command: 'true' }) // the worker's workspace lease is held until shutdown
    const t = bridge.runtime.transcript
    await t.recordTurn({ sessionId: 'w1', turnIndex: 0, role: 'assistant', content: 'pending' })
    assert.deepEqual(turns, [], 'the turn is still pending')
    closing = true
    void bridge.close()
    const durable = () => bridge.snapshot().durableTranscriptTurns
    for (let i = 0; i < 200 && durable() === 0; i += 1) await new Promise(r => setTimeout(r, 5))
    assert.deepEqual(turns, [1], 'the pending turn committed although sandbox shutdown hangs')
    assert.equal(durable(), 1, 'and reached the durable transcript')
  })
})
