/**
 * Turn fairness + worker progress guards:
 *   (a) the shared turn gate reserves turns synchronously before `complete()` (no `maxTurns` overshoot under
 *       concurrency) and `isRunRefusal` is the one run-refusal classifier;
 *   (b) the minimal worker appends a host-attested progress line (append-only history), emits the explore-before-prove
 *       counters, and survives a throwing sandbox as a structured tool error;
 *   (c) the seam bridge threads the run deadline into the engine config and commits pending transcript turns before
 *       a (possibly hanging) sandbox shutdown.
 */
import {
  noForkBoot,
  noOpenRounds,
  unwiredPremiseQuery,
} from './helpers/kernel-port-test-factory.ts'
import { inertScanRuntimePorts, openProvisioned } from './helpers/inert-scan-runtime-ports.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'

import {
  createTurnGate,
  createTurnProgress,
  isRunRefusal,
  reserveTurn,
  SwarmTurnRefusedError,
} from '../src/server/core/budgets/turn-gate.ts'
import { runSettleGraceMs } from '../src/server/core/budgets/run-safety-budgets-deadline.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { buildCodingSwarmRuntimeFromSeam } from '../src/server/engine/coding-swarm/index.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
  type SwarmLlmPort,
  type SwarmLlmRequest,
  type SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { WorkerSandboxStartupError } from '../src/server/runtime/sandbox/worker-sandbox-startup-error.ts'
import { liveRuntimeAtWall } from './helpers/virtual-host-runtime.ts'
import { hostOnlySession } from './helpers/worker-session-options.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { endsByTask } from './helpers/ends-by-task.ts'
import { createStallCreditedRunTimeHorizon } from '../src/server/engine/coding-swarm/seam-contracts.ts'
import type { WorkerShellBackendPort } from '../src/server/engine/worker-shell-pool.ts'
import { realScanRuntime, realScanSeam } from './helpers/real-scan-seam.ts'
import { sourceRepoPort } from './helpers/source-repo.ts'

const TARGET = 'http://app.localhost'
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
    assert.equal(reserveTurn(st, undefined), true)
  })

  test('isRunRefusal: only the typed seam refusal is graceful; any other error is a failure', () => {
    assert.equal(isRunRefusal(new SwarmTurnRefusedError('refused')), true)
    const renamed = Object.assign(new Error('spent'), { name: 'SwarmTurnRefusedError' })
    assert.equal(isRunRefusal(renamed), false, 'never matched by err.name')
    assert.equal(isRunRefusal(new Error('provider exploded')), false)
    assert.equal(isRunRefusal({ name: 'SwarmTurnRefusedError' }), false, 'non-Error never matches')
  })

  test('progress line: spend/budget, elapsed/deadline, turns and explores since the last prove', () => {
    const c = counterMap()
    const p = createTurnProgress({
      spendUsd: () => 0.5,
      elapsedSec: () => 30,
      budgetUsd: 2,
      deadlineMs: () => 100_000,
      now: () => 10_000,
      counter: c.bump,
    })
    p.noteExplore()
    p.noteExplore()
    assert.equal(
      p.line(4),
      '[host progress] spent $0.50 of budget $2.00 · elapsed 30s/120s · turns 4 · explores_since_prove 2',
    )
    p.noteProve(4)
    p.noteExplore()
    p.noteProve(6)
    assert.equal(c.m.get('explore_since_prove'), 3)
    assert.equal(c.m.get('turns_to_first_prove_sum'), 4, 'emitted once, at the first prove')
    assert.equal(c.m.get('turns_to_first_prove_workers'), 1)
    assert.equal(c.m.get('turns_to_first_prove_at.4'), 1, 'per-worker histogram bucket')
    assert.equal(c.m.get('turns_to_first_prove'), undefined, 'no ambiguous additive name')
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

function workerRuntime(
  llm: SwarmLlmPort,
  sandboxFailure: Error = new Error('container went away'),
) {
  const c = counterMap()
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    hostRuntime: liveRuntimeAtWall(() => 940_000),
    allowedOrigins: [TARGET],
    llm,
    personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
    kernel: {
      drainProofs: noOpenRounds,
      observedForkBootMs: noForkBoot,
      queryRbacPremise: unwiredPremiseQuery,
      postSourceLead: () => {}, // no durable run board in this harness
      listOracles: () => ['bola'],
      runExploreScript: async () => ({
        ok: true,
        exitCode: 0,
        consoleLines: [],
        notes: [],
        exchanges: [],
        browserExchanges: 0,
      }),
      runProofScript: async input => ({
        confirmed: false,
        oracle: input.oracle,
        round: 1,
        reasonCode: 'no_diff',
      }),
    },
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    surface: { read: () => null },
    repo: sourceRepoPort(),
    sandbox: {
      execBash: async () => {
        throw sandboxFailure
      },
    },
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: c.bump,
      spendUsd: () => 0.25,
      mainPartMoney: () => moneyLeft(5, 0.25),
      elapsedSec: () => 12,
    },
  }
  return { rt, counters: c.m }
}

describe('minimal worker progress + sandbox resilience', () => {
  test('appends one host progress line per turn, keeps history append-only, survives sandbox errors', async () => {
    const seen: SwarmLlmRequest['messages'][] = []
    const script = [
      reply('explore', [bash('c1', 'kovo-run', "await kovo.user('alice').fetch('/x')")]),
      reply('shell', [bash('c2', 'ls /repos')]),
      reply('prove', [bash('c3', 'kovo-run --prove bola --from r1')]),
      reply('done'),
    ]
    const llm = endsByTask({
      model: 'mock',
      calls: () => seen.length,
      spendUsd: () => 0,
      async complete(req) {
        seen.push(req.messages.map(m => ({ ...m })))
        return script[seen.length - 1] ?? reply('done')
      },
    })
    const { rt, counters } = workerRuntime(llm)
    const r = await runMinimalCodingWorker({
      role: { kind: 'subworker', duty: 'prover', brief: '' } as const,
      rt,
      llm,
      board: new SwarmBoard(),
      ledger: createSwarmRunLedger(),
      workerId: 'w1',
      area: 'repo:svc',
      target: TARGET,
      sessionId: 's-w1',
      ...hostOnlySession(join(fresh('progress-fairness-'), 'w1')),
      signal: new AbortController().signal,
      admitTurn: () => true,
      contextWindow: 64_000,
      toolOutputMaxBytes: 16_384,
      runway: { kind: 'bounded', budgetUsd: 5, deadlineMs: () => 1_000_000 },
    })
    assert.equal(r.stopReason, 'finished')
    // Turn 4 is the child's end_task: accepted on its first call.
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
      '[host progress] spent $0.25 of budget $5.00 · elapsed 12s/72s · turns 1 · explores_since_prove 1',
    )
    assert.equal(
      progress[2]!.content,
      '[host progress] spent $0.25 of budget $5.00 · elapsed 12s/72s · turns 3 · explores_since_prove 0',
    )
    const sandboxResult = seen[2]!.find(m => m.role === 'tool' && m.tool_call_id === 'c2')
    assert.match(sandboxResult!.content!, /^exit=1\nbash: sandbox error: .*container went away/)
    assert.equal(counters.get('coding_swarm_minimal.tool.sandbox_error'), 1)
    assert.equal(counters.get('coding_swarm_minimal.explore_since_prove'), 1)
    assert.equal(counters.get('coding_swarm_minimal.turns_to_first_prove_sum'), 3)
    assert.equal(counters.get('coding_swarm_minimal.turns_to_first_prove_at.3'), 1)
  })
})

describe('worker sandbox that never starts', () => {
  test('a WorkerSandboxStartupError ends the lane on the first shell call instead of a per-command tool error', async () => {
    let calls = 0
    const llm = endsByTask({
      model: 'mock',
      calls: () => calls,
      spendUsd: () => 0,
      async complete() {
        calls += 1
        return calls === 1 ? reply('shell', [bash('c1', 'ls /repos')]) : reply('done')
      },
    })
    const refusal = new WorkerSandboxStartupError('ROOTLESS_DOCKER_MOUNT_IDENTITY', 'no mapping')
    const { rt, counters } = workerRuntime(llm, refusal)
    await assert.rejects(
      runMinimalCodingWorker({
        role: { kind: 'subworker', duty: 'prover', brief: '' } as const,
        rt,
        llm,
        board: new SwarmBoard(),
        ledger: createSwarmRunLedger(),
        workerId: 'w1',
        area: 'repo:svc',
        target: TARGET,
        sessionId: 's-w1',
        ...hostOnlySession(join(fresh('sandbox-startup-'), 'w1')),
        signal: new AbortController().signal,
        admitTurn: () => true,
        contextWindow: 64_000,
        toolOutputMaxBytes: 16_384,
        runway: { kind: 'bounded', budgetUsd: 5, deadlineMs: () => 1_000_000 },
      }),
      refusal,
    )
    assert.equal(calls, 1, 'no second LLM turn on a dead sandbox')
    assert.equal(counters.get('coding_swarm_minimal.tool.sandbox_unavailable'), 1)
    assert.equal(counters.get('coding_swarm_minimal.tool.sandbox_error'), undefined)
  })
})

// ---- seam bridge ------------------------------------------------------------------------------------------------

/** The live seam of a run that ends at `deadlineMs`; `turns` receives what it is told of each committed turn. */
function bridgeSeam(
  t: TestContext,
  containers: WorkerShellBackendPort,
  deadlineMs: number,
  turns: number[],
) {
  const { seam, run } = realScanSeam(t, {
    ...{ origins: [TARGET], containers },
    personas: [{ handle: 'alice', authKind: 'bearer', secret: 'tokenOfAlice42' }],
  })
  const horizon = createStallCreditedRunTimeHorizon({
    ...{ baseDeadlineMs: deadlineMs, maxDurationMs: 60_000, runtime: seam.hostRuntime },
    signal: new AbortController().signal,
  })
  const onTurn: typeof seam.onTurn = record => {
    turns.push(record.turnsExecuted)
    seam.onTurn?.(record)
  }
  return { seam: { ...seam, horizon, onTurn }, run }
}

describe('seam bridge deadline + shutdown order', () => {
  test('threads deadlineMs and commits pending turns before a hanging sandbox shutdown', async t => {
    let closing = false
    // Only shutdown hangs (a container that never stops within the SIGTERM deadline); live commands release.
    const hang = () => (closing ? new Promise<never>(() => {}) : Promise.resolve())
    const containers: WorkerShellBackendPort = {
      openSession: async () => ({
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
      }),
    }
    const turns: number[] = []
    const { seam, run } = bridgeSeam(t, containers, 1_700_000_000_000, turns)
    const bridge = buildCodingSwarmRuntimeFromSeam(seam, run)
    assert.equal(bridge.config.deadlineMs, 1_700_000_000_000)
    const ws = await openProvisioned(bridge.runtime, 'w1', new AbortController().signal)
    await ws.sandbox.execBash({ command: 'true' }) // the worker's workspace lease is held until shutdown
    await bridge.runtime.transcript.recordTurn({
      sessionId: 'w1',
      turnIndex: 0,
      role: 'assistant',
      content: 'pending',
    })
    assert.deepEqual(turns, [], 'the turn is still pending')
    closing = true
    void bridge.close()
    const durable = () => bridge.snapshot().durableTranscriptTurns
    for (let i = 0; i < 200 && durable() === 0; i += 1) await new Promise(r => setTimeout(r, 5))
    assert.deepEqual(turns, [1], 'the pending turn committed although sandbox shutdown hangs')
    assert.equal(durable(), 1, 'and reached the durable transcript')
  })
})

describe('the shell reads the run deadline live', () => {
  test('a relayed kovo-run after a credited outage gets the time the run still has', async t => {
    const base = 1_700_000_000_000
    let wall = base - 600_000
    const timeouts: (number | undefined)[] = []
    const containers: WorkerShellBackendPort = {
      openSession: async () => ({
        close: async () => {},
        shellExec: async req => {
          if (req.command.includes('kovo-run')) timeouts.push(req.timeoutMs)
          return {
            ...{ exitCode: 0, signal: null, timedOut: false, durationMs: 1 },
            ...{ stdout: 'ok', stderr: '', totalBytes: 2, truncated: false },
          }
        },
      }),
    }
    const { runtime, atEnd } = realScanRuntime(t, { origins: [TARGET], containers })
    const rt = { ...runtime, hostRuntime: liveRuntimeAtWall(() => wall) }
    const signal = new AbortController().signal
    const horizon = createStallCreditedRunTimeHorizon({
      ...{ baseDeadlineMs: base, maxDurationMs: 600_000, runtime: rt.hostRuntime, signal },
    })
    const workspace = await openProvisioned(rt, 'w1', signal)
    atEnd(() => workspace.release())
    let calls = 0
    const llm = endsByTask({
      model: 'mock',
      calls: () => calls,
      spendUsd: () => 0,
      async complete() {
        calls += 1
        if (calls > 1) return reply('done')
        // The provider was down for the last 50 s and the run was given them back.
        wall = base + 20_000
        const outage = { failureKind: 'stall_timeout', status: null } as const
        horizon.creditStall({ ...outage, startedAtMs: wall - 50_000, endedAtMs: wall })
        return reply('', [bash('c1', 'kovo-run -e "console.log(1)" | head -n 5')])
      },
    })
    await runMinimalCodingWorker({
      role: { kind: 'subworker', duty: 'prover', brief: '' } as const,
      rt,
      llm,
      board: new SwarmBoard(),
      ledger: createSwarmRunLedger(),
      workerId: 'w1',
      area: 'repo:svc',
      target: TARGET,
      sessionId: 's-w1',
      scratchDir: workspace.scratchDir,
      executionPlane: { kind: 'workspace', workspace },
      signal,
      admitTurn: () => true,
      contextWindow: 64_000,
      toolOutputMaxBytes: 16_384,
      runway: { kind: 'bounded', budgetUsd: 5, deadlineMs: () => horizon.deadlineMs },
    })
    // 30 s to the moved deadline, and the grace a proof round may still settle in.
    assert.deepEqual(timeouts, [30_000 + runSettleGraceMs(650_000)])
  })
})
