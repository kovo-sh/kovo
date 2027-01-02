/**
 * Productive burn metering and shared soft-outage survival, on a virtual clock (`$0`, < 5s):
 *   1. `AgentBurnMeter` leaves `$0` provider-outage waits out of the realized burn;
 *   2. a real `SwarmWorkerPool` child sleeps through a soft outage, re-sends the same request and settles `finished`;
 *   3. `stop_worker` (and the run's own stop) wakes a sleeping child at once;
 *   4. an outage past the run deadline retires that child alone (`failed_isolated`, no `failRun`);
 *   5. a hard or fatal provider failure surfaces without any wait;
 *   6. the real engine credits a sub-worker's wait to the Root's burn meter.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { RefusedWriteFrontier } from '../src/server/engine/coding-swarm/refused-write-lead.ts'
import { AgentBurnMeter } from '../src/server/engine/coding-swarm/root-burn-meter.ts'
import { SwarmBoard, UNANCHORED_LEAD } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { SwarmWorkerPool } from '../src/server/engine/coding-swarm/swarm-worker-loop.ts'
import {
  createSwarmRunLedger,
  type MinimalSwarmRuntime,
  type SwarmLlmPort,
  type SwarmLlmRequest,
  type SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { FAILURE_POLICY } from '../src/server/runtime/llm/failure-policy.ts'
import { ProviderFailureError } from '../src/server/runtime/llm/provider-core-errors.ts'
import type { SettledWorkerReport } from '../src/server/engine/coding-swarm/root-worker-events.ts'
import { nextReports } from './helpers/worker-events.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { virtualHostRuntime } from './helpers/virtual-host-runtime.ts'
import { withEnv } from './helpers/with-env.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { endsByTask } from './helpers/ends-by-task.ts'
import { sourceRepoPort } from './helpers/source-repo.ts'

const TARGET = 'http://app.test'
const COOLDOWN_MS = FAILURE_POLICY.cooldown.transient.firstFailureMs
const HOUR_MS = 3_600_000

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

const drop = () => new ProviderFailureError('dropped', { kind: 'stream_drop' })

function counterMap() {
  const counters = new Map<string, number>()
  const count = (n: string, d = 1): void => void counters.set(n, (counters.get(n) ?? 0) + d)
  return { count, c: (n: string) => counters.get(`coding_swarm.${n}`) ?? 0 }
}

function reply(text: string, calls: readonly [string, unknown][] = []): SwarmLlmResponse {
  return {
    text,
    toolCalls: calls.map(([name, args], i) => ({
      id: `${name}-${i}`,
      type: 'function' as const,
      function: { name, arguments: JSON.stringify(args) },
    })),
    finishReason: calls.length > 0 ? 'tool_calls' : 'stop',
    usage: { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 },
    model: 'mock',
  }
}

function runtimeOver(
  llm: SwarmLlmPort,
  clock: ReturnType<typeof virtualHostRuntime>,
  count: (n: string, d?: number) => void,
): MinimalSwarmRuntime {
  return {
    ...inertScanRuntimePorts(),
    hostRuntime: clock,
    allowedOrigins: [TARGET],
    llm,
    personas: [{ id: 'anonymous', authenticated: false, tenant: null, role: null }],
    broker: {
      send: async () => ({ status: 200, headers: { 'x-kovo-exchange-id': 'ex-1' }, body: '{}' }),
      factLogCount: () => 0,
    },
    kernel: testKernelPort({ listOracles: () => ['bola'] }),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: count,
      spendUsd: () => 0,
      mainPartMoney: () => moneyLeft(1, 0),
      elapsedSec: () => clock.monotonicNow() / 1000,
    },
    surface: { read: () => null },
    repo: sourceRepoPort(),
  }
}

describe('AgentBurnMeter: only productive agent-seconds divide the spend', () => {
  /** One Root + `children` for 100 productive seconds at $0.01 per agent-second, stalled for `stallSec` midway. */
  function burnWith(stallSec: number, children: number, stalledAgents: number) {
    const host = { sec: 0, usd: 0 }
    const { count, c } = counterMap()
    const meter = new AgentBurnMeter(
      {
        spendUsd: () => host.usd,
        elapsedSec: () => host.sec,
        activeChildren: () => children,
        counter: (n, d) => count(`coding_swarm.${n}`, d),
      },
      0,
    )
    const work = (sec: number, agents: number): void => {
      host.sec += sec
      host.usd += sec * agents * 0.01
    }
    meter.sample()
    work(50, 1 + children)
    const ends = Array.from({ length: stalledAgents }, () => meter.beginStall())
    work(stallSec, 1 + children - stalledAgents)
    for (const end of ends) {
      end()
      end() // idempotent
    }
    work(50, 1 + children)
    const totals = meter.sample()
    const burn = meter.burn()
    assert.ok(burn.kind === 'measured')
    return { usdPerAgentSec: burn.usdPerAgentSec, totals, c }
  }

  for (const [label, children, stalled] of [
    ['the whole swarm', 2, 3],
    ['one of three agents', 2, 1],
    ['a solo Root', 0, 1],
  ] as const)
    test(`usdPerAgentSec is invariant to a stall of ${label}`, () => {
      for (const stallSec of [0, 30, 600]) {
        const { usdPerAgentSec, totals, c } = burnWith(stallSec, children, stalled)
        assert.ok(Math.abs(usdPerAgentSec - 0.01) < 1e-12, `${stallSec}s stall: ${usdPerAgentSec}`)
        assert.deepEqual(totals, {
          totalElapsedSec: 100 + stallSec,
          creditedStallSec: stallSec * stalled,
          activeTurnAgentSec: 100 * (1 + children) + stallSec * (1 + children - stalled),
        })
        assert.ok(c('burn_meter.productive_samples') > 0)
        assert.equal(c('burn_meter.credited_stall_agent_ms'), stallSec * stalled * 1000)
      }
    })

  test('a window in which every agent waits is no productive sample', () => {
    const host = { sec: 0 }
    const { count, c } = counterMap()
    const meter = new AgentBurnMeter(
      {
        spendUsd: () => 0,
        elapsedSec: () => host.sec,
        activeChildren: () => 0,
        counter: (n, d) => count(`coding_swarm.${n}`, d),
      },
      0,
    )
    const end = meter.beginStall()
    host.sec = 60
    end()
    assert.equal(c('burn_meter.productive_samples'), 0)
    assert.equal(c('burn_meter.credited_stall_agent_ms'), 60_000)
  })
})

/** `children` pool children on a virtual clock; every child's first `failures.length` calls throw them in order. */
function outagePool(failures: readonly unknown[], deadlineInMs: number, children = 1) {
  const clock = virtualHostRuntime()
  const { count, c } = counterMap()
  const seen = new Map<string, SwarmLlmRequest[]>()
  const llm = endsByTask({
    model: 'mock',
    contextWindow: 200_000,
    calls: () => 0,
    spendUsd: () => 0,
    complete: async req => {
      const id = req.conversation?.id.split(':').at(-1) ?? 'none'
      const mine = seen.get(id) ?? []
      seen.set(id, mine)
      mine.push({ ...req, messages: [...req.messages] })
      if (mine.length <= failures.length) throw failures[mine.length - 1]
      return reply('area covered')
    },
  })
  const run = new AbortController()
  const board = new SwarmBoard()
  const failed: unknown[] = []
  const stalls = { begun: 0, ended: 0 }
  const deadline = clock.wallNow() + deadlineInMs
  const scratchRoot = mkdtempSync(join(tmpdir(), 'kovo-ta4-m1-'))
  roots.push(scratchRoot)
  const pool = new SwarmWorkerPool({
    rt: runtimeOver(llm, clock, count),
    llm,
    board,
    refusedWrites: new RefusedWriteFrontier(),
    ledger: createSwarmRunLedger(),
    target: `${TARGET}/`,
    sessionPrefix: 'ta4-m1',
    signal: run.signal,
    admitTurn: () => !run.signal.aborted,
    budgetUsd: 1,
    deadlineMs: () => deadline,
    outage: {
      withinBudget: () => true,
      beginStall: () => {
        stalls.begun += 1
        return () => void (stalls.ended += 1)
      },
    },
    contextWindow: 200_000,
    toolOutputMaxBytes: 64_000,
    scratchRoot,
    counter: (n, d = 1) => count(`coding_swarm.${n}`, d),
    failRun: err => void failed.push(err),
  })
  for (let i = 1; i <= children; i += 1) {
    const workerId = `w${i}`
    board.recordWorkerLifecycle(workerId, { phase: 'spawned', area: `area-${i}` })
    pool.launch({
      workerId,
      area: `area-${i}`,
      brief: 'cover the area',
      lead: UNANCHORED_LEAD,
      duty: 'prover',
      start: { toolCallId: `call_${i}`, lead: null },
      context: { kind: 'fresh' },
    })
  }
  /** Real event-loop turns (no virtual time passes) until `done`. */
  const until = async (done: () => boolean): Promise<void> => {
    while (!done()) await new Promise(r => setImmediate(r))
  }
  const reports = async (): Promise<readonly SettledWorkerReport[]> => {
    await pool.drain()
    const settled = await nextReports(pool, run.signal)
    pool.dispose()
    board.dispose()
    return settled
  }
  return { clock, pool, run, seen, failed, stalls, until, reports, c }
}

describe('a sub-worker sleeps through a soft provider outage', { timeout: 5_000 }, () => {
  test('every child survives two outages in a row and re-sends the same request', async () => {
    const f = outagePool([drop(), drop()], HOUR_MS, 3)
    await f.until(() => f.c('worker.provider_outage.absorbed') === 3)
    await f.clock.advance(COOLDOWN_MS)
    await f.until(() => f.c('worker.provider_outage.absorbed') === 6)
    await f.clock.advance(FAILURE_POLICY.cooldown.transient.baseMs)
    const reports = await f.reports()
    assert.deepEqual(
      reports.map(r => [r.status, r.turns]),
      Array.from({ length: 3 }, () => ['finished', 1]),
      'one served turn: an absorbed outage is none',
    )
    for (const requests of f.seen.values()) {
      assert.equal(requests.length, 3, 'two outages, then the served turn')
      assert.deepEqual(requests[1]?.messages, requests[0]?.messages)
      assert.deepEqual(requests[2]?.messages, requests[0]?.messages)
    }
    assert.equal(f.c('worker.failed'), 0)
    assert.equal(f.c('root.provider_outage.absorbed'), 0, 'counted as the worker, never the Root')
    assert.deepEqual(f.stalls, { begun: 6, ended: 6 })
    assert.deepEqual(f.failed, [])
  })

  for (const [label, status, stop] of [
    ['stop_worker', 'stopped_by_root', f => void f.pool.stop('w1', 'covered elsewhere')],
    ['the run stop', 'aborted', f => f.run.abort(new Error('deadline'))],
  ] as const satisfies readonly [string, string, (f: ReturnType<typeof outagePool>) => void][])
    test(`${label} wakes a sleeping child without any time passing`, async () => {
      const f = outagePool([drop()], HOUR_MS)
      await f.until(() => f.stalls.begun === 1)
      const sleptFrom = f.clock.monotonicNow()
      stop(f)
      const [report] = await f.reports()
      assert.equal(report?.status, status)
      assert.equal(f.clock.monotonicNow(), sleptFrom, 'the virtual clock never moved')
      assert.equal(f.clock.pendingTimers(), 0, 'the cooldown timer is released')
      assert.equal(f.seen.get('w1')?.length, 1, 'never re-sent')
      assert.deepEqual(f.stalls, { begun: 1, ended: 1 })
      assert.deepEqual(f.failed, [])
    })

  test('an outage past the run deadline retires the child alone', async () => {
    const f = outagePool([drop()], COOLDOWN_MS)
    const [report] = await f.reports()
    assert.equal(report?.status, 'failed_isolated')
    assert.equal(f.c('worker.provider_outage.fail_closed'), 1)
    assert.equal(f.c('worker.provider_outage.absorbed'), 0)
    assert.equal(f.c('llm.failure.isolated'), 1)
    assert.equal(f.c('worker.failed_isolated.http_0'), 1)
    assert.deepEqual(f.failed, [], 'never fails the run')
    assert.equal(f.stalls.begun, 0)
  })

  for (const [label, err] of [
    ['hard auth', new ProviderFailureError('HTTP 401', { kind: 'auth', status: 401 })],
    ['fatal 400', new ProviderFailureError('HTTP 400', { kind: 'request_rejected', status: 400 })],
  ] as const)
    test(`a ${label} failure surfaces at once and fails the run`, async () => {
      const f = outagePool([err], HOUR_MS)
      const [report] = await f.reports()
      assert.equal(report?.status, 'failed')
      assert.deepEqual(f.failed, [err])
      assert.equal(f.seen.get('w1')?.length, 1)
      assert.equal(f.stalls.begun, 0)
      assert.equal(f.c('worker.provider_outage.absorbed'), 0)
      assert.equal(f.c('worker.provider_outage.fail_closed'), 0)
    })
})

test('the engine credits a sub-worker wait, and the Root parked on it, to the burn meter and finishes', async () => {
  const clock = virtualHostRuntime()
  const { count, c } = counterMap()
  let childCalls = 0
  let rootCalls = 0
  const llm = endsByTask({
    model: 'mock',
    contextWindow: 200_000,
    calls: () => rootCalls + childCalls,
    spendUsd: () => 0,
    complete: async req => {
      if (req.conversation?.id.endsWith('w1')) {
        childCalls += 1
        if (childCalls === 1) throw drop()
        return reply('area covered')
      }
      rootCalls += 1
      if (rootCalls === 1)
        return reply('', [
          ['spawn_worker', { duty: 'prover', area: 'items', brief: 'cover items' }],
        ])
      if (c('worker.settled') === 0) return reply('Waiting for the worker.')
      return reply('', [['finish_scan', { disposition: 'verified', summary: 'done' }]])
    },
  })
  let settled = false
  const run = withEnv({ KOVO_WORKER_CONCURRENCY: '2' }, () =>
    codingSwarmEngine.run(runtimeOver(llm, clock, count), {
      target: TARGET,
      budgetUsd: 1,
      signal: new AbortController().signal,
      deadlineMs: clock.wallNow() + HOUR_MS,
      concurrencyTopology: { explicitOverride: 2 },
    }),
  ).finally(() => (settled = true))
  while (!settled) {
    await new Promise(r => setImmediate(r))
    if (c('worker.provider_outage.absorbed') === 1) await clock.advance(1_000)
  }
  await run
  assert.equal(c('worker.stop.finished'), 1)
  assert.equal(c('worker.provider_outage.absorbed'), 1)
  // The Root is parked meanwhile: both agents wait at `$0`.
  assert.equal(c('burn_meter.credited_stall_agent_ms'), 2 * COOLDOWN_MS)
  assert.equal(c('burn_meter.productive_samples'), 0, 'time passed only while both waited')
})
