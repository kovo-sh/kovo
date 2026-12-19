/**
 * Reflex #19 flush of the provider stall-timeout failover -> `root_failed` class (live trigger: Azure `stall_timeout`
 * failovers into a 120s cooldown while the OpenRouter backup answered an untyped `Response incomplete: content_filter`
 * / 400 / smaller-window overflow). $0, loopback only:
 *
 *   T1  primary `ttfb_stall` -> backup untyped `other` (`http_400_reasoning` / `content_filter`) surfaces the typed
 *       recoverable `stall` (`PoolExhaustedProviderError`), never a bare `Error` the Root dies on;
 *   T2  primary stall -> backup `http_400_context_overflow` surfaces `stall` (no Law-1 history reset), while a pool
 *       where EVERY profile overflowed still surfaces `context_overflow`;
 *   T3  the throw carries the shortest circuit cooldown remaining across the pool;
 *   P7  a retryable 2xx `stream_drop` (the stream failed after the status line) is an isolatable transport outage;
 *   T4  outage storm stall -> stall -> 5xx -> served: three absorptions, each waiting exactly the error's recovery,
 *       every re-send byte-identical (KV prefix kept);
 *   T5  after the storm nothing was injected into the Root session and its first `finish_scan` is accepted;
 *   T6  the USD budget spent mid-outage stops the Root honestly as `budget`, never `root_failed`;
 *   T7  an outage outlasting the deadline drains the child still proving: its finding is kept (`engine_failure`),
 *       while zero progress settles `provider_outage_no_progress`;
 *   T8  the real engine over Synth-LLM: profile-1 stall + backup content_filter absorbed at the circuit recovery, a
 *       5s target restart, findings persisted in a real `Store` -> zero `root_failed`, zero `origin_liveness_lost`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, afterEach, describe, it, mock, type TestContext } from 'node:test'
import { createSynthLlmServer, type SynthLlmServer } from '../scripts/lib/synth-llm/server.ts'
import type { FaultPlan, SynthRequestView } from '../scripts/lib/synth-llm/types.ts'
import type { BrokerLoadEvent } from '../src/server/boundary/transport/broker-types.ts'
import { brokerLoadEventFeed } from '../src/server/boundary/transport/run-keyed-feed.ts'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { SwarmRunFailedError } from '../src/server/engine/coding-swarm/run-failure-settlement.ts'
import { isContextLengthRejection } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import {
  COORDINATOR_BOARD_ID,
  isolatableOutageStatus,
} from '../src/server/engine/coding-swarm/swarm-worker-loop.ts'
import type {
  SwarmLlmPort,
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import {
  PoolExhaustedProviderError,
  type PoolRecovery,
} from '../src/server/engine/live-turn-exhaustion.ts'
import { runProviderCircuit } from '../src/server/engine/run-provider-circuit.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { ProviderFailureError } from '../src/server/runtime/llm/provider-core-errors.ts'
import { classifyProviderFailure } from '../src/server/runtime/llm/provider.ts'
import { Store } from '../src/server/store.ts'
import type { ConfirmedOutcome } from '../src/server/verify/finding-sink.ts'
import {
  bashReply,
  chaosRunId,
  chaosRuntime,
  finishReply,
  proveReply,
  seamLlm,
  synthPool,
  type RootBrain,
} from './helpers/engine-chaos-harness.ts'
import { createRecordingFindingSink } from './helpers/finding-sink-fake.ts'
import { withEnv } from './helpers/with-env.ts'
import { SINGLE_STRIKE_TRIP } from './helpers/single-strike-run-circuit.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const dataDir = mkdtempSync(join(tmpdir(), 'kovo-root-resilience-'))
const env = withEnv({
  KOVO_DATA_DIR: dataDir,
  KOVO_OFFLINE: undefined,
  KOVO_ALLOW_LOCAL_LAB: '1',
  KOVO_ALLOW_LOCAL_MODEL: '1',
  KOVO_PROVIDER_NO_TOKEN_MS: '300',
  KOVO_WORKER_CONCURRENCY: undefined,
})
after(() => {
  env[Symbol.dispose]()
  rmSync(dataDir, { recursive: true, force: true })
})
afterEach(() => mock.timers.reset())

const TARGET = 'http://127.0.0.1:9'
/** Bounded provider windows: a `ttfb_stall` trips the 300ms first-event window. */
const FAST_TURNS = { firstEventTimeoutMs: 300, idleTimeoutMs: 1_000, totalTimeoutMs: 5_000 }
const STALL: FaultPlan = { http: { kind: 'ttfb_stall', ms: 2_000 } }

async function synthServer(t: TestContext): Promise<SynthLlmServer> {
  const server = await createSynthLlmServer()
  t.after(() => server.close())
  return server
}

const settle = (p: Promise<unknown>): Promise<unknown> =>
  p.then(
    () => null,
    (e: unknown) => e,
  )

const BASH_TOOL = {
  type: 'function' as const,
  function: { name: 'bash', description: 'shell', parameters: { type: 'object' } },
}

/**
 * One Root-shaped turn through the production seam port over a live 2-profile turn driver, every request of profile
 * `i` drawing `faults[i]`. Resolves to the turn's throw (`null` when served) and the run's shared circuit.
 */
async function exhaustTurn(t: TestContext, faults: readonly (FaultPlan | undefined)[]) {
  const server = await synthServer(t)
  const runId = chaosRunId('exhaust')
  t.after(() => runAllRunDisposers(runId))
  const circuit = runProviderCircuit(runId, { ...SINGLE_STRIKE_TRIP, rateLimitCooldownMs: 1 })
  const brain: RootBrain = () => bashReply('read', 'ls')
  const { pool } = synthPool(
    server,
    brain,
    faults.map(f => () => f),
  )
  const { llm } = seamLlm(runId, pool, TARGET, FAST_TURNS)
  const err = await settle(
    llm.complete({
      messages: [
        { role: 'system', content: 'root' },
        { role: 'user', content: 'scan' },
      ],
      tools: [BASH_TOOL],
      conversation: { id: 'root-conv', turn: 0 },
    }),
  )
  return { err, circuit, server }
}

describe('T1-T3: an exhausted turn surfaces the recoverable typed failure + the pool recovery', () => {
  for (const [label, backup] of [
    ['untyped http_400_reasoning', { http: { kind: 'http_400_reasoning' } }],
    ['untyped content_filter', { sse: { kind: 'incomplete_content_filter' } }],
  ] as const) {
    it(`T1: primary stall -> backup ${label} throws typed stall, never a bare Error`, async t => {
      const { err, circuit, server } = await exhaustTurn(t, [STALL, backup])
      assert.ok(err instanceof PoolExhaustedProviderError, `typed throw, got ${String(err)}`)
      assert.equal(err.kind, 'stall')
      assert.equal(err.hard, false)
      assert.notEqual(isolatableOutageStatus(err), null, 'the Root can absorb it')
      assert.equal(err.recovery.kind, 'profile_recovers')
      const remaining = circuit.cooldownRemainingMs('p1')
      assert.ok(remaining > 0, 'the stalled primary is cooling')
      assert.ok(
        Math.abs(recoveryMs(err.recovery) - remaining) < 250,
        'its recovery is the primary cooldown',
      )
      assert.equal(server.getTelemetry('p2').faultsInjected, 1, 'the backup was tried')
    })
  }

  it('T2: primary stall -> backup context overflow surfaces stall (no history reset)', async t => {
    const { err } = await exhaustTurn(t, [STALL, { http: { kind: 'http_400_context_overflow' } }])
    assert.ok(err instanceof PoolExhaustedProviderError, `typed throw, got ${String(err)}`)
    assert.equal(err.kind, 'stall')
    assert.equal(
      isContextLengthRejection(err),
      false,
      'never the worker checkpoint-and-reset trigger',
    )
  })

  it('T2: every profile overflowed -> context_overflow (the worker may fold)', async t => {
    const overflow: FaultPlan = { http: { kind: 'http_400_context_overflow' } }
    const { err } = await exhaustTurn(t, [overflow, overflow])
    assert.ok(err instanceof ProviderFailureError, `typed throw, got ${String(err)}`)
    assert.equal(err.kind, 'context_overflow')
    assert.equal(isContextLengthRejection(err), true)
  })

  it('T3: the throw carries the shortest circuit cooldown remaining across the pool', async t => {
    const { err, circuit } = await exhaustTurn(t, [
      STALL,
      { http: { kind: 'http_429', retryAfter: 'numeric', seconds: 1 } },
    ])
    assert.ok(err instanceof PoolExhaustedProviderError, `typed throw, got ${String(err)}`)
    assert.equal(err.kind, 'rate_limited', 'the latest recoverable typed failure')
    const p1 = circuit.cooldownRemainingMs('p1')
    const p2 = circuit.cooldownRemainingMs('p2')
    assert.ok(
      p2 > 0 && p2 <= 1_000 && p1 > p2,
      `p2 (Retry-After) recovers first: p1=${p1} p2=${p2}`,
    )
    assert.ok(Math.abs(recoveryMs(err.recovery) - p2) < 250, 'the shortest remaining cooldown')
  })

  it('P7: a retryable 2xx stream_drop is an isolatable transport outage (status 0)', () => {
    const drop = classifyProviderFailure('stream ended', { status: 200 })
    assert.ok(drop instanceof ProviderFailureError)
    assert.equal(drop.kind, 'stream_drop')
    assert.equal(drop.status, 200)
    assert.equal(isolatableOutageStatus(drop), 0)
    assert.equal(
      isolatableOutageStatus(new ProviderFailureError('5xx', { kind: 'server', status: 503 })),
      503,
    )
    const rejected = new ProviderFailureError('400', { kind: 'rate_limited', status: 400 })
    assert.equal(isolatableOutageStatus(rejected), null, 'a request-level status stays fatal')
  })
})

function recoveryMs(r: PoolRecovery): number {
  assert.equal(r.kind, 'profile_recovers')
  return r.kind === 'profile_recovers' ? r.inMs : Number.NaN
}

// ---- Root-level absorption (in-process, fake setTimeout clock) ----

function finishScan(): SwarmLlmResponse {
  const args = JSON.stringify({ disposition: 'verified', summary: 'done' })
  return {
    text: '',
    toolCalls: [{ id: 'f1', type: 'function', function: { name: 'finish_scan', arguments: args } }],
    finishReason: 'tool_calls',
    usage: { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 },
    model: 'mock',
  }
}

const outage = (kind: 'stall' | 'server', inMs: number): PoolExhaustedProviderError =>
  new PoolExhaustedProviderError(
    `v9 turn 0 failed across 2 profile(s) [${kind}]`,
    { kind, ...(kind === 'server' ? { status: 503 } : {}), retryable: true, hard: false },
    { kind: 'profile_recovers', inMs },
  )

/** A Root port throwing `storm[i]` on call `i`, then finishing; `onCall` runs before each call settles. */
function stormLlm(storm: readonly unknown[], onCall: (n: number) => void = () => undefined) {
  const seen: SwarmLlmRequest[] = []
  const port: SwarmLlmPort = {
    model: 'mock',
    contextWindow: 200_000,
    calls: () => seen.length,
    spendUsd: () => 0,
    complete: async req => {
      seen.push(req)
      onCall(seen.length)
      const fault = storm[seen.length - 1]
      if (fault !== undefined) throw fault
      return finishScan()
    },
  }
  return { port, seen }
}

/** The engine on fake `setTimeout` (Date real): the k-th absorption's wait is advanced by `waits[k - 1]` exactly. */
async function runRootOnFakeClock(
  port: SwarmLlmPort,
  waits: readonly number[],
  spendUsd: () => number = () => 0,
) {
  const h = chaosRuntime({ runId: chaosRunId('root-storm'), target: TARGET, llm: port, spendUsd })
  mock.timers.enable({ apis: ['setTimeout'] })
  let settled = false
  const run = settle(
    codingSwarmEngine.run(h.rt, {
      target: `${TARGET}/`,
      budgetUsd: 1,
      concurrencyTopology: { explicitOverride: 1 },
      signal: new AbortController().signal,
      deadlineMs: Date.now() + 10 * 60_000,
    }),
  ).finally(() => (settled = true))
  let ticked = 0
  while (!settled) {
    await new Promise(r => setImmediate(r))
    const absorbed = h.c('root.provider_outage.absorbed') ?? 0
    if (absorbed > ticked) {
      ticked += 1
      mock.timers.tick(waits[ticked - 1]!)
    }
  }
  return { error: await run, h }
}

describe('T4-T6: the Root absorbs an outage storm at the circuit recovery', () => {
  it('T4+T5: stall -> stall -> 5xx -> served; exact recovery waits, byte-identical re-sends, first finish accepted', async () => {
    const waits = [1_500, 2_500, 700]
    const { port, seen } = stormLlm([
      outage('stall', waits[0]!),
      outage('stall', waits[1]!),
      outage('server', waits[2]!),
    ])
    const { error, h } = await runRootOnFakeClock(port, waits)
    assert.equal(error, null, `run completes, got ${String(error)}`)
    assert.equal(h.c('stop.root_failed'), undefined, 'zero root_failed')
    assert.equal(h.c('root.provider_outage.absorbed'), 3)
    assert.equal(h.c('root.provider_outage.absorbed.stall'), 2)
    assert.equal(h.c('root.provider_outage.absorbed.server'), 1)
    assert.equal(h.c('root.provider_outage.wait_ms'), 4_700, 'each wait is its error recovery time')
    assert.equal(h.c('root.provider_outage.wait_source.circuit_recovery'), 3)
    assert.equal(h.c('root.provider_outage.fail_closed'), undefined)
    // T4: KV prefix preserved: every re-send is byte-identical (same conversation turn, same history).
    assert.equal(seen.length, 4)
    const wire = (r: SwarmLlmRequest) =>
      JSON.stringify({ c: r.conversation, m: r.messages, t: r.tools })
    for (const resend of seen.slice(1)) assert.equal(wire(resend), wire(seen[0]!))
    // T5: nothing injected into the Root session; the first finish_scan was accepted (no reflection, no hold).
    assert.equal(h.c('root.finish.verified'), 1)
    assert.equal(h.c('root.finish.reflection'), undefined)
    assert.equal(h.c('stop.finished'), 1)
  })

  it('T6: the budget spent mid-outage stops the Root as budget, never root_failed', async () => {
    let spent = 0
    const { port, seen } = stormLlm([outage('stall', 1_000)], () => (spent = 5))
    const { error, h } = await runRootOnFakeClock(port, [], () => spent)
    assert.ok(!(error instanceof SwarmRunFailedError), `no failed run, got ${String(error)}`)
    assert.equal(h.c('stop.root_failed'), undefined)
    assert.equal(h.c('root.stop.budget'), 1, 'an honest budget stop')
    assert.equal(h.c('root.provider_outage.budget_stop'), 1)
    assert.equal(h.c('root.provider_outage.fail_closed'), undefined)
    assert.equal(seen.length, 1, 'never re-sent past the budget')
  })
})

// ---- T7: a Root outage outlasting the deadline drains the children first ----

const ROOT_ORIGIN = 'http://127.0.0.1:4419'
const isRoot = (id: string): boolean =>
  id === COORDINATOR_BOARD_ID || id.startsWith(`${COORDINATOR_BOARD_ID}.`)

let seq = 0
const reply = (text: string, calls: readonly [string, unknown][] = []): SwarmLlmResponse => ({
  text,
  toolCalls: calls.map(([name, args]) => ({
    id: `c${++seq}`,
    type: 'function' as const,
    function: { name, arguments: JSON.stringify(args) },
  })),
  finishReason: calls.length > 0 ? 'tool_calls' : 'stop',
  usage: { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 },
  model: 'mock',
})

async function drainScenario(childProves: boolean) {
  let rootThrew!: () => void
  const thrown = new Promise<void>(r => (rootThrew = r))
  const err = outage('stall', 10 * 60_000) // recovers long after the 20s deadline: unabsorbable
  const llm: SwarmLlmPort = {
    model: 'mock',
    contextWindow: 200_000,
    calls: () => 0,
    spendUsd: () => 0,
    async complete(req) {
      const { id, turn } = req.conversation!
      await new Promise(r => setImmediate(r))
      if (isRoot(id)) {
        if (turn === 0)
          return reply('fan out', [
            ['spawn_worker', { mode: 'verify', area: 'src/api', brief: 'prove' }],
          ])
        rootThrew()
        throw err
      }
      await thrown // the child proves only once the Root died: a stop would have aborted it
      if (turn === 0 && childProves)
        return reply('prove', [
          [
            'bash',
            {
              command: 'kovo-run --prove cross_tenant_read --op "GET /api/orders/1"',
              stdin: 'proof',
            },
          ],
        ])
      return reply('child done')
    },
  }
  let proved = 0
  const h = chaosRuntime({
    runId: chaosRunId('drain'),
    target: ROOT_ORIGIN,
    llm,
    kernel: {
      runProofScript: async (input: ProofScriptInput) => {
        proved += 1
        return {
          confirmed: true,
          oracle: input.oracle,
          round: 2,
          receiptId: `rcpt-${proved}`,
          receipt: {},
        }
      },
    },
  })
  const error = await settle(
    codingSwarmEngine.run(h.rt, {
      target: `${ROOT_ORIGIN}/`,
      budgetUsd: 10,
      concurrencyTopology: { explicitOverride: 2 },
      deadlineMs: Date.now() + 20_000,
      signal: AbortSignal.timeout(20_000),
    }),
  )
  return { error, h, proved, err }
}

describe('T7: a Root outage drains the children still proving before root_failed', () => {
  it('the child confirms after the Root died: the finding is kept (engine_failure)', async () => {
    const { error, h, proved, err } = await drainScenario(true)
    assert.ok(error instanceof SwarmRunFailedError, `typed run failure, got ${String(error)}`)
    assert.deepEqual(error.errors, [err])
    assert.deepEqual(error.settlement, { kind: 'engine_failure' }, 'verdict progress was kept')
    assert.equal(proved, 1, 'the drained child proved')
    assert.equal(h.c('root.provider_outage.fail_closed'), 1)
    assert.equal(h.c('root.provider_outage.drain_children'), 1)
    assert.equal(h.c('stop.root_failed'), 1)
    assert.equal(h.c('worker.drain_grace_expired'), undefined, 'drained, never abandoned')
  })

  it('zero progress: the same outage settles provider_outage_no_progress', async () => {
    const { error, h, proved } = await drainScenario(false)
    assert.ok(error instanceof SwarmRunFailedError, `typed run failure, got ${String(error)}`)
    assert.deepEqual(error.settlement, {
      kind: 'provider_outage_no_progress',
      providerFailureKind: 'stall',
      status: null,
      failedSessions: 1,
    })
    assert.equal(proved, 0)
    assert.equal(h.c('stop.root_failed'), 1)
  })
})

// ---- T8: the real engine over Synth-LLM + a 5s target restart + a real Store ----

const RESTART_MS = 5_000
const RESOURCES = ['/api/orders/1', '/api/invoices/1'] as const

/** Stop a loopback server: every connection torn down, then the listener closed. */
const stopServer = (server: Server): Promise<void> =>
  new Promise<void>(r => {
    server.closeAllConnections()
    server.close(() => r())
  })

/** A loopback port nothing listens on that `up()` later serves (HTTP 302) on: the container restarted. */
async function restartingTarget(t: TestContext) {
  const reserve = createServer()
  await new Promise<void>(r => reserve.listen(0, '127.0.0.1', r))
  const port = (reserve.address() as AddressInfo).port
  reserve.closeAllConnections()
  await new Promise<void>(r => reserve.close(() => r()))
  const target: { server: Server | null } = { server: null }
  t.after(() => (target.server === null ? undefined : stopServer(target.server)))
  return {
    origin: `http://127.0.0.1:${port}`,
    up: () =>
      new Promise<void>(r => {
        const server = createServer((_req, res) => {
          res.writeHead(302, { location: '/login' })
          res.end()
        })
        target.server = server
        server.listen(port, '127.0.0.1', r)
      }),
  }
}

const breakerOpen = (runId: string, origin: string, consecutiveOpens: number): BrokerLoadEvent => ({
  kind: 'broker.origin_breaker_open',
  runId,
  origin,
  targetClass: 'local_lab',
  statusClass: 'origin_down',
  consecutiveOpens,
  reason: 'Observed 5 connection resets/timeouts within 30s.',
  timestamp: Date.now(),
})

function confirmedOutcome(origin: string, path: string): ConfirmedOutcome {
  const target = { origin, method: 'GET', pathAndQuery: path }
  return {
    kind: 'kernel',
    origin,
    method: 'GET',
    path,
    vulnClass: 'bola',
    sourceOrigins: [origin],
    receipt: {
      receipt: {
        vulnClass: 'bola',
        target,
        exchangeIds: [`ex_${path}`],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: '200',
      },
      verification: {
        confirmed: true,
        vulnClass: 'bola',
        rule: 'tenancy_canary',
        reason: 'confirmed',
        observed: '200',
        expected: '404',
      },
    } as unknown as ConfirmedOutcome['receipt'],
    artifact: { title: `kernel · GET ${path}`, payload: { path } },
    replaySpec: {
      version: 1,
      kind: 'http_chain',
      origin,
      title: 'replay',
      steps: [{ id: 'p', role: 'probe', request: target }],
    } as unknown as ConfirmedOutcome['replaySpec'],
    finding: {
      title: `Cross-tenant read on GET ${path}`,
      status: 'confirmed',
      severity: 'medium',
      reason: 'r',
      remediation: 'r',
      impact: 'r',
      recheck: 'r',
      category: 'broken-access-control',
      cwe: 'CWE-639',
      confidence: 'high',
      verification: 'v',
      verificationTier: 'runtime_confirmed',
      exchangeIds: [`ex_${path}`],
    },
  }
}

async function until(cond: () => boolean, ms: number): Promise<boolean> {
  const deadline = Date.now() + ms
  while (!cond()) {
    if (Date.now() > deadline) return false
    await new Promise(r => setTimeout(r, 10))
  }
  return true
}

describe('T8: loopback stall preemption + target restart + Store persistence', () => {
  it('zero root_failed, zero origin_liveness_lost, every persisted confirmation kept', async t => {
    const target = await restartingTarget(t)
    const store = new Store(mkdtempSync(join(dataDir, 'store-')))
    t.after(() => store.close())
    const { run } = await setupApprovedRun(store, { seeds: [target.origin] })
    const assignment = store.makeWorker(run, 'investigation', run.candidates[0]!, 'esa', 'test')
    const recorder = createRecordingFindingSink({ storage: store, run, assignment })
    const persistedRows = (): number =>
      Number(
        (
          store.session.client
            .prepare(`SELECT count(*) AS c FROM findings WHERE run_id = ? AND status = 'confirmed'`)
            .get(run.id) as { c: number }
        ).c,
      )

    const server = await synthServer(t)
    const runId = chaosRunId('root-resilience')
    t.after(() => runAllRunDisposers(runId))
    runProviderCircuit(runId, { stallCooldownMs: 1_500 })
    const brain: RootBrain = (view: SynthRequestView) => {
      switch (view.conversationTurn) {
        case 0:
          return proveReply('confirm-0', `GET ${RESOURCES[0]}`)
        case 1:
          return bashReply('restart', 'chaos-restart')
        case 2:
          return proveReply('blip-prove', 'GET /api/items/2')
        case 3:
          return bashReply('await', 'chaos-await-origin')
        case 4:
          return proveReply('confirm-1', `GET ${RESOURCES[1]}`)
        default:
          return finishReply('done')
      }
    }
    // Turn 1: profile 1 stalls (its circuit trips), the backup answers an untyped content_filter -> the Root absorbs.
    const { pool, policies } = synthPool(server, brain, [
      n => (n === 2 ? STALL : undefined),
      n => (n === 1 ? { sse: { kind: 'incomplete_content_filter' } } : undefined),
    ])
    const { llm } = seamLlm(runId, pool, target.origin, FAST_TURNS)
    let h: ReturnType<typeof chaosRuntime>
    const execBash = async (command: string): Promise<string> => {
      if (command === 'chaos-restart') {
        brokerLoadEventFeed.publish(runId, breakerOpen(runId, target.origin, 1))
        brokerLoadEventFeed.publish(runId, breakerOpen(runId, target.origin, 2))
        return 'target restarting\n'
      }
      if (command === 'chaos-await-origin') {
        await new Promise(r => setTimeout(r, RESTART_MS))
        await target.up()
        const settled = await until(() => h.c('origin.liveness_recovered') !== undefined, 3_000)
        return `origin settled=${settled}\n`
      }
      return 'src\n'
    }
    let confirmed = 0
    h = chaosRuntime({
      runId,
      target: target.origin,
      llm,
      execBash,
      kernel: {
        runProofScript: async (input: ProofScriptInput) => {
          const path = RESOURCES.find(p => input.opId === `GET ${p}`)
          if (path === undefined)
            return {
              confirmed: false,
              oracle: input.oracle,
              round: 1,
              reasonCode: 'transport_error',
            }
          recorder.sink.confirm(confirmedOutcome(target.origin, path))
          confirmed += 1
          return {
            confirmed: true,
            oracle: input.oracle,
            round: 2,
            receiptId: `${runId}:rcpt-${confirmed}`,
            receipt: {},
          }
        },
      },
    })
    const outcome = await withEnv({ KOVO_ORIGIN_RESTART_GRACE_MS: '9000' }, () =>
      settle(
        codingSwarmEngine.run(h.rt, {
          target: `${target.origin}/`,
          budgetUsd: 10,
          concurrencyTopology: { explicitOverride: 1 },
          deadlineMs: Date.now() + 20_000,
          signal: AbortSignal.timeout(20_000),
        }),
      ),
    )

    assert.equal(outcome, null, `the run completed: ${String(outcome)}`)
    assert.equal(h.c('stop.root_failed'), undefined, 'zero root_failed')
    assert.equal(h.c('origin.liveness_lost'), undefined, 'zero origin_liveness_lost')
    assert.equal(h.c('stop.origin_liveness_lost'), undefined)
    assert.equal(h.c('origin.liveness_recovered'), 1, 'the restarted target answered again')
    assert.equal(h.c('stop.finished'), 1)
    assert.equal(server.getTelemetry('p1').faultsByKind['http:ttfb_stall'], 1)
    assert.equal(server.getTelemetry('p2').faultsByKind['sse:incomplete_content_filter'], 1)
    assert.equal(
      h.c('root.provider_outage.absorbed'),
      1,
      'the exhausted turn was absorbed, never root_failed',
    )
    assert.equal(h.c('root.provider_outage.absorbed.stall'), 1)
    assert.equal(h.c('root.provider_outage.wait_source.circuit_recovery'), 1)
    assert.ok(policies[0]!.requests() + policies[1]!.requests() >= 7, 'every Root turn was served')
    // The confirmations survive: kovo.sqlite rows and the sink's live counter.
    assert.equal(persistedRows(), 2, 'kovo.sqlite keeps both confirmed findings')
    assert.equal(recorder.sink.confirmedPersisted, 2)
  })
})
