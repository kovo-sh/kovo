/**
 * Coordinator run horizon, bounded drain and 0-byte Turn-0 prefix (Council #52 Moves 1-3, Wave 1, edges E1 / E2):
 *
 *   1. ONE stall-credited `RunTimeHorizon`: the live seam's horizon reaches the bridge's engine config as a live read
 *      (`coding_swarm.horizon.stall_credit_bound`), so a simulated `+240s` provider-stall credit moves the config
 *      deadline, the engine `RunStopGate` and the Root's `[host progress]` runway (`secondsLeft()`) identically, and
 *      the gate's reactive deadline timer re-arms past a credited deadline instead of tripping on the stale one;
 *   2. the gate's deadline timer (not a poll) aborts the run while a child's provider call hangs (ignoring the abort);
 *      `SwarmWorkerPool.drain()` abandons it after the registered flush grace (`SWARM_DRAIN_FLUSH_GRACE_MS`), so the
 *      engine's `finally` still commits `coding_swarm.stop.deadline === 1` and `host_summary.workers_spawned`;
 *   3. the Root's Turn-0 brief points at the on-disk `$0` repo topology digest in its orientation card
 *      (`coding_swarm.opening.repo_topology_bytes > 0`) and no Turn-0 wire-index frame count; the host summary reports
 *      the wire-index frames a scout wrote, at settlement.
 */
import { liveRuntimeAtWall } from './helpers/virtual-host-runtime.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'
import { unwiredPremiseQuery } from './helpers/kernel-port-test-factory.ts'
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { appendFileSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { SWARM_DRAIN_FLUSH_GRACE_MS } from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import type {
  KovoEngineConfig,
  KovoScanRuntime,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { RunStopGate } from '../src/server/engine/coding-swarm/run-stop-gate.ts'
import { createStallCreditedRunTimeHorizon } from '../src/server/engine/coding-swarm/seam-contracts.ts'
import { buildCodingSwarmRuntimeFromSeam } from '../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { TERMINAL_DISPOSITION_COUNTER_PREFIX } from '../src/server/engine/coding-swarm/types.ts'
import { COORDINATOR_BOARD_ID } from '../src/server/engine/coding-swarm/swarm-worker-loop.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'

const ORIGIN = 'http://127.0.0.1:9'
const ROOT = COORDINATOR_BOARD_ID
const dirs: string[] = []
const tempDir = (prefix: string): string => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(d)
  return d
}
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

// ---- 1. one stall-credited horizon ----

/** The minimal live seam the bridge binds, carrying the run's ONE stall-credited horizon. */
function horizonSeam(horizon: ReturnType<typeof createStallCreditedRunTimeHorizon>) {
  const seam = {
    hostRuntime: liveHostRuntime,
    storage: {
      event: () => undefined,
      listEndpoints: () => [],
      run: (id: string) => ({ id, budgetUsd: 5, spentUsd: 0 }),
    },
    v9Transport: async () => ({ status: 200, exchangeId: 'ex-1', headers: {}, bodyText: '' }),
    v9Llm: null,
    browser: null,
    allowedOrigins: [ORIGIN],
    swarmRuntime: {
      factLog: { size: 0, orderedExchanges: () => [], getExchange: () => undefined },
    },
    transcript: { directory: tempDir('kovo-horizon-seam-'), sessionId: 'session-1' },
    signal: horizon.signal,
    horizon,
  }
  return seam as unknown as V9Option7ExecutionSeam
}

function rootFacts(cfg: KovoEngineConfig, now: () => number): RootOrchestrator {
  const host: RootOrchestrationHost = {
    launch: () => assert.fail('no launch expected'),
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => 1,
    activeModes: () => ({ finder: 0, prover: 0 }),
    uncollectedReports: () => 0,
    waitForWorkers: async () => ({ text: '{}', reports: 0, openLeads: 0 }),
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: { notApplicable: 0, noRound: 0, hostUnarmed: 0, kernelOpen: 0, transient: 0 },
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    openFrontier: () => ({ tier0Open: [] }),
    sourceModulesProgress: () => ({ inspected: 0, total: 0, dirsTouched: 0, dirsTotal: 0 }),
    unprobedRouteFamilies: () => [],
    routeCoverage: () => ({
      redirected_writes: [],
      unprovedLive2xxOps: [],
      routeStrataGaps: [],
      untouchedDirs: [],
      unprobedRoutes: [],
      notFoundOnlyRoutes: [],
      observedLivePrefixes: [],
      unprefixedNotFoundOnly: [],
      thrashRoutes: [],
    }),
    spendUsd: () => 0,
    elapsedSec: () => 0,
    counter: () => undefined,
  }
  return new RootOrchestrator({
    cfg, // never spread: its `deadlineMs` is the horizon's live read
    board: new SwarmBoard(() => {}),
    host,
    rootId: ROOT,
    hostMemory: { memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 },
    leadPacket: () => null,
    now,
  })
}

const gateRuntime = (wallNow: () => number): KovoScanRuntime =>
  ({
    hostRuntime: liveRuntimeAtWall(wallNow),
    telemetry: { recordCounter: () => undefined, spendUsd: () => 0, elapsedSec: () => 0 },
  }) as unknown as KovoScanRuntime

/** One discarded provider attempt of `ms` ending at `endedAtMs` (a provider outage the ledger credits). */
const stall = (endedAtMs: number, ms: number) => ({
  failureKind: 'stall' as const,
  status: null,
  startedAtMs: endedAtMs - ms,
  endedAtMs,
})

describe('one stall-credited RunTimeHorizon across config, stop gate and Root runway', () => {
  it('a +240s stall credit advances the engine config, RunStopGate and secondsLeft() identically', async () => {
    const T0 = Date.now()
    const horizon = createStallCreditedRunTimeHorizon({
      runtime: liveHostRuntime,
      baseDeadlineMs: T0 + 60_000,
      maxDurationMs: 3_600_000,
      signal: new AbortController().signal,
    })
    const bridge = buildCodingSwarmRuntimeFromSeam(horizonSeam(horizon), { id: 'run-horizon' })
    const cfg = bridge.config
    let clock = T0
    const gate = new RunStopGate(
      gateRuntime(() => clock),
      cfg,
    )
    try {
      const root = rootFacts(cfg, () => clock)
      assert.equal(cfg.deadlineMs, T0 + 60_000)
      assert.match(
        root.hostFacts(),
        /^left=\$5\.00 \(100%\) \/ 60s active_children=1 idle_worker_slots=\d+ /,
      )

      const grant = horizon.creditStall(stall(T0, 240_000))
      assert.equal(grant?.creditedMs, 240_000)
      assert.equal(
        cfg.deadlineMs,
        T0 + 300_000,
        'the engine config reads the credited deadline live',
      )
      assert.equal(horizon.deadlineMs, cfg.deadlineMs)
      assert.match(root.hostFacts(), / \/ 300s active_children=/, 'Root runway = credited horizon')
      clock = T0 + 120_000 // past the uncredited deadline, inside the credited one
      assert.equal(gate.open(), true, 'the stop gate honors the same credit')
      assert.match(root.hostFacts(), / \/ 180s active_children=/)
      clock = T0 + 300_000
      assert.equal(gate.open(), false)
      assert.equal(gate.first, 'deadline')
    } finally {
      gate.dispose()
    }
    const { counters } = await bridge.close()
    assert.equal(counters['coding_swarm.horizon.stall_credit_bound'], 1)
    assert.equal(counters['coding_swarm.horizon.stall_credit_unbound'], undefined)
    assert.equal(counters['seam.horizon.bounded'], 1)
  })

  it('the reactive deadline timer re-arms past a credited deadline, then aborts without any poll', async () => {
    const T0 = Date.now()
    const horizon = createStallCreditedRunTimeHorizon({
      runtime: liveHostRuntime,
      baseDeadlineMs: T0 + 60,
      maxDurationMs: 3_600_000,
      signal: new AbortController().signal,
    })
    const cfg: KovoEngineConfig = Object.defineProperties(
      { target: ORIGIN, budgetUsd: 1 },
      {
        deadlineMs: { get: () => horizon.deadlineMs, enumerable: true },
        signal: { value: horizon.signal, enumerable: true },
      },
    )
    const gate = new RunStopGate(gateRuntime(Date.now), cfg)
    try {
      horizon.creditStall(stall(T0, 160)) // deadline T0 + 60 -> T0 + 220
      await new Promise(r => setTimeout(r, 120))
      assert.equal(gate.first, null, 'the stale (uncredited) deadline never trips the gate')
      assert.equal(gate.signal.aborted, false)
      await once(gate.signal, 'abort')
      assert.equal(gate.first, 'deadline')
      assert.ok(Date.now() >= T0 + 220, 'tripped at the credited deadline')
    } finally {
      gate.dispose()
    }
  })
})

// ---- 2 + 3. the real engine over an in-memory host runtime ----

let seq = 0
const reply = (text: string, calls: readonly [string, unknown][] = []): SwarmLlmResponse => ({
  text,
  toolCalls: calls.map(([name, args]) => ({
    id: `c${++seq}`,
    type: 'function' as const,
    function: { name, arguments: JSON.stringify(args) },
  })),
  finishReason: calls.length > 0 ? 'tool_calls' : 'stop',
  usage: { inputTokens: 20, cachedInputTokens: 10, outputTokens: 5, costUsd: 0.01 },
  model: 'mock',
})
const finish = (summary: string): [string, unknown] => [
  'finish_scan',
  { disposition: 'inconclusive', summary },
]
const isRoot = (id: string): boolean => id === ROOT || id.startsWith(`${ROOT}.`)

type Script = (id: string, turn: number, req: SwarmLlmRequest) => Promise<SwarmLlmResponse>

function scriptedLlm(script: Script): SwarmLlmPort {
  let calls = 0
  return {
    model: 'mock',
    contextWindow: 200_000,
    calls: () => calls,
    spendUsd: () => 0,
    async complete(req) {
      calls += 1
      const { id, turn } = req.conversation!
      await new Promise(r => setImmediate(r))
      return script(id, turn, req)
    },
  }
}

function runtime(llm: SwarmLlmPort, patch: Partial<MinimalSwarmRuntime> = {}) {
  const counters = new Map<string, number>()
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    runId: 'run-c52-w1b',
    allowedOrigins: [ORIGIN],
    llm,
    personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
    broker: {
      send: async () => ({ status: 200, headers: {}, body: '{}' }),
      factLogCount: () => 0,
    },
    kernel: {
      prove: async input => ({
        confirmed: false,
        oracle: input.oracle,
        reasonCode: 'insufficient',
      }),
      listOracles: () => ['cross_tenant_read'],
      runProofScript: async input => ({ confirmed: false, oracle: input.oracle, round: 1 }),
      runExploreScript: async () => ({
        ok: true,
        exitCode: 0 as const,
        consoleLines: [],
        notes: [],
        exchanges: [],
        browserExchanges: 0,
        autoSettle: NO_AUTO_SETTLE,
      }),
      queryRbacPremise: unwiredPremiseQuery,
      postSourceLead: () => {}, // no durable run board in this harness
    },
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    surface: { read: () => null },
    repo: null,
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => 0,
      elapsedSec: () => 1,
    },
    runScratchDir: null,
    ...patch,
  }
  return { rt, counters }
}

const flushImmediates = async (n: number): Promise<void> => {
  for (let i = 0; i < n; i += 1) await new Promise(r => setImmediate(r))
}

describe('RunStopGate deadline timer + bounded SwarmWorkerPool.drain()', () => {
  it('unwinds a hung child inside the flush grace and still commits stop.deadline + workers_spawned', async t => {
    t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 1_000_000 })
    let childCalled = false
    const llm = scriptedLlm(async (id, turn) => {
      if (!isRoot(id)) {
        childCalled = true
        return new Promise<SwarmLlmResponse>(() => {}) // a provider call that ignores every abort
      }
      if (turn === 0)
        return reply('fan out', [['spawn_worker', { area: 'src/api', brief: 'probe' }]])
      return reply('wait', [['wait_for_workers', {}]])
    })
    const { rt, counters } = runtime(llm)
    const startedAt = Date.now()
    const settled = { done: false, atMs: 0 }
    const run = codingSwarmEngine
      .run(rt, {
        target: `${ORIGIN}/`,
        budgetUsd: 50,
        concurrencyTopology: { explicitOverride: 2 },
        deadlineMs: Date.now() + 5_000,
        signal: new AbortController().signal,
      })
      .finally(() => Object.assign(settled, { done: true, atMs: Date.now() }))
    for (let i = 0; i < 50_000 && !childCalled; i += 1) await flushImmediates(1)
    assert.ok(childCalled, 'the child is mid provider call')
    // Mocked time advances only at fixed points, never while real fs I/O is in flight (a free-running tick would
    // let the clock race ahead of a slow `drain()` under gate load and inflate `unwindMs`): 1s steps until the
    // deadline timer trips the gate (+5s), then NO ticks until `drain()` arms its flush grace, then exactly one
    // grace. Every grace timer the engine arms is recorded, so a second grace shows as a second armed timer.
    const mockedSetTimeout = globalThis.setTimeout
    const graceTimersArmed: number[] = []
    globalThis.setTimeout = ((fn: () => void, ms?: number, ...rest: unknown[]) => {
      if (ms === SWARM_DRAIN_FLUSH_GRACE_MS) graceTimersArmed.push(Date.now())
      return mockedSetTimeout(fn, ms, ...rest)
    }) as typeof setTimeout
    try {
      const tripped = () => counters.has('coding_swarm.stop_gate.deadline')
      for (let i = 0; i < 60 && !tripped() && !settled.done; i += 1) {
        t.mock.timers.tick(1_000)
        await flushImmediates(50)
      }
      assert.equal(counters.get('coding_swarm.stop_gate.deadline'), 1, 'the timer tripped the gate')
      assert.equal(Date.now() - startedAt, 5_000, 'the gate tripped at the deadline')
      for (let i = 0; i < 1_000_000 && graceTimersArmed.length === 0; i += 1)
        await flushImmediates(1)
      assert.deepEqual(
        graceTimersArmed,
        [startedAt + 5_000],
        'drain() armed the grace at the deadline',
      )
      t.mock.timers.tick(SWARM_DRAIN_FLUSH_GRACE_MS)
      for (let i = 0; i < 1_000_000 && !settled.done; i += 1) await flushImmediates(1)
    } finally {
      globalThis.setTimeout = mockedSetTimeout
    }
    assert.ok(
      counters.has('coding_swarm.worker.drain_grace_expired'),
      'the hung child was abandoned at the flush grace',
    )
    // ONE grace per run (the engine drains twice: its body and its `finally`), never two.
    assert.equal(graceTimersArmed.length, 1, 'one grace only')
    assert.ok(settled.done, 'the engine settled although the child never returned')
    await run
    assert.equal(
      settled.atMs - startedAt,
      5_000 + SWARM_DRAIN_FLUSH_GRACE_MS,
      'unwound at the grace',
    )
    assert.equal(counters.get('coding_swarm.stop.deadline'), 1)
    assert.equal(counters.get('coding_swarm.worker.drain_grace_expired'), 1)
    assert.equal(counters.get(`${TERMINAL_DISPOSITION_COUNTER_PREFIX}deadline`), 1)
    assert.equal(counters.get('host_summary.stop_reason.deadline'), 1)
    assert.equal(counters.get('host_summary.workers_spawned'), 1)
  })
})

describe('0-byte Turn-0 repo topology pointer + settlement wire-index frames', () => {
  it('points at the on-disk digest, inlines none of it, and reports scout frames at settlement', async () => {
    const REPO_TREE = '# Repository topology\n\nsrc/\n  routes/teams-handler.ts\n'
    let opening = ''
    const llm = scriptedLlm(async (id, turn, req) => {
      if (!isRoot(id)) return reply('noop')
      if (turn === 0) {
        opening = req.messages[2]?.content ?? ''
        // A live wire scout's round lands two browser frames in the run-shared wire index.
        const file = /Run-shared wire index: (\S+) \(/.exec(opening)?.[1]
        assert.ok(file, 'the opening points at the run-shared wire index')
        mkdirSync(dirname(file), { recursive: true })
        appendFileSync(file, '{"frame":1}\n{"frame":2}\n')
      }
      return reply('finish', [finish('done')])
    })
    const repo = { rootDir: tempDir('kovo-horizon-repo-'), readSlice: async () => '' }
    const surface = {
      read: () => ({
        templates: [
          {
            method: 'GET',
            pathTemplate: '/api/teams/:id',
            sources: ['captured' as const],
            provenance: 'captured' as const,
          },
        ],
        roleDenials: [],
        priorityHints: { variantLeads: [] },
        repoTree: REPO_TREE,
      }),
    }
    const { rt, counters } = runtime(llm, { repo, surface })
    await codingSwarmEngine.run(rt, {
      target: `${ORIGIN}/`,
      budgetUsd: 50,
      concurrencyTopology: { explicitOverride: 1 },
      signal: AbortSignal.timeout(20_000),
    })
    assert.ok((counters.get('coding_swarm.opening.repo_topology_bytes') ?? 0) > 0)
    assert.match(opening, /Source topology on disk \(rg \/ sed it\): repo-tree\.md \(/)
    assert.ok(
      !opening.includes('teams-handler.ts'),
      'the digest itself is not inlined in the orientation card',
    )
    assert.doesNotMatch(opening, /browser frame\(s\) so far/, 'no Turn-0 frame count')
    assert.equal(counters.get('coding_swarm.opening.wire_index_frames'), undefined)
    assert.equal(counters.get('host_summary.wire_index_frames'), 2)
  })
})
