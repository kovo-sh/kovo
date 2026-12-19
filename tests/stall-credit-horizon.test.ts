/**
 * Provider-stall credit vs the run's wall-clock stop (Council #56 M4a, fix-forward pmr-792f4f0f3d53).
 *
 *   1. the live seam's horizon CREDITS a discarded provider wait: its base deadline already sits one wrap reserve
 *      inside `startedAt + maxDurationMs`, so a seam-side clamp there would withhold every credit (the P0);
 *   2. `computeV9RunHardStop` sits exactly one `computeV9DeadlineMs` wrap reserve past the run's base deadline;
 *   3. the real coordinator engine under a fault-injected `+135s` stall credit, in an ARMED arena cell, trips
 *      `deadline` and drains BEFORE the cell's wall-clock timer fires (`armedCellConfig` owns the clamp); an unarmed
 *      run is cut by the outer timer (`upstream_aborted`), the failure class the cell clamp guards;
 *   4. an armed arena cell hands the engine a LIVE deadline getter (never a Turn-0 spread snapshot) clamped inside
 *      the cell's wall-clock stop minus the wrap reserve.
 */
import { unwiredPremiseQuery } from './helpers/kernel-port-test-factory.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import type { RunComposeDeps } from '../src/server/app/compose/compose-run.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { KovoEngineConfig } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import {
  createStallCreditedRunTimeHorizon,
  horizonEngineBounds,
} from '../src/server/engine/coding-swarm/seam-contracts.ts'
import { COORDINATOR_BOARD_ID } from '../src/server/engine/coding-swarm/swarm-worker-loop.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import {
  buildV9LiveSeam,
  computeV9DeadlineMs,
  computeV9RunHardStop,
} from '../src/server/engine/live-adapters.ts'
import {
  createProviderStallCreditLedger,
  innerDeadlineCeilingMs,
  type ProviderStallCreditGrant,
} from '../src/server/engine/provider-stall-credit.ts'
import { resolveProviderStallCreditCeilingMs } from '../src/server/run-safety-budgets.ts'
import { privateModelProfiles, saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { armedCellConfig } from '../scripts/lib/arena-race-cell.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { openLiveTestSession } from './helpers/live-run-graph.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'

const ORIGIN = 'http://127.0.0.1:9'
const STALL_MS = 135_000
const inertProfile = () => ({
  name: 'StallCredit-Inert',
  endpoint: 'http://127.0.0.1:9/v1',
  model: 'kovo-stall-credit-inert',
  protocol: 'responses' as const,
  key: `sk-stall-${randomUUID().replace(/-/g, '')}`,
  priority: 100,
  enabled: true,
  contextWindow: 128_000,
  maxTokens: 4096,
  thinkingLevel: 'medium' as const,
  roleAffinity: 'tactical' as const,
  inputCostPerMtok: 0,
  cachedInputCostPerMtok: 0,
  outputCostPerMtok: 0,
})

/** One discarded provider attempt of `ms` ending at `endedAtMs` (a provider outage the ledger credits). */
const stall = (endedAtMs: number, ms: number) => ({
  failureKind: 'stall' as const,
  status: null,
  startedAtMs: endedAtMs - ms,
  endedAtMs,
})

describe('live seam provider-stall credit (pmr-792f4f0f3d53)', () => {
  it('a base deadline at computeV9DeadlineMs credits the full registered ceiling (no self-clamp)', () => {
    const startedAt = 1_000_000
    const maxDurationMs = 600_000
    const base = computeV9DeadlineMs(startedAt, maxDurationMs)
    assert.equal(base, innerDeadlineCeilingMs(computeV9RunHardStop(startedAt, maxDurationMs)))
    const ledger = createProviderStallCreditLedger({ baseDeadlineMs: base, maxDurationMs })
    const grant = ledger.credit(stall(startedAt + 10_000, STALL_MS))
    assert.equal(
      grant?.creditedMs,
      Math.min(STALL_MS, resolveProviderStallCreditCeilingMs(maxDurationMs)),
    )
    assert.equal(ledger.effectiveDeadlineMs(), base + (grant?.creditedMs ?? 0))
  })

  it('buildV9LiveSeam: a discarded provider wait moves the live horizon deadline', async () => {
    const dataDir = mkdtempSync(join(tmpdir(), 'kovo-stall-credit-seam-'))
    const storage = new Store(dataDir)
    const ac = new AbortController()
    try {
      await saveModelProfile(inertProfile(), storage, { skipConnectionCheck: true })
      const { runId } = await setupApprovedRun(storage, {
        environment: 'local-lab',
        seeds: [ORIGIN],
        tier: 2,
        budgetRequests: 50,
      })
      const host: RunComposeDeps = {
        storage,
        broker: new RequestBroker(),
        canaryBroker: {} as never,
        maxDurationMs: 600_000,
        profiles: privateModelProfiles(storage),
        signal: ac.signal,
        permitted: () => true,
        personaAuth: {
          cloneSession: () => null,
          sessions: { session: () => null },
          stopRunRefreshers: () => undefined,
        } as never,
      }
      const session = openLiveTestSession(host, storage.run(runId))
      const seam = buildV9LiveSeam(session)
      const horizon = seam.horizon
      assert.ok(
        horizon !== undefined && 'creditStall' in horizon,
        'the seam binds the stall-credited horizon',
      )
      const base = horizon.deadlineMs
      assert.equal(base, session.deadlineMs)
      const grant = horizon.creditStall(stall(Date.now(), 30_000))
      assert.equal(grant?.creditedMs, 30_000, 'the live seam credits the discarded provider wait')
      assert.equal(horizon.deadlineMs, base + 30_000)
      seam.onComplete?.({ turnsExecuted: 0, confirmedFindings: [], notes: [], assets: [] } as never)
      await new Promise(r => setImmediate(r))
    } finally {
      ac.abort()
      storage.close()
      rmSync(dataDir, { recursive: true, force: true })
    }
  })
})

describe('computeV9RunHardStop', () => {
  it('sits one computeV9DeadlineMs wrap reserve past the base deadline', () => {
    for (const maxDurationMs of [5_000, 120_000, 600_000, 3_600_000]) {
      const hs = computeV9RunHardStop(1_000, maxDurationMs)
      assert.equal(hs.hardStopMs, 1_000 + maxDurationMs)
      assert.equal(innerDeadlineCeilingMs(hs), computeV9DeadlineMs(1_000, maxDurationMs))
    }
    assert.equal(computeV9RunHardStop(0, 600_000).wrapReserveMs, 15_000)
    assert.equal(computeV9RunHardStop(0, 5_000).wrapReserveMs, 500)
    const unusable = computeV9RunHardStop(1_000, Number.NaN)
    assert.deepEqual(unusable, {
      hardStopMs: computeV9DeadlineMs(1_000, Number.NaN),
      wrapReserveMs: 0,
    })
  })
})

// ---- 3. the real coordinator engine over an in-memory host runtime ----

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
const isRoot = (id: string): boolean =>
  id === COORDINATOR_BOARD_ID || id.startsWith(`${COORDINATOR_BOARD_ID}.`)

/** Root spawns one child; the child's provider call stalls (and ignores every abort) after `onChildCall`. */
function stallingLlm(onChildCall: () => void): SwarmLlmPort {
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
      if (!isRoot(id)) {
        onChildCall()
        return new Promise<SwarmLlmResponse>(() => {})
      }
      if (turn === 0)
        return reply('fan out', [
          ['spawn_worker', { mode: 'verify', area: 'src/api', brief: 'probe' }],
        ])
      return reply('wait', [['wait_for_workers', {}]])
    },
  }
}

function runtime(llm: SwarmLlmPort) {
  const counters = new Map<string, number>()
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    runId: 'run-c56-m4a',
    allowedOrigins: [ORIGIN],
    llm,
    personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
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
      postSourceLead: () => {},
    },
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    surface: { read: () => null },
    repo: null,
    telemetry: {
      recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => 0,
      elapsedSec: () => 1,
    },
    runScratchDir: null,
  }
  return { rt, counters }
}

const flushImmediates = async (n: number): Promise<void> => {
  for (let i = 0; i < n; i += 1) await new Promise(r => setImmediate(r))
}

type TimerMock = TestContext['mock']['timers']

/**
 * One 5s run (base deadline = `computeV9DeadlineMs`) whose child stalls `+135s` on its provider; the outer
 * wall-clock timer aborts the run upstream at `startedAt + 5s`, exactly like the arena cell stop. `armed`: the cell
 * advertises that stop to the engine (`armedCellConfig`), the ONE owner of the clamp.
 */
async function runStalledEngine(timers: TimerMock, armed: boolean) {
  timers.enable({ apis: ['setTimeout', 'Date'], now: 1_000_000 })
  const startedAt = Date.now()
  const maxDurationMs = 5_000
  const outer = new AbortController()
  const outerTimer = setTimeout(
    () => outer.abort('wall_clock'),
    startedAt + maxDurationMs - Date.now(),
  )
  const grants: (ProviderStallCreditGrant | null)[] = []
  const horizon = createStallCreditedRunTimeHorizon({
    baseDeadlineMs: computeV9DeadlineMs(startedAt, maxDurationMs),
    maxDurationMs,
    signal: outer.signal,
  })
  let childCalled = false
  const { rt, counters } = runtime(
    stallingLlm(() => {
      if (childCalled) return
      childCalled = true
      grants.push(horizon.creditStall(stall(Date.now(), STALL_MS))) // fault-injected discarded provider wait
    }),
  )
  const seamCfg: KovoEngineConfig = Object.defineProperties(
    { target: `${ORIGIN}/`, budgetUsd: 50, concurrencyTopology: { explicitOverride: 2 } },
    Object.getOwnPropertyDescriptors(horizonEngineBounds(horizon, {})),
  )
  const engineStop = armed
    ? { signal: outer.signal, deadlineMs: startedAt + maxDurationMs }
    : { signal: outer.signal }
  const cfg = armedCellConfig(seamCfg, { engineStop }, maxDurationMs)
  const settled = { done: false }
  const run = codingSwarmEngine.run(rt, cfg).finally(() => (settled.done = true))
  for (let i = 0; i < 50_000 && !childCalled; i += 1) await flushImmediates(1)
  assert.ok(childCalled, 'the child is mid provider call')
  for (let i = 0; i < 20_000 && !settled.done; i += 1) {
    timers.tick(counters.has('coding_swarm.worker.drain_grace_expired') ? 10 : 250)
    await flushImmediates(50)
  }
  await run
  clearTimeout(outerTimer)
  return { counters, grants, horizon, cfg, startedAt }
}

describe('coordinator engine under a +135s stall credit', () => {
  it('armed cell: the seam credits the stall, the cell clamp trips deadline before the outer abort', async t => {
    const { counters, grants, horizon, cfg, startedAt } = await runStalledEngine(
      t.mock.timers,
      true,
    )
    assert.equal(counters.get('coding_swarm.stop.deadline'), 1)
    assert.equal(counters.get('coding_swarm.stop.upstream_aborted') ?? 0, 0)
    assert.equal(counters.get('coding_swarm.stop_gate.deadline'), 1)
    assert.equal(counters.get('coding_swarm.stop_gate.upstream_aborted') ?? 0, 0)
    const ceilingMs = resolveProviderStallCreditCeilingMs(5_000)
    assert.deepEqual(
      grants.map(g => g?.creditedMs),
      [ceilingMs],
      'the seam horizon credits the wait',
    )
    assert.equal(horizon.deadlineMs, computeV9DeadlineMs(startedAt, 5_000) + ceilingMs)
    assert.equal(
      cfg.deadlineMs,
      computeV9DeadlineMs(startedAt, 5_000),
      'the engine deadline is clamped inside the cell stop',
    )
  })

  it('control: an unarmed cell lets the +135s credit outlive the outer timer (upstream_aborted)', async t => {
    const { counters, horizon, startedAt } = await runStalledEngine(t.mock.timers, false)
    assert.ok(horizon.deadlineMs > startedAt + 5_000, 'the credit pushed past the outer stop')
    assert.equal(counters.get('coding_swarm.stop.upstream_aborted'), 1)
    assert.equal(counters.get('coding_swarm.stop.deadline') ?? 0, 0)
  })
})

describe('armed arena cell engine config', () => {
  it('keeps the seam deadline a live getter, clamped inside the cell stop minus the wrap reserve', () => {
    const T0 = Date.now()
    const horizonMs = 600_000
    const horizon = createStallCreditedRunTimeHorizon({
      baseDeadlineMs: T0 + 300_000,
      maxDurationMs: horizonMs,
      signal: new AbortController().signal,
    })
    const seamCfg: KovoEngineConfig = Object.defineProperties(
      { target: `${ORIGIN}/`, budgetUsd: 5 },
      Object.getOwnPropertyDescriptors(horizonEngineBounds(horizon, {})),
    )
    const cellStop = new AbortController()
    const cellHardStopMs = T0 + horizonMs
    const armed = armedCellConfig(
      seamCfg,
      { engineStop: { signal: cellStop.signal, deadlineMs: cellHardStopMs } },
      horizonMs,
    )
    assert.equal(armed.deadlineMs, T0 + 300_000)
    horizon.creditStall(stall(T0 + 1_000, 120_000))
    assert.equal(
      armed.deadlineMs,
      T0 + 420_000,
      'the credit reaches the engine live (no Turn-0 snapshot)',
    )
    horizon.creditStall(stall(T0 + 400_000, 280_000))
    assert.equal(
      armed.deadlineMs,
      computeV9DeadlineMs(cellHardStopMs - horizonMs, horizonMs),
      'never past the cell stop minus the wrap reserve',
    )
    assert.equal(armed.target, `${ORIGIN}/`)
    cellStop.abort('wall_clock')
    assert.equal(armed.signal?.aborted, true, 'the cell stop still reaches the engine signal')

    const unarmed = armedCellConfig(seamCfg, { engineStop: { signal: cellStop.signal } }, horizonMs)
    assert.equal(
      Object.getOwnPropertyDescriptor(unarmed, 'deadlineMs')?.get !== undefined,
      true,
      'an unarmed cell keeps the seam getter (never a spread copy)',
    )
  })
})
