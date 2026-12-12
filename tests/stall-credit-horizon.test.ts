/**
 * Clamp-inner `RunTimeHorizon` (Council #56 M4a): a provider-stall credit never pushes the engine deadline past the
 * run's operator wall-clock stop.
 *
 *   1. the ledger credits only the headroom under `hardStopMs - wrapReserveMs`, reporting the withheld rest
 *      (`clampedMs`, the horizon's `onCreditClamped` truncation telemetry) instead of dropping it silently;
 *   2. the live seam's hard stop (`computeV9RunHardStop`) sits exactly one `computeV9DeadlineMs` wrap reserve past
 *      the run's base deadline;
 *   3. the real coordinator engine under a fault-injected `+135s` stall credit trips `deadline` and drains BEFORE the
 *      outer wall-clock timer fires (`stop.deadline === 1`, `stop.upstream_aborted === 0`); the same run over an
 *      unclamped horizon is cut by the outer timer (`upstream_aborted`), the failure class this guards;
 *   4. an armed arena cell hands the engine a LIVE deadline getter (never a Turn-0 spread snapshot) clamped inside
 *      the cell's wall-clock stop minus the wrap reserve.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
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
import { computeV9DeadlineMs, computeV9RunHardStop } from '../src/server/engine/live-adapters.ts'
import {
  createProviderStallCreditLedger,
  innerDeadlineCeilingMs,
  type ProviderStallCreditGrant,
  type RunHardStop,
} from '../src/server/engine/provider-stall-credit.ts'
import { resolveProviderStallCreditCeilingMs } from '../src/server/run-safety-budgets.ts'
import { armedCellConfig } from '../scripts/lib/arena-race-cell.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testCreditCeilingHardStop } from './helpers/synth-turn-driver.ts'

const ORIGIN = 'http://127.0.0.1:9'
const STALL_MS = 135_000

/** One discarded provider attempt of `ms` ending at `endedAtMs` (a provider outage the ledger credits). */
const stall = (endedAtMs: number, ms: number) => ({
  failureKind: 'stall' as const,
  status: null,
  startedAtMs: endedAtMs - ms,
  endedAtMs,
})

describe('clamp-inner stall-credit ledger', () => {
  it('credits only the headroom under hardStopMs - wrapReserveMs and reports the withheld rest', () => {
    const T0 = 1_000_000
    const hardStop: RunHardStop = { hardStopMs: T0 + 120_000, wrapReserveMs: 15_000 }
    const ledger = createProviderStallCreditLedger({
      baseDeadlineMs: T0 + 60_000,
      maxDurationMs: 3_600_000,
      hardStop,
    })
    const first = ledger.credit(stall(T0 + 10_000, STALL_MS))
    assert.deepEqual(
      [first?.creditedMs, first?.clampedMs, first?.hardStopMs, first?.effectiveDeadlineMs],
      [45_000, 90_000, T0 + 120_000, T0 + 105_000],
    )
    assert.equal(ledger.effectiveDeadlineMs(), innerDeadlineCeilingMs(hardStop))
    const second = ledger.credit(stall(T0 + 400_000, 30_000))
    assert.deepEqual([second?.creditedMs, second?.clampedMs], [0, 30_000])
    assert.equal(ledger.effectiveDeadlineMs(), T0 + 105_000, 'never past the hard stop')
  })

  it('a base deadline already past the hard-stop ceiling is pulled inside it', () => {
    const ledger = createProviderStallCreditLedger({
      baseDeadlineMs: 200_000,
      maxDurationMs: 600_000,
      hardStop: { hardStopMs: 150_000, wrapReserveMs: 15_000 },
    })
    assert.equal(ledger.effectiveDeadlineMs(), 135_000)
  })

  it('the horizon emits onCreditClamped only for withheld credit', () => {
    const clamped: ProviderStallCreditGrant[] = []
    const horizon = createStallCreditedRunTimeHorizon({
      baseDeadlineMs: 60_000,
      maxDurationMs: 3_600_000,
      hardStop: { hardStopMs: 100_000, wrapReserveMs: 10_000 },
      signal: new AbortController().signal,
      onCreditClamped: grant => clamped.push(grant),
    })
    // R1 (pmr-82f77b798cc2): the hard stop is ledger input, not a horizon field (no production reader).
    assert.equal(Object.hasOwn(horizon, 'hardStopMs'), false)
    horizon.creditStall(stall(10_000, 20_000)) // 20s of 30s headroom: nothing withheld
    assert.equal(clamped.length, 0)
    assert.equal(horizon.deadlineMs, 80_000)
    horizon.creditStall(stall(200_000, STALL_MS))
    assert.deepEqual(
      clamped.map(g => [g.creditedMs, g.clampedMs]),
      [[10_000, 125_000]],
    )
    assert.equal(horizon.deadlineMs, 90_000)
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
      }),
      postSourceLead: () => {},
    },
    vault: { listTemplates: () => [], roleDenialCount: () => 0 },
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
 * wall-clock timer aborts the run upstream at `startedAt + 5s`, exactly like the arena cell / CLI hard stop.
 */
async function runStalledEngine(
  timers: TimerMock,
  hardStopOf: (startedAt: number, maxDurationMs: number) => RunHardStop,
) {
  timers.enable({ apis: ['setTimeout', 'Date'], now: 1_000_000 })
  const startedAt = Date.now()
  const maxDurationMs = 5_000
  const hardStop = hardStopOf(startedAt, maxDurationMs)
  const outer = new AbortController()
  const outerTimer = setTimeout(
    () => outer.abort('wall_clock'),
    startedAt + maxDurationMs - Date.now(),
  )
  const clamped: ProviderStallCreditGrant[] = []
  const horizon = createStallCreditedRunTimeHorizon({
    baseDeadlineMs: computeV9DeadlineMs(startedAt, maxDurationMs),
    maxDurationMs,
    hardStop,
    signal: outer.signal,
    onCreditClamped: grant => clamped.push(grant),
  })
  let childCalled = false
  const { rt, counters } = runtime(
    stallingLlm(() => {
      if (childCalled) return
      childCalled = true
      horizon.creditStall(stall(Date.now(), STALL_MS)) // fault-injected discarded provider wait
    }),
  )
  const cfg: KovoEngineConfig = Object.defineProperties(
    { target: `${ORIGIN}/`, budgetUsd: 50, concurrencyTopology: { explicitOverride: 2 } },
    Object.getOwnPropertyDescriptors(horizonEngineBounds(horizon, {})),
  )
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
  return { counters, clamped, horizon, startedAt }
}

describe('coordinator engine under a +135s stall credit', () => {
  it('clamp-inner: trips deadline and drains before the outer wall-clock abort', async t => {
    const { counters, clamped, horizon, startedAt } = await runStalledEngine(
      t.mock.timers,
      computeV9RunHardStop,
    )
    assert.equal(counters.get('coding_swarm.stop.deadline'), 1)
    assert.equal(counters.get('coding_swarm.stop.upstream_aborted') ?? 0, 0)
    assert.equal(counters.get('coding_swarm.stop_gate.deadline'), 1)
    assert.equal(counters.get('coding_swarm.stop_gate.upstream_aborted') ?? 0, 0)
    assert.equal(clamped[0]?.hardStopMs, startedAt + 5_000)
    assert.equal(
      horizon.deadlineMs,
      computeV9DeadlineMs(startedAt, 5_000),
      'clamped inside the hard stop',
    )
    // The registered ceiling (clamped to the 5s run) admits 5s of the 135s wait; the hard stop withholds all of it.
    assert.deepEqual(
      clamped.map(g => [g.creditedMs, g.clampedMs]),
      [[0, resolveProviderStallCreditCeilingMs(5_000)]],
      'the withheld credit is reported, never dropped',
    )
  })

  it('control: an unclamped +135s credit outlives the outer timer and is cut as upstream_aborted', async t => {
    const { counters, horizon, startedAt } = await runStalledEngine(t.mock.timers, (s, d) =>
      testCreditCeilingHardStop(computeV9DeadlineMs(s, d)),
    )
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
      hardStop: testCreditCeilingHardStop(T0 + 300_000),
      signal: new AbortController().signal,
      onCreditClamped: () => undefined,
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
