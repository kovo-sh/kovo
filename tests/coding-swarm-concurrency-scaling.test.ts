/**
 * Gate-0 swarm concurrency scaling (FLASH-SCALE-EXEC-2): no static concurrency cage sizes the Root Agent's swarm.
 *   - The opening wave is the USD budget's lanes under the host-memory agent ceiling (no `maxScaled = 28`, no
 *     `secPerInitialLane = 80` clamping a $15 / 810 s scan to 9 lanes).
 *   - The realized per-agent burn WIDENS a cheap model's swarm 1x/2x/4x with its budget (never `refused_burn_rate`)
 *     and NARROWS an expensive one inside `budgetUsd`; the host ceiling stops widening (`agent_ceiling`).
 *   - The burn meter warms up before it sizes anything (a cold Root Turn 0 never under-sizes the opening wave).
 *   - Budgeted runs carry no `4 turns/s` global turn clause (single-sourced `resolveSwarmGlobalTurnCeiling`).
 *   - `KOVO_WORKER_CONCURRENCY`, CLI `--worker-concurrency` and realistic-bench `--max-duration-ms` /
 *     `--worker-concurrency` reach `Execution` / the Root topology (real-process CLI spawns included).
 * Hermetic, < 5 s: no network, no LLM, no Docker.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { totalmem } from 'node:os'
import { resolve } from 'node:path'
import { describe, it } from 'node:test'

import {
  resolveBurnBoundMaxSubWorkers,
  resolveMaxSubWorkers,
  resolveSwarmAgentHostCeiling,
  resolveV9GlobalTurnBudget,
  RUN_WORKER_CONCURRENCY_DEFAULTS,
  RUN_WORKER_CONCURRENCY_HARD_CEILINGS,
  SWARM_AGENT_HOST_MEMORY_BOUNDS,
  V9_GLOBAL_TURN_BUDGET_HARD_CEILINGS,
} from '../src/server/core/budgets/run-safety-budgets-workload.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
  type RootWorkerSpec,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { SwarmLlmToolCall } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import { resolveSwarmGlobalTurnCeiling } from '../src/server/engine/coding-swarm/turn-ceiling.ts'
import { sessionSeamRunFields } from '../src/server/orchestration/run-session-turn-sources.ts'
import {
  parseRealisticArgs,
  realisticExecutionRunOptions,
} from '../scripts/benchmark-realistic-args.ts'
import { cliExecutionConcurrencyOptions, parseCliArgs } from '../scripts/cli.ts'

const TABLES = { RUN_WORKER_CONCURRENCY_DEFAULTS, RUN_WORKER_CONCURRENCY_HARD_CEILINGS }
const GIB = 1024 ** 3
/** Realized DeepSeek-Flash-class burn: $0.01 per worker-minute, as USD per agent-second. */
const FLASH_USD_PER_AGENT_SEC = 0.01 / 60
const CLOCK_SEC = 810
const NOW = 1_000_000

describe('opening wave: budget lanes under the host-memory agent ceiling', () => {
  it('a $15 / 810 s scan opens 100 lanes (never the old min(28, 100, 810/80) = 10)', () => {
    const open = resolveMaxSubWorkers(undefined, 15, 128, TABLES)
    assert.deepEqual(open, {
      maxAgents: 101,
      maxChildren: 100,
      ceilingChildren: 127,
      source: 'scaled',
      clamped: false,
    })
    assert.ok(open.maxChildren > 28)
    assert.ok(!('maxScaled' in RUN_WORKER_CONCURRENCY_DEFAULTS))
    assert.ok(!('secPerInitialLane' in RUN_WORKER_CONCURRENCY_DEFAULTS))
  })

  it('the physical ceiling derives from host memory, never a bare count', () => {
    const perAgent = SWARM_AGENT_HOST_MEMORY_BOUNDS.bytesPerAgent
    assert.equal(resolveSwarmAgentHostCeiling(16 * GIB), Math.floor((16 * GIB) / perAgent))
    assert.equal(resolveSwarmAgentHostCeiling(64 * GIB), 4 * resolveSwarmAgentHostCeiling(16 * GIB))
    assert.equal(resolveSwarmAgentHostCeiling(0), 1)
    assert.equal(resolveSwarmAgentHostCeiling(Number.NaN), 1)
    const clamped = resolveMaxSubWorkers(undefined, 15, 21, TABLES)
    assert.deepEqual(
      [clamped.maxChildren, clamped.ceilingChildren, clamped.clamped],
      [20, 20, true],
    )
  })
})

describe('burn-rate sizing widens a cheap swarm and narrows an expensive one', () => {
  const runway = (budgetLeftUsd: number) => ({ budgetLeftUsd, secondsLeft: CLOCK_SEC })

  it('cheap Flash widens 1x / 2x / 4x with its budget, past the opening wave, as `burn_rate`', () => {
    const widths = [3.75, 7.5, 15].map(usd => {
      const topology = resolveMaxSubWorkers(undefined, usd, 512, TABLES)
      const live = resolveBurnBoundMaxSubWorkers(
        topology,
        { kind: 'measured', usdPerAgentSec: FLASH_USD_PER_AGENT_SEC },
        runway(usd),
      )
      assert.equal(live.bound, 'burn_rate')
      assert.ok(live.maxChildren > topology.maxChildren, `${usd}: ${live.maxChildren}`)
      // The widened swarm still fits the budget over the remaining window.
      const agents = live.maxChildren + 1
      assert.ok(agents * FLASH_USD_PER_AGENT_SEC * CLOCK_SEC <= usd)
      return live.maxChildren
    })
    assert.deepEqual(widths, [26, 54, 110])
    assert.ok(widths[1]! >= 2 * widths[0]! && widths[2]! >= 2 * widths[1]!)
    assert.ok(widths[2]! > 28)
  })

  it('a 15x-priced burn narrows safely within budgetUsd', () => {
    const topology = resolveMaxSubWorkers(undefined, 15, 512, TABLES)
    const rate = FLASH_USD_PER_AGENT_SEC * 15
    const live = resolveBurnBoundMaxSubWorkers(
      topology,
      { kind: 'measured', usdPerAgentSec: rate },
      runway(15),
    )
    assert.deepEqual(live, { maxChildren: 6, bound: 'burn_rate' })
    assert.ok((live.maxChildren + 1) * rate * CLOCK_SEC <= 15)
  })

  it('widening stops at the host agent ceiling; an explicit override is never re-sized', () => {
    const burn = { kind: 'measured', usdPerAgentSec: FLASH_USD_PER_AGENT_SEC } as const
    // Late in a $3 run: $2.50 left over 100 s at Flash burn affords 150 agents.
    const late = { budgetLeftUsd: 2.5, secondsLeft: 100 }
    const full = resolveMaxSubWorkers(undefined, 3, 21, TABLES)
    assert.deepEqual(resolveBurnBoundMaxSubWorkers(full, burn, late), {
      maxChildren: 20,
      bound: 'topology',
    })
    const roomy = resolveMaxSubWorkers(undefined, 3, 40, TABLES)
    assert.equal(roomy.maxChildren, 20)
    assert.deepEqual(resolveBurnBoundMaxSubWorkers(roomy, burn, late), {
      maxChildren: 39,
      bound: 'agent_ceiling',
    })
    const pinned = resolveMaxSubWorkers({ explicitOverride: 4 }, 15, 512, TABLES)
    assert.deepEqual(resolveBurnBoundMaxSubWorkers(pinned, burn, runway(15)), {
      maxChildren: 3,
      bound: 'topology',
    })
  })
})

const call = (name: string, args: unknown): SwarmLlmToolCall => ({
  id: `c-${name}`,
  type: 'function',
  function: { name, arguments: JSON.stringify(args) },
})

const text = (o: { kind: string; text?: string }): string =>
  o.kind === 'output' ? (o.text ?? '') : ''

function rootHarness(budgetUsd: number) {
  const board = new SwarmBoard(() => assert.fail('no truncation expected'))
  const launched: RootWorkerSpec[] = []
  const counters: string[] = []
  const clock = { spend: 0, sec: 0 }
  const host: RootOrchestrationHost = {
    launch: spec => void launched.push(spec),
    isRunning: id => launched.some(s => s.workerId === id),
    stopWorker: () => 'not_running',
    activeChildren: () => launched.length,
    uncollectedReports: () => 0,
    activeWorkerFacts: () => [],
    waitForWorkers: async () => ({ text: '{}', reports: 0, openLeads: 0 }),
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: { notApplicable: 0, gap: 0, transient: 0 },
      lastByWorker: new Map(),
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    openFrontier: () => ({ tier0Open: [] }),
    sourceModulesProgress: () => ({ inspected: 0, total: 0 }),
    spendUsd: () => clock.spend,
    elapsedSec: () => clock.sec,
    counter: name => void counters.push(name),
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd, deadlineMs: NOW + CLOCK_SEC * 1000 },
    board,
    host,
    rootId: 'root',
    now: () => NOW + clock.sec * 1000,
  })
  const spawn = async (n: number): Promise<string[]> => {
    const outs: string[] = []
    for (let i = 0; i < n; i += 1) {
      const area = `src/area-${launched.length + 1}`
      outs.push(text(await root.dispatch(call('spawn_worker', { area, brief: 'x' }))))
    }
    return outs
  }
  return { root, launched, counters, clock, spawn }
}

describe('Root Agent: warm-up gated burn meter + live widening', () => {
  it('a cold expensive Root Turn 0 never under-sizes the opening wave; warm cheap burn widens past it', async () => {
    const h = rootHarness(15)
    const opening = h.root.topology.maxChildren
    const hostChildren = resolveSwarmAgentHostCeiling(totalmem()) - 1
    assert.equal(opening, Math.min(100, hostChildren))
    // Cold Root Turn 0: 10 s alone at a 30x-Flash rate. Measured, it would afford only ~3 agents.
    h.clock.sec = 10
    h.clock.spend = FLASH_USD_PER_AGENT_SEC * 30 * 10
    const wave = Math.min(opening, 12)
    const first = await h.spawn(wave)
    assert.ok(
      first.every(o => o.startsWith('spawned')),
      first.join('\n'),
    )
    assert.ok(!h.counters.includes('root.spawn.refused_burn_rate'))
    // 60 s later at `wave` agents (Root + wave - 1 children at the last sample) the meter is warm
    // (10 + 60 * wave agent-seconds) and the realized rate is Flash.
    h.clock.sec = 70
    h.clock.spend = FLASH_USD_PER_AGENT_SEC * (10 + 60 * wave)
    // ~$14.88 left over 740 s at $0.01/agent-min affords 120 agents: the host ceiling may bind first.
    const target = Math.min(119, hostChildren)
    const more = await h.spawn(target - wave)
    assert.ok(
      more.every(o => o.startsWith('spawned')),
      more.join('\n'),
    )
    assert.equal(h.launched.length, target)
    assert.ok(!h.counters.includes('root.spawn.refused_burn_rate'), h.counters.join(','))
    if (target > opening) assert.ok(h.counters.includes('root.spawn.burn_widened'))
    if (hostChildren > 28) assert.ok(h.launched.length > 28)
    const refused = await h.spawn(1)
    assert.match(
      refused[0] ?? '',
      new RegExp(`spawn_worker refused: active_children=${target} max_children=${target}`),
    )
  })

  it('a warm expensive burn refuses past its funded width with `refused_burn_rate`', async () => {
    const h = rootHarness(15)
    const rate = FLASH_USD_PER_AGENT_SEC * 15
    h.clock.sec = 130
    h.clock.spend = rate * 130
    const outs = await h.spawn(10)
    const spawned = outs.filter(o => o.startsWith('spawned')).length
    // $14.67 left over 680 s at $0.15/agent-min affords 8 agents: 7 lanes.
    assert.equal(spawned, Math.min(7, h.root.topology.ceilingChildren))
    assert.ok(h.counters.includes('root.spawn.refused_burn_rate'))
    assert.match(outs.at(-1) ?? '', /burn-rate sized: usd_per_agent_sec=0\.00250 /)
  })
})

describe('global turn ceiling: no `4 turns/s` clause on budgeted runs', () => {
  it('a $5 / 810 s run gets its 5000 USD-scaled turns (the old clause clipped it to 3240)', () => {
    const direct = resolveV9GlobalTurnBudget({ maxDurationMs: CLOCK_SEC * 1000, budgetUsd: 5 })
    assert.deepEqual(
      [direct.maxTurns, direct.source, direct.truncated],
      [5000, 'budget_scaled', false],
    )
    const ceiling = resolveSwarmGlobalTurnCeiling({
      maxDurationMs: CLOCK_SEC * 1000,
      deadlineMs: NOW + CLOCK_SEC * 1000,
      nowMs: NOW,
      budgetUsd: 5,
    })
    assert.equal(ceiling.maxTurns, 5000)
    const big = resolveV9GlobalTurnBudget({ maxDurationMs: 60_000, budgetUsd: 50 })
    assert.deepEqual(
      [big.maxTurns, big.truncated],
      [V9_GLOBAL_TURN_BUDGET_HARD_CEILINGS.maxTurns, true],
    )
  })
})

describe('operator concurrency / duration wiring', () => {
  const session = {
    graph: { broker: {} },
    assignment: { id: 'asg-1' },
    fsSentinel: undefined,
  } as never
  const counts = { approvedHosts: () => 1, mountedRepos: () => 0 }

  it('KOVO_WORKER_CONCURRENCY pins the Root topology; the explicit option wins; absent => scaled', () => {
    const fromEnv = sessionSeamRunFields(session, {
      ...counts,
      env: { KOVO_WORKER_CONCURRENCY: '3' },
    })
    assert.deepEqual(fromEnv.concurrencyTopology, { explicitOverride: 3 })
    const explicit = sessionSeamRunFields(session, {
      ...counts,
      explicitOverride: 5,
      env: { KOVO_WORKER_CONCURRENCY: '3' },
    })
    assert.deepEqual(explicit.concurrencyTopology, { explicitOverride: 5 })
    assert.deepEqual(sessionSeamRunFields(session, { ...counts, env: {} }).concurrencyTopology, {})
  })

  it('CLI --worker-concurrency reaches the Execution options (absent => budget-scaled)', () => {
    const base = ['scan', '--origin', 'http://127.0.0.1:9']
    const pinned = parseCliArgs([...base, '--worker-concurrency', '4'])
    assert.deepEqual(cliExecutionConcurrencyOptions(pinned), { workerConcurrencyOverride: 4 })
    assert.deepEqual(cliExecutionConcurrencyOptions(parseCliArgs(base)), {})
    assert.throws(
      () => parseCliArgs([...base, '--worker-concurrency', '0']),
      /--worker-concurrency/,
    )
  })

  it('realistic-bench --max-duration-ms / --worker-concurrency reach the Execution options', () => {
    const args = parseRealisticArgs(
      ['--max-duration-ms', '900000', '--worker-concurrency', '5'],
      {},
    )
    assert.deepEqual(realisticExecutionRunOptions(args), {
      maxDurationMs: 810_000,
      workerConcurrencyOverride: 5,
    })
    assert.equal(args.workerConcurrency, 5)
    assert.deepEqual(realisticExecutionRunOptions(parseRealisticArgs([], {})), {})
  })

  it('the real CLI processes advertise and validate the flags end to end', () => {
    const node = (script: string, args: string[]) =>
      spawnSync(
        process.execPath,
        [
          '--disable-proto=delete',
          '--enable-experimental-regexp-engine-on-excessive-backtracks',
          '--regexp-backtracks-before-fallback=10000',
          resolve(import.meta.dirname, '..', script),
          ...args,
        ],
        { encoding: 'utf8', timeout: 20_000, env: { ...process.env, KOVO_DATA_DIR: undefined } },
      )
    const help = node('scripts/cli.ts', ['--help'])
    assert.equal(help.status, 0, help.stderr)
    assert.match(help.stdout, /--worker-concurrency <n>/)
    const bad = node('scripts/cli.ts', ['scan', '--worker-concurrency', '99'])
    assert.notEqual(bad.status, 0)
    assert.match(bad.stderr, /Invalid --worker-concurrency value "99"/)
    const bench = node('scripts/benchmark-realistic.ts', ['--help'])
    assert.equal(bench.status, 0, bench.stderr)
    assert.match(bench.stdout, /--max-duration-ms <n>/)
    assert.match(bench.stdout, /pins\s+the Root Agent to n total agents/)
  })
})
