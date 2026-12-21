/**
 * Root topology contract (Wave 4 + expensive-model forensics): `spawn_worker` defaults to `verify` (audit is an explicit
 * opt-in), unclaimed `kovo-board lead` hand-offs ride the per-turn footer (never a `finish_scan` hold), and live
 * sub-worker sizing follows the realized USD per agent-second (Harness Law #2) instead of a price-blind per-lane
 * constant — no model names anywhere.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  resolveBurnBoundMaxSubWorkers,
  resolveMaxSubWorkers,
} from '../src/server/core/budgets/run-safety-budgets-workload.ts'
import type { KovoConcurrencyTopology } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { SPAWN_WORKER_PI_TOOL } from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
  type RootWorkerSpec,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { SwarmLlmToolCall } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import {
  RUN_WORKER_CONCURRENCY_DEFAULTS,
  RUN_WORKER_CONCURRENCY_HARD_CEILINGS,
} from '../src/server/run-safety-budgets.ts'

const TABLES = { RUN_WORKER_CONCURRENCY_DEFAULTS, RUN_WORKER_CONCURRENCY_HARD_CEILINGS }
const NOW = 1_000_000
/** Realized USD per agent-second of a cheap model, and of one whose tokens cost 15x as much. */
const CHEAP_RATE = 0.0001
const PRICEY_RATE = CHEAP_RATE * 15

const call = (name: string, args: unknown): SwarmLlmToolCall => ({
  id: `c-${name}`,
  type: 'function',
  function: { name, arguments: JSON.stringify(args) },
})

interface Clock {
  spend: number
  sec: number
}

function harness(budgetUsd: number, windowSec: number, topology?: KovoConcurrencyTopology) {
  const board = new SwarmBoard(() => assert.fail('no truncation expected'))
  const launched: RootWorkerSpec[] = []
  const counters: string[] = []
  const clock: Clock = { spend: 0, sec: 0 }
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
    openFrontier: () => ({
      tier0Open: [
        {
          key: 'k-x',
          parentKey: null,
          method: 'GET',
          pathTemplate: '/x',
          oracleFamily: 'idor',
          handlerRef: null,
          attempts: 0,
          outcome: 'open',
        },
      ],
    }),
    sourceModulesProgress: () => ({ inspected: 0, total: 0, dirsTouched: 0, dirsTotal: 0 }),
    unprobedRouteFamilies: () => [],
    routeCoverage: () => ({
      unprovedLive2xxOps: [],
      routeStrataGaps: [],
      untouchedDirs: [],
      unprobedRoutes: [],
      notFoundOnlyRoutes: [],
      observedLivePrefixes: [],
      unprefixedNotFoundOnly: [],
      thrashRoutes: [],
    }),
    spendUsd: () => clock.spend,
    elapsedSec: () => clock.sec,
    counter: name => void counters.push(name),
  }
  const root = new RootOrchestrator({
    cfg: {
      budgetUsd,
      deadlineMs: NOW + windowSec * 1000,
      ...(topology ? { concurrencyTopology: topology } : {}),
    },
    board,
    host,
    rootId: 'root',
    now: () => NOW,
  })
  return { board, root, launched, counters, clock }
}

const text = (o: { kind: string; text?: string }): string =>
  o.kind === 'output' ? (o.text ?? '') : ''

describe('spawn_worker defaults to verify', () => {
  it('omitted mode launches a verify worker; explicit audit stays supported', async () => {
    assert.deepEqual((SPAWN_WORKER_PI_TOOL.parameters as { required: string[] }).required, [
      'area',
      'brief',
    ])
    const { root, launched } = harness(6, 1200)
    assert.match(
      text(await root.dispatch(call('spawn_worker', { area: 'src/a', brief: 'b' }))),
      /mode=verify/,
    )
    const audit = await root.dispatch(
      call('spawn_worker', { mode: 'audit', area: 'src/b', brief: 'b' }),
    )
    assert.match(text(audit), /mode=audit/)
    assert.deepEqual(
      launched.map(s => [s.workerId, s.mode]),
      [
        ['w1', 'verify'],
        ['w2', 'audit'],
      ],
    )
    const bad = await root.dispatch(
      call('spawn_worker', { mode: 'other', area: 'src/c', brief: 'b' }),
    )
    assert.match(text(bad), /mode \(audit \| verify\) is optional \(default verify\)/)
  })
})

describe('unclaimed board leads ride the footer, never a finish hold', () => {
  it('counts lead hand-offs no worker was spawned on; finish_scan is accepted on call #1', async () => {
    const { root, board, clock, counters } = harness(6, 1200)
    clock.spend = 1
    board.postLead('w9', 'src/claimed', 'already picked up')
    board.recordWorkerLifecycle('w8', { phase: 'spawned', mode: 'verify', area: 'src/claimed/sub' })
    board.postLead('w9', 'src/open', 'unprobed write path on items')
    assert.match(root.hostFacts(), / board_leads_unclaimed=1 tier0_open=1 /)
    // `verified` at confirmed=0 with an unclaimed lead and an unattempted tier-0 row: an advisory label, accepted.
    const out = await root.dispatch(call('finish_scan', { disposition: 'verified', summary: 's' }))
    assert.deepEqual(out, { kind: 'finished', disposition: 'verified', summary: 's' })
    assert.ok(
      !counters.some(c => c.startsWith('root.finish.verified_refused_')),
      counters.join(','),
    )
    assert.ok(!counters.includes('root.finish.refused_tier0_unattempted'), counters.join(','))
  })

  it('omits the segment when every lead was claimed', () => {
    const { root, board } = harness(6, 1200)
    board.postLead('w9', 'src/claimed', 'already picked up')
    board.recordWorkerLifecycle('w8', { phase: 'spawned', mode: 'verify', area: 'src/claimed' })
    assert.doesNotMatch(root.hostFacts(), /board_leads_unclaimed=/)
  })
})

describe('burn-rate lane sizing (no model names)', () => {
  // A 64-agent host: $6 opens 40 lanes under a 63-child ceiling.
  const topology = resolveMaxSubWorkers(undefined, 6, 64, TABLES)
  const runway = { budgetLeftUsd: 6, secondsLeft: 1200 }

  it('widens past the opening wave for a cheap realized burn (unmeasured keeps the opening wave)', () => {
    assert.deepEqual([topology.maxChildren, topology.ceilingChildren], [40, 63])
    const cheap = resolveBurnBoundMaxSubWorkers(
      topology,
      { kind: 'measured', usdPerAgentSec: CHEAP_RATE },
      runway,
    )
    // $6 / ($0.0001/s * 1200 s) = 50 agents: 49 lanes.
    assert.deepEqual(cheap, { maxChildren: 49, bound: 'burn_rate' })
    assert.deepEqual(resolveBurnBoundMaxSubWorkers(topology, { kind: 'unmeasured' }, runway), {
      maxChildren: 40,
      bound: 'topology',
    })
  })

  it('sizes a 15x-priced burn on a $6 budget down to focused depth (<= 4 lanes)', () => {
    const pricey = resolveBurnBoundMaxSubWorkers(
      topology,
      { kind: 'measured', usdPerAgentSec: PRICEY_RATE },
      runway,
    )
    assert.equal(pricey.bound, 'burn_rate')
    assert.ok(pricey.maxChildren >= 1 && pricey.maxChildren <= 4, String(pricey.maxChildren))
  })

  it('never overrides an operator explicit topology or an unbounded runway', () => {
    const pinned = resolveMaxSubWorkers({ explicitOverride: 9 }, 6, 64, TABLES)
    const burn = { kind: 'measured', usdPerAgentSec: PRICEY_RATE } as const
    assert.equal(resolveBurnBoundMaxSubWorkers(pinned, burn, runway).maxChildren, 8)
    const open = { budgetLeftUsd: null, secondsLeft: 1200 }
    assert.equal(resolveBurnBoundMaxSubWorkers(topology, burn, open).maxChildren, 40)
  })

  it('never sizes a granted swarm down to a solo Root (one short Root turn over a long window)', () => {
    // A ~0.4s first Root turn extrapolated over 745s on $5 affords "1 agent": burn sizing keeps one lane.
    const burn = { kind: 'measured', usdPerAgentSec: 0.00625 } as const
    const lone = resolveBurnBoundMaxSubWorkers(topology, burn, {
      budgetLeftUsd: 5,
      secondsLeft: 745,
    })
    assert.deepEqual(lone, { maxChildren: 1, bound: 'burn_rate' })
    const solo = resolveMaxSubWorkers({ explicitOverride: 1 }, 6, 64, TABLES)
    assert.equal(solo.maxChildren, 0)
  })

  it('the Root refuses spawns past the realized-burn bound with raw facts', async () => {
    const { root, clock, counters } = harness(6, 1200)
    // The Root alone ran 130s (past the 120 agent-second warm-up) at the pricey per-agent rate before its fan-out.
    clock.sec = 130
    clock.spend = PRICEY_RATE * 130
    const outs: string[] = []
    for (const area of ['a', 'b', 'c', 'd', 'e'])
      outs.push(text(await root.dispatch(call('spawn_worker', { area, brief: 'x' }))))
    const spawned = outs.filter(o => o.startsWith('spawned'))
    assert.ok(spawned.length >= 1 && spawned.length <= 4, outs.join('\n'))
    assert.match(
      outs.at(-1) ?? '',
      /spawn_worker refused: .*burn-rate sized: usd_per_agent_sec=0\.00150 /,
    )
    assert.ok(counters.includes('root.spawn.refused_burn_rate'))
    assert.match(root.hostFacts(), new RegExp(`max_children=${spawned.length} `))
  })
})
