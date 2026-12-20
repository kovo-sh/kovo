/**
 * C64 W0 preflight + C87 M2 runway (< 5s, $0): seeded-session liveness read off the `$0` floor's sends before the
 * Root's first LLM turn, raw unthresholded per-persona 401 counts in the Root's per-turn footer, and no runway hold:
 * an UNMEASURED (`proves_run=0`) or measured `finish_scan` is accepted on its first valid call.
 *
 *   (1) pre-LLM `$0` fact: the RootOrchestrator (built after the floor, before turn 0) counts
 *       `root.preflight.seeded_sessions_<dead|live|unobserved>` from the attested authenticated personas' sends;
 *   (2) the footer lists EVERY authenticated persona's raw `n401/sends` once any 401 landed (1/1 included: no
 *       minimum-sends or share threshold hides an early session expiry);
 *   (3) the deleted runway cage stays deleted: call #1 is accepted with runway left on a dead, live or unobserved
 *       seeded-session manifest, measured or not (no `root.finish.accepted_*` release, no tier-0 refusal).
 *   (4) the planner's Phase-0 `transport_dead` rows (`RunGraph.priorQuarantine`) drive the `$0` origin preflight and
 *       the v9 breaker seed: a 401 / 403 root stays live and probeable, only a wire-timeout tarpit pre-trips.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  authenticatedPersonaSends,
  renderPersonaAuth401Counts,
  seededSessionLiveness,
} from '../src/server/engine/coding-swarm/persona-auth-401-rate.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { tallyLedgerSend } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import { createSwarmRunLedger } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { OriginBudgetBreaker } from '../src/server/boundary/transport/origin-budget-breaker.ts'
import type { Phase0DeadHostRecord } from '../src/server/discovery/providers/phase0/types.ts'
import {
  seedV9BreakerFromTransportDeadOrigins,
  v9TransportDeadOrigins,
} from '../src/server/engine/live-seam-helpers.ts'
import { classifyPreflightTargetHealth } from '../src/server/orchestration/preflight-target-health.ts'
import {
  ExecReconPlanner,
  type ExecReconPlannerHost,
} from '../src/server/orchestration/planner/exec-recon-planner.ts'

const NOW = 1_000_000
const PERSONAS = [
  { id: 'alice', authenticated: true },
  { id: 'bob', authenticated: true },
  { id: 'anonymous', authenticated: false },
]

type Ledger = ReturnType<typeof createSwarmRunLedger>

const sends = (ledger: Ledger, persona: string, statuses: number[]): void => {
  for (const status of statuses) tallyLedgerSend(ledger, persona, status)
}

function harness(ledger: Ledger, o: { proves?: number } = {}) {
  const state = { spend: 2, proves: o.proves ?? 0 }
  const counters: string[] = []
  const host: RootOrchestrationHost = {
    launch: () => assert.fail('no launch expected'),
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => 0,
    uncollectedReports: () => 0,
    activeWorkerFacts: () => [],
    waitForWorkers: async () => ({ text: '{}', reports: 0, openLeads: 0 }),
    provesRun: () => ({ authz: state.proves, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: { notApplicable: 0, gap: 0, transient: 0 },
      lastByWorker: new Map(),
    }),
    forbiddenShare: () => ({ forbidden: ledger.sends403, sends: ledger.sends }),
    authenticatedPersonaSends: () => authenticatedPersonaSends(ledger.sendsByPersona, PERSONAS),
    personaExchanges: () => [],
    openFrontier: () => ({
      tier0Open: Array.from({ length: 4 }, (_, i) => ({
        key: `k${i}`,
        parentKey: null,
        method: 'GET',
        pathTemplate: `/api/o${i}`,
        oracleFamily: 'idor',
        handlerRef: null,
        attempts: 0,
        outcome: 'open' as const,
      })),
    }),
    sourceModulesProgress: () => ({ inspected: 0, total: 0, dirsTouched: 0, dirsTotal: 0 }),
    unprobedRouteFamilies: () => [],
    routeCoverage: () => ({
      unprovedLive2xxOps: [],
      routeStrataGaps: [],
      untouchedDirs: [],
      unprobedRoutes: [],
      notFoundOnlyRoutes: [],
      thrashRoutes: [],
    }),
    spendUsd: () => state.spend,
    elapsedSec: () => 120,
    counter: name => void counters.push(name),
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 10, deadlineMs: NOW + 900_000, concurrencyTopology: { explicitOverride: 1 } },
    board: new SwarmBoard(() => {}),
    host,
    rootId: 'root',
    now: () => NOW,
  })
  const finish = () =>
    root.dispatch({
      id: 'f',
      type: 'function',
      function: {
        name: 'finish_scan',
        arguments: JSON.stringify({ disposition: 'inconclusive', summary: 'done' }),
      },
    })
  return { root, state, counters, finish }
}

const ACCEPTED = { kind: 'finished', disposition: 'inconclusive', summary: 'done' } as const

describe('(1) pre-LLM $0 seeded-session liveness', () => {
  it('classifies the floor sends of the attested authenticated personas, never the anonymous one', () => {
    const dead = createSwarmRunLedger()
    sends(dead, 'alice', [401, 401])
    sends(dead, 'bob', [401])
    sends(dead, 'anonymous', [200, 200])
    assert.equal(
      seededSessionLiveness(authenticatedPersonaSends(dead.sendsByPersona, PERSONAS)),
      'dead',
    )
    const live = createSwarmRunLedger()
    sends(live, 'alice', [401, 401, 401])
    sends(live, 'bob', [401, 404])
    assert.equal(
      seededSessionLiveness(authenticatedPersonaSends(live.sendsByPersona, PERSONAS)),
      'live',
    )
    const none = createSwarmRunLedger()
    sends(none, 'anonymous', [401])
    assert.equal(
      seededSessionLiveness(authenticatedPersonaSends(none.sendsByPersona, PERSONAS)),
      'unobserved',
    )
  })

  it('counts root.preflight.seeded_sessions_<kind> when the Root is built, before any LLM turn or spend', () => {
    const ledger = createSwarmRunLedger()
    sends(ledger, 'alice', [401])
    const { counters } = harness(ledger)
    assert.deepEqual(counters, ['root.preflight.seeded_sessions_dead'])
    assert.deepEqual(harness(createSwarmRunLedger()).counters, [
      'root.preflight.seeded_sessions_unobserved',
    ])
  })
})

describe('(2) raw unthresholded per-persona 401 counts in the per-turn footer', () => {
  it('lists every authenticated persona once any 401 landed, a single 1/1 expiry included', () => {
    const ledger = createSwarmRunLedger()
    sends(ledger, 'bob', [200, 200, 200])
    const { root } = harness(ledger)
    assert.doesNotMatch(root.hostFacts(), /persona_401=/, 'no 401 yet: every count is 0')
    sends(ledger, 'alice', [401])
    assert.match(root.hostFacts(), / persona_401=alice:1\/1,bob:0\/3( |$)/)
    sends(ledger, 'anonymous', [401, 401])
    assert.match(
      root.hostFacts(),
      / persona_401=alice:1\/1,bob:0\/3( |$)/,
      'anonymous never listed',
    )
    assert.equal(renderPersonaAuth401Counts([]), '')
  })
})

describe('(3) no runway hold: the first finish_scan is accepted on any seeded-session manifest', () => {
  const noCage = (counters: readonly string[]): void =>
    assert.ok(
      !counters.some(
        c => c.startsWith('root.finish.accepted_') || c === 'root.finish.refused_tier0_unattempted',
      ),
      counters.join(','),
    )

  it('accepts call #1 with zero proves and runway left: dead, live and unobserved manifests alike', async () => {
    for (const statuses of [[401, 401, 401], [401, 200], []]) {
      const ledger = createSwarmRunLedger()
      sends(ledger, 'alice', statuses)
      const h = harness(ledger)
      assert.deepEqual(await h.finish(), ACCEPTED, statuses.join(','))
      assert.equal(h.root.disposition, 'inconclusive')
      noCage(h.counters)
    }
  })

  it('a measured run with dead sessions and open tier-0 rows is accepted on call #1 too', async () => {
    const ledger = createSwarmRunLedger()
    sends(ledger, 'alice', [401])
    const h = harness(ledger, { proves: 2 })
    assert.match(h.root.hostFacts(), / tier0_open=4 /)
    assert.deepEqual(await h.finish(), ACCEPTED)
    noCage(h.counters)
  })
})

describe('(4) Phase-0 transport_dead rows drive the $0 preflight and breaker seed; 401 / 403 roots stay live', () => {
  const WALLED = 'https://walled.example.test'
  const FORBIDDEN = 'https://forbidden.example.test'
  const TARPIT = 'https://tarpit.example.test'
  const REFUSED = 'https://refused.example.test'
  const approved = [WALLED, FORBIDDEN, TARPIT, REFUSED]

  function plannerRows(dead: readonly Phase0DeadHostRecord[]) {
    const host = { storage: {}, active: new Map(), coordinator: new Map() }
    const planner = new ExecReconPlanner(host as unknown as ExecReconPlannerHost)
    const record = (
      planner as unknown as {
        recordPhase0TransportDead: (id: string, d: typeof dead, a: ReadonlySet<string>) => void
      }
    ).recordPhase0TransportDead.bind(planner)
    record('run-pf', dead, new Set(approved))
    return planner.transportDeadOrigins('run-pf')
  }

  const PHASE0 = [
    { origin: WALLED, reason: 'edge_wall_identical_body_http_401', requestsUsed: 3 },
    { origin: FORBIDDEN, reason: 'origin_down_http_503', requestsUsed: 3 },
    { origin: TARPIT, reason: 'transport_error:TimeoutError', requestsUsed: 3 },
    { origin: REFUSED, reason: 'transport_error:Error', requestsUsed: 3 },
  ]

  it('a target with a 401-root origin is healthy; only the tarpit pre-trips the breaker', () => {
    const prior = plannerRows(PHASE0)
    assert.deepEqual(classifyPreflightTargetHealth(approved, prior), { kind: 'healthy' })
    const breaker = new OriginBudgetBreaker()
    const seeded: string[] = []
    seedV9BreakerFromTransportDeadOrigins(
      breaker,
      v9TransportDeadOrigins(prior),
      approved,
      (_m, d) => seeded.push(String(d.origin)),
    )
    assert.deepEqual(seeded, [TARPIT])
    for (const o of [WALLED, FORBIDDEN, REFUSED])
      assert.equal(breaker.check(o).quarantined, false, o)
  })

  it('an all-transport_dead target refuses at $0 with the minted transport codes', () => {
    const prior = plannerRows(PHASE0)
    const health = classifyPreflightTargetHealth([TARPIT, REFUSED], prior)
    assert.equal(health.kind, 'origin_unreachable')
    assert.deepEqual(health.kind === 'origin_unreachable' && health.origins, [
      { origin: TARPIT, detail: 'transport_error:TimeoutError' },
      { origin: REFUSED, detail: 'transport_error:Error' },
    ])
    assert.equal(classifyPreflightTargetHealth([WALLED, TARPIT], prior).kind, 'healthy')
  })
})
