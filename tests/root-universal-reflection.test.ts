/**
 * C49 Move 6B Rung-1 gate, after the C87 M2 cage deletion (< 5s): no reflection + explicit remaining runway.
 *
 *   (a) the one-shot `finish_scan` reflection is deleted: the FIRST valid call is accepted while budget and time
 *       remain, with `confirmed >= 1` or `0`, an open tier-0 lead, or an unbounded runway (no `root.finish.reflection*`);
 *   (b) the first call is accepted at once on an exhausted budget or window too;
 *   (c) the `[host progress]` footer facts report `left=$<usd> (<pct>%) / <sec>s` (unbounded / no-deadline forms);
 *   (d) the footer wording stays neutral (no nudge toward quitting).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'

const NOW = 1_000_000
const EXIT_NUDGE = /finish_scan again|to finish|or continue|stop now|wrap up/

interface Facts {
  readonly confirmed?: number
  readonly spendUsd?: number
  readonly budgetUsd?: number
  readonly secondsLeft?: number | null
}

function orchestrator(f: Facts) {
  const counters: string[] = []
  const host: RootOrchestrationHost = {
    launch: () => assert.fail('no launch expected'),
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => 0,
    activeModes: () => ({ finder: 0, prover: 0 }),
    uncollectedReports: () => 0,
    waitForWorkers: async () => ({ text: '{}', reports: 0, openLeads: 0 }),
    provesRun: () => ({ authz: 3, nonAuthz: 2 }),
    confirmed: () => ({ authz: f.confirmed ?? 1, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: { notApplicable: 0, noRound: 0, hostUnarmed: 0, kernelOpen: 0, transient: 0 },
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    openFrontier: () => ({
      tier0Open: [
        {
          key: 'k-a',
          parentKey: null,
          method: 'GET',
          pathTemplate: '/api/a',
          oracleFamily: 'idor',
          handlerRef: null,
          attempts: 0,
          outcome: 'open',
        },
      ],
    }),
    sourceModulesProgress: () => ({ inspected: 4, total: 4, dirsTouched: 0, dirsTotal: 0 }),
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
    spendUsd: () => f.spendUsd ?? 1.44,
    elapsedSec: () => 310,
    counter: name => void counters.push(name),
  }
  const secondsLeft = f.secondsLeft === undefined ? 890 : f.secondsLeft
  const root = new RootOrchestrator({
    cfg: {
      budgetUsd: f.budgetUsd ?? 6,
      deadlineMs: secondsLeft === null ? undefined : NOW + secondsLeft * 1000,
      concurrencyTopology: { explicitOverride: 1 },
    },
    board: new SwarmBoard(() => {}),
    host,
    rootId: 'root',
    hostMemory: { memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 },
    leadPacket: () => null,
    now: () => NOW,
  })
  const finish = () =>
    root.dispatch({
      id: 'f',
      type: 'function',
      function: {
        name: 'finish_scan',
        arguments: JSON.stringify({ disposition: 'verified', summary: 'done' }),
      },
    })
  return { root, counters, finish }
}

const ACCEPTED = { kind: 'finished', disposition: 'verified', summary: 'done' } as const

describe('C49 6B (a)+(d) / C87 M2: no reflection, the first finish_scan is accepted', () => {
  for (const [label, facts] of [
    ['confirmed >= 1, runway left, an open tier-0 lead', { confirmed: 2 }],
    ['confirmed = 0, runway left', { confirmed: 0 }],
    ['unbounded budget, no deadline', { budgetUsd: 0, secondsLeft: null }],
  ] as const) {
    it(`accepts call #1: ${label}`, async () => {
      const { root, counters, finish } = orchestrator(facts)
      assert.deepEqual(await finish(), ACCEPTED)
      assert.equal(root.disposition, 'verified')
      assert.deepEqual(
        counters.filter(c => c.startsWith('root.finish.')),
        ['root.finish.facts_plane_unbound', 'root.finish.verified'],
      )
    })
  }

  it('keeps the per-turn footer neutral (no nudge toward quitting)', () => {
    assert.doesNotMatch(orchestrator({}).root.hostFacts(), EXIT_NUDGE)
  })
})

describe('C49 6B (b): the first call is accepted on an exhausted runway', () => {
  for (const [label, facts] of [
    ['budget spent', { spendUsd: 6 }],
    ['window over', { secondsLeft: 0 }],
  ] as const) {
    it(`accepts the first finish_scan at once: ${label}`, async () => {
      const { root, counters, finish } = orchestrator(facts)
      assert.deepEqual(await finish(), ACCEPTED)
      assert.equal(root.disposition, 'verified')
      assert.equal(counters.includes('root.finish.reflection'), false)
    })
  }
})

describe('C49 6B (c): [host progress] reports the explicit remaining runway', () => {
  it('renders left=$<usd> (<pct>%) / <sec>s ahead of the raw coverage facts', () => {
    const { root } = orchestrator({})
    assert.equal(
      root.hostFacts(),
      'left=$4.56 (76%) / 890s active_children=0 idle_worker_slots=0 max_children=0 proves_run=5 (authz=3 non_authz=2) ' +
        'confirmed=1 (authz=1 non_authz=0) tier0_open=1 source_modules=4/4 dirs_touched=0/0 ' +
        'route_ledger=unbound redirected_writes=0 verbs_sent=unbound',
    )
  })

  it('clamps an overspent budget at $0.00 (0%) and renders the no-deadline / unbounded forms', () => {
    assert.match(orchestrator({ spendUsd: 7 }).root.hostFacts(), /^left=\$0\.00 \(0%\) \/ 890s /)
    assert.match(
      orchestrator({ secondsLeft: null }).root.hostFacts(),
      /^left=\$4\.56 \(76%\) \/ none /,
    )
    assert.match(orchestrator({ budgetUsd: 0 }).root.hostFacts(), /^left=unbounded \/ 890s /)
  })
})
