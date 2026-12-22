/**
 * KOVO-NEXT-P3: the pure `V_QED` proof-proximity radar (`refuted` -> 0, `UCB(u)` exploration boost, rolling
 * `info_gain_5t`), the uncaged outer multi-wave handoff over the SAME `SwarmBoard` / `SwarmRouteLedger`, and the
 * byte-identical KV-prefix `attempt_group` fork with first-`CONFIRMED` sibling cancel.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createKvPrefixGuard } from '../src/server/engine/live-turn-kv-prefix.ts'
import {
  nextWaveDecision,
  residualFrontierOf,
  runOuterWaves,
  type AcceptedFinish,
  type OuterWaveHost,
  type WaveSnapshot,
} from '../src/server/engine/coding-swarm/multi-wave-search.ts'
import {
  emptyConfirmedBySeverity,
  InfoGainWindow,
  proofProximityFactsOf,
  proofProximityRadar,
  resolvedMassOf,
} from '../src/server/engine/coding-swarm/proof-proximity.ts'
import type { RouteCoverageFacts } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import type { SwarmConfirmationInput } from '../src/server/engine/coding-swarm/shared-plane-receipts.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import {
  AttemptGroupForks,
  forkBranchFactor,
  forkWorkerPrefix,
} from '../src/server/engine/coding-swarm/worker-prefix-fork.ts'

const NOW = 1_000_000

const EMPTY_ROUTES: RouteCoverageFacts = {
  unprovedLive2xxOps: [],
  routeStrataGaps: [],
  untouchedDirs: [],
  unprobedRoutes: [],
  notFoundOnlyRoutes: [],
  observedLivePrefixes: [],
  unprefixedNotFoundOnly: [],
  thrashRoutes: [],
}

const ROUTES: RouteCoverageFacts = {
  ...EMPTY_ROUTES,
  thrashRoutes: [{ op: 'GET /api/a/:id', nonConfirming: 6 }],
  unprovedLive2xxOps: [
    {
      op: 'GET /api/b/:id',
      strata2xx: ['tenant=t1,role=user', 'tenant=t2,role=user'],
      sightings: [],
    },
  ],
  notFoundOnlyRoutes: [{ op: 'GET /api/c', strata: ['anonymous'] }],
  unprobedRoutes: ['DELETE /api/d/:id', 'GET /api/a/:id'],
}

describe('V_QED proof-proximity radar', () => {
  it('ranks the unescalated foothold first, refuted -> 0, and boosts the untried unit over the refuted one', () => {
    const rows = proofProximityRadar(ROUTES)
    assert.deepEqual(
      rows.map(r => [r.op, r.kind, r.vQed, r.attempts]),
      [
        ['GET /api/b/:id', 'unproved_2xx', 1, 0],
        ['GET /api/c', 'observed', 0.5, 0],
        ['DELETE /api/d/:id', 'unprobed', 0, 0],
        ['GET /api/a/:id', 'refuted', 0, 6],
      ],
      'the refuted op is not re-counted from unprobedRoutes',
    )
    const byOp = new Map(rows.map(r => [r.op, r]))
    assert.equal(byOp.get('GET /api/a/:id')!.ucb, 0, 'refuted -> 0')
    const boost = Math.sqrt(2 * Math.log(7))
    assert.ok(
      Math.abs(byOp.get('DELETE /api/d/:id')!.ucb - boost) < 1e-9,
      'UCB1 boost for an untried unit',
    )
    assert.ok(byOp.get('DELETE /api/d/:id')!.ucb > byOp.get('GET /api/a/:id')!.ucb)
  })

  it('without any settled attempt the UCB bonus is 0: the rank is pure V_QED', () => {
    const rows = proofProximityRadar({ ...ROUTES, thrashRoutes: [] })
    assert.deepEqual(
      rows.map(r => [r.op, r.ucb]),
      [
        ['GET /api/b/:id', 1],
        ['GET /api/c', 0.5],
        ['DELETE /api/d/:id', 0],
        ['GET /api/a/:id', 0],
      ],
    )
  })

  it('info_gain_5t is the resolved-mass change over the last 5 Root turns (rolling window)', () => {
    const w = new InfoGainWindow()
    assert.equal(w.gain(), 0)
    w.observe(1)
    w.observe(1.5)
    assert.equal(w.gain(), 0.5)
    for (const m of [2, 2, 3, 4, 6, 9]) w.observe(m)
    assert.equal(w.gain(), 9 - 2, 'newest minus the sample 5 turns earlier')
    const rows = proofProximityRadar(ROUTES)
    assert.equal(
      resolvedMassOf(rows, 2),
      1 + 0.5 + 0 + 1 + 2,
      'refuted and confirmed count as resolved',
    )
  })

  it('renders confirmed_by_sev=C/H/M/L, unescalated_footholds and info_gain_5t as raw assigned facts', () => {
    const sev = { ...emptyConfirmedBySeverity(), critical: 1, high: 2, informational: 4 }
    const f = proofProximityFactsOf(proofProximityRadar(ROUTES), sev, 1.25)
    assert.equal(f.facts, 'confirmed_by_sev=1/2/0/0 unescalated_footholds=1 info_gain_5t=1.25')
    assert.deepEqual(
      f.footholds.map(r => r.op),
      ['GET /api/b/:id', 'GET /api/c'],
    )
    assert.equal(f.frontierRows, 4)
    assert.equal(f.topUcb?.op, 'GET /api/b/:id')
  })
})

const snapshot = (over: Partial<WaveSnapshot> = {}): WaveSnapshot => ({
  residual: { tier0Open: 0, unprovedLive2xxOps: 2, unprobedWriteRoutes: 1 },
  confirmed: 0,
  budgetLeftUsd: 5,
  secondsLeft: 300,
  proximity: proofProximityFactsOf([], emptyConfirmedBySeverity(), 0),
  ...over,
})

describe('outer multi-wave search', () => {
  const decide = (
    end: WaveSnapshot,
    o: { accepted?: boolean; runOpen?: boolean; start?: WaveSnapshot; finishedWave?: number } = {},
  ) =>
    nextWaveDecision({
      rootId: 'coordinator',
      finishedWave: o.finishedWave ?? 1,
      accepted: o.accepted ?? true,
      runOpen: o.runOpen ?? true,
      start: o.start ?? snapshot(),
      end,
    })

  it('launches coordinator.w2 only with runway, residual frontier and wave progress (never a wave cap)', () => {
    assert.deepEqual(decide(snapshot({ confirmed: 1 })), {
      kind: 'launch',
      wave: 2,
      workerId: 'coordinator.w2',
    })
    const shrank = snapshot({
      residual: { tier0Open: 0, unprovedLive2xxOps: 1, unprobedWriteRoutes: 1 },
    })
    assert.equal(decide(shrank).kind, 'launch')
    const settled = (end: WaveSnapshot, o?: Parameters<typeof decide>[1]) => {
      const d = decide(end, o)
      return d.kind === 'settle' ? d.reason : 'launch'
    }
    assert.equal(settled(snapshot({ confirmed: 1 }), { accepted: false }), 'not_finished')
    assert.equal(settled(snapshot({ confirmed: 1 }), { runOpen: false }), 'run_stopped')
    assert.equal(settled(snapshot({ confirmed: 1, budgetLeftUsd: 0 })), 'budget_spent')
    assert.equal(settled(snapshot({ confirmed: 1, secondsLeft: 0 })), 'window_spent')
    const empty = { tier0Open: 0, unprovedLive2xxOps: 0, unprobedWriteRoutes: 0 }
    assert.equal(settled(snapshot({ confirmed: 1, residual: empty })), 'frontier_empty')
    assert.equal(
      settled(snapshot(), { finishedWave: 2 }),
      'no_progress',
      'a later wave that resolved nothing gets no successor',
    )
    const unbounded = snapshot({ confirmed: 1, budgetLeftUsd: null, secondsLeft: null })
    assert.equal(settled(unbounded), 'launch', 'an unbounded run continues while waves progress')
  })

  it('wave 1 frontier discovery is progress: residual 0 -> 19 with runway launches coordinator.w2', () => {
    const start = snapshot({
      residual: { tier0Open: 0, unprovedLive2xxOps: 0, unprobedWriteRoutes: 0 },
      secondsLeft: 600,
    })
    const end = snapshot({
      residual: { tier0Open: 0, unprovedLive2xxOps: 12, unprobedWriteRoutes: 7 },
      confirmed: 0,
      secondsLeft: 396,
      budgetLeftUsd: 3.5,
    })
    assert.deepEqual(decide(end, { start }), {
      kind: 'launch',
      wave: 2,
      workerId: 'coordinator.w2',
    })
    assert.equal(
      decide(snapshot(), { start: snapshot() }).kind,
      'launch',
      'wave 1 left frontier open',
    )
  })

  it('wave >= 2 settles no_progress only on zero confirms, residual reduction, and new live 2xx ops', () => {
    const start = snapshot({ confirmed: 2 })
    const settledW2 = (end: WaveSnapshot) => {
      const d = decide(end, { start, finishedWave: 2 })
      return d.kind === 'settle' ? d.reason : `launch:${d.workerId}`
    }
    assert.equal(settledW2(snapshot({ confirmed: 2 })), 'no_progress')
    const grownWrites = snapshot({
      confirmed: 2,
      residual: { tier0Open: 0, unprovedLive2xxOps: 2, unprobedWriteRoutes: 3 },
    })
    assert.equal(settledW2(grownWrites), 'no_progress', 'only new live 2xx ops count as discovery')
    const w3 = 'launch:coordinator.w3'
    assert.equal(settledW2(snapshot({ confirmed: 3 })), w3, 'a new confirmation')
    const reduced = snapshot({
      confirmed: 2,
      residual: { tier0Open: 0, unprovedLive2xxOps: 2, unprobedWriteRoutes: 0 },
    })
    assert.equal(settledW2(reduced), w3, 'residual reduction')
    const newOps = snapshot({
      confirmed: 2,
      residual: { tier0Open: 0, unprovedLive2xxOps: 4, unprobedWriteRoutes: 1 },
    })
    assert.equal(settledW2(newOps), w3, 'newly discovered live 2xx ops')
  })

  it('hands wave 2 the SAME board and route ledger state plus one raw-fact reflection', async () => {
    const board = new SwarmBoard(() => assert.fail('no truncation'))
    const ledger = new SwarmRouteLedger({
      target: 'http://app-a.test',
      counter: () => {},
      personas: [],
      onAnomaly: () => {},
    })
    ledger.seedDeclaredRoutes([
      { method: 'POST', pathTemplate: '/api/items' },
      { method: 'DELETE', pathTemplate: '/api/items/{id}' },
    ])
    let finish: AcceptedFinish | null = null
    let confirmed = 0
    const opened: string[] = []
    const snap = (): WaveSnapshot => {
      const routes = { ...ledger.coverage(), untouchedDirs: [], thrashRoutes: [] }
      return snapshot({
        residual: residualFrontierOf(routes, 0),
        confirmed,
        proximity: proofProximityFactsOf(
          proofProximityRadar(routes),
          emptyConfirmedBySeverity(),
          0,
        ),
      })
    }
    const host: OuterWaveHost = {
      acceptedFinish: () => finish,
      waveSnapshot: snap,
      finishFactsFile: () => '/kovo-shared/finish-facts.json',
      openNextWave: () => {
        opened.push('open')
        finish = null
      },
    }
    const waves: { workerId: string; brief: string; boardHead: number; residual: number }[] = []
    const counters: string[] = []
    const out = await runOuterWaves({
      rootId: 'coordinator',
      brief: 'ROOT BRIEF',
      host,
      runOpen: () => true,
      runWave: async ({ wave, workerId, brief }) => {
        waves.push({
          workerId,
          brief,
          boardHead: board.head,
          residual: residualFrontierOf(
            { ...ledger.coverage(), untouchedDirs: [], thrashRoutes: [] },
            0,
          ).unprobedWriteRoutes,
        })
        if (wave === 1) {
          board.postNote('coordinator', 'wave one note')
          confirmed = 1 // a kernel confirmation landed during wave 1 (progress)
        }
        finish = { disposition: 'inconclusive', summary: `wave ${wave} done` }
        return 'finished'
      },
      counter: name => void counters.push(name),
    })
    assert.deepEqual(out, { rootExit: 'finished', waves: 2, settled: 'no_progress' })
    assert.deepEqual(
      waves.map(w => [w.workerId, w.boardHead, w.residual]),
      [
        ['coordinator', 0, 2],
        ['coordinator.w2', 1, 2],
      ],
      'wave 2 opens over the same board (wave 1 note visible) and the same ledger coverage',
    )
    assert.equal(waves[0]!.brief, 'ROOT BRIEF')
    const brief2 = waves[1]!.brief
    assert.ok(
      brief2.startsWith('ROOT BRIEF\n\n'),
      'the run-constant brief stays verbatim ahead of the reflection',
    )
    assert.match(
      brief2,
      /outer wave 2 \(coordinator\.w2\): wave 1 finish_scan accepted \(disposition=inconclusive\)/,
    )
    assert.match(brief2, /unprobed_write_routes=2 confirmed=1 confirmed_by_sev=0\/0\/0\/0/)
    assert.match(brief2, /finish_facts=\/kovo-shared\/finish-facts\.json/)
    assert.match(brief2, /Previous wave summary: wave 1 done/)
    assert.doesNotMatch(brief2, /must|should|before finishing/i, 'raw facts, zero coaching prose')
    assert.deepEqual(opened, ['open'])
    assert.deepEqual(counters, ['root.wave.launched', 'root.wave.settled_no_progress'])
    assert.equal(board.readDeltaSince(0).events.length, 1)
  })
})

function rootHarness() {
  const board = new SwarmBoard(() => assert.fail('no truncation expected'))
  const counters: string[] = []
  const host: RootOrchestrationHost = {
    launch: () => {},
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => 0,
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
    sourceModulesProgress: () => ({ inspected: 0, total: 0, dirsTouched: 0, dirsTotal: 0 }),
    unprobedRouteFamilies: () => [],
    routeCoverage: () => ROUTES,
    spendUsd: () => 1,
    elapsedSec: () => 30,
    counter: name => void counters.push(name),
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 4, deadlineMs: NOW + 120_000, concurrencyTopology: { explicitOverride: 3 } },
    board,
    host,
    rootId: 'coordinator',
    now: () => NOW,
  })
  const call = (name: string, args: unknown) =>
    root.dispatch({
      id: `c-${name}`,
      type: 'function',
      function: { name, arguments: JSON.stringify(args) },
    })
  return { board, root, counters, call }
}

describe('RootOrchestrator as the outer-wave host', () => {
  it('accepts finish_scan at once, snapshots the residual frontier and re-arms finish_scan for the next wave', async () => {
    const { root, call } = rootHarness()
    root.beginTurn()
    const done = await call('finish_scan', { disposition: 'inconclusive', summary: 'wave one' })
    assert.equal(done.kind, 'finished', 'never refused or held by the outer search')
    assert.deepEqual(root.acceptedFinish(), { disposition: 'inconclusive', summary: 'wave one' })
    const snap = root.waveSnapshot()
    assert.deepEqual(snap.residual, { tier0Open: 0, unprovedLive2xxOps: 1, unprobedWriteRoutes: 1 })
    assert.deepEqual([snap.budgetLeftUsd, snap.secondsLeft], [3, 120])
    assert.match(
      snap.proximity.facts,
      /^confirmed_by_sev=0\/0\/0\/0 unescalated_footholds=1 info_gain_5t=0$/,
    )
    root.openNextWave()
    assert.equal(root.acceptedFinish(), null)
    assert.equal(
      root.disposition,
      'inconclusive',
      'the accepted disposition stays the run fallback',
    )
    const again = await call('finish_scan', { disposition: 'verified', summary: 'wave two' })
    assert.equal(again.kind, 'finished')
    assert.equal(root.disposition, 'verified')
  })
})

describe('byte-identical KV-prefix attempt_group fork', () => {
  const SYSTEM = 'run-constant worker system prompt'

  const req = (system: string, user: string) => [
    { role: 'system' as const, content: system },
    { role: 'user' as const, content: user },
  ]

  it('verifies every sibling request over one frozen head (same bytes, same kvPrefixHash); drift fails closed', () => {
    const counters: string[] = []
    const forks = new AttemptGroupForks(name => void counters.push(name))
    for (const id of ['w1', 'w2', 'w3']) forks.join('g1', id, () => {})
    const a = forks.observeRequest('w1', req(SYSTEM, 'opening turn of w1'))!
    const b = forks.observeRequest('w2', req(SYSTEM, 'opening turn of w2, a different brief'))!
    const c = forks.observeRequest('w3', [
      ...req(SYSTEM, 'w3'),
      { role: 'assistant' as const, content: 'x' },
    ])!
    assert.equal(a.kvPrefixHash, b.kvPrefixHash)
    assert.equal(b.kvPrefixHash, c.kvPrefixHash)
    assert.equal(JSON.stringify(a.prefix), JSON.stringify(c.prefix))
    assert.equal(Buffer.compare(Buffer.from(a.prefix[0]!.content), Buffer.from(SYSTEM)), 0)
    assert.deepEqual(
      a.prefix,
      [{ role: 'system', content: SYSTEM }],
      'only the head is the fork prefix',
    )
    assert.equal(
      forks.observeRequest('solo', req('anything', 'u')),
      null,
      'outside any group: unobserved',
    )
    assert.throws(
      () => forks.observeRequest('w2', req(`${SYSTEM} drifted`, 'u')),
      /drifted from the frozen KV prefix/,
    )
    assert.deepEqual(counters.filter(n => n === 'fork.kv_prefix_shared').length, 2)
    const guard = createKvPrefixGuard({ prefixMessages: 1 })
    forkWorkerPrefix(guard, 'g2', 0, 'w5', req(SYSTEM, 'a'))
    forkWorkerPrefix(guard, 'g2', 1, 'w6', req(SYSTEM, 'b'))
    assert.equal(guard.telemetry().kvPrefixStable, true)
  })

  it('cancels the running siblings through their AbortController on the FIRST confirmation only', () => {
    const forks = new AttemptGroupForks(() => {})
    const controllers = new Map(['w1', 'w2', 'w3', 'x1'].map(id => [id, new AbortController()]))
    for (const id of ['w1', 'w2', 'w3'])
      forks.join('g1', id, reason => controllers.get(id)!.abort(new Error(reason)))
    forks.join('other', 'x1', reason => controllers.get('x1')!.abort(new Error(reason)))
    assert.deepEqual(forks.onConfirmed('w2'), ['w1', 'w3'])
    assert.deepEqual(
      [...controllers].map(([id, c]) => [id, c.signal.aborted]),
      [
        ['w1', true],
        ['w2', false],
        ['w3', true],
        ['x1', false],
      ],
    )
    assert.match(
      String((controllers.get('w1')!.signal.reason as Error).message),
      /attempt_group g1 confirmed by w2/,
    )
    assert.deepEqual(forks.onConfirmed('w3'), [], 'a later confirmation cancels nothing more')
    assert.deepEqual(forks.onConfirmed('nobody'), [])
    for (const id of ['w1', 'w2', 'w3', 'x1']) forks.leave(id)
    assert.equal(
      forks.observeRequest('w1', req(SYSTEM, 'u')),
      null,
      'a settled member leaves its group',
    )
    forks.join('g1', 'w9', () => {})
    assert.deepEqual(
      forks.onConfirmed('w9'),
      [],
      'an emptied group was dropped: a fresh group state',
    )
  })

  it('sizes the branch factor from the live burn-bound width, never a static count', () => {
    assert.equal(forkBranchFactor(3, { maxChildren: 2, bound: 'burn_rate' }, 0), 2)
    assert.equal(forkBranchFactor(3, { maxChildren: 8, bound: 'agent_ceiling' }, 1), 3)
    assert.equal(forkBranchFactor(3, { maxChildren: 2, bound: 'topology' }, 2), 0)
  })

  it('the board names a worker attempt group and tallies confirmations by calibrated severity', async () => {
    const { board, call } = rootHarness()
    const out = await call('spawn_worker', {
      area: 'src/items',
      brief: 'b',
      attempt: { group: 'g7', k: 3 },
    })
    assert.match(
      out.kind === 'output' ? out.text : '',
      /attempt=g7#1\/3; .* max_children=2 attempt_fork_room=2$/,
    )
    assert.equal(board.attemptGroupOf('w1'), 'g7')
    assert.equal(board.attemptGroupOf('w2'), null)
    const confirm: SwarmConfirmationInput = {
      kind: 'agentic',
      workerId: 'w1',
      oracle: 'bola',
      receiptId: 'r1',
      operationKey: 'GET /items/:id',
      proof: { kind: 'worker_script', scriptSource: 'return 1' },
    }
    board.markConfirmed(confirm)
    assert.equal(board.confirmedBySeverity.uncalibrated, 1)
    assert.equal(board.confirmedBySeverity.critical, 0)
  })
})
