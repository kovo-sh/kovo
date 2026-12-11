/**
 * Root `finish_scan` tier-0 hold (< 5s, $0): after the one reflection, a `finish_scan` on a bounded runway is not
 * applied while tier-0 obligations no prove ever attempted remain (`tier0_unattempted`, ledger `attempts === 0`).
 * Each hold restates raw host facts (exact `$` runway, elapsed / deadline, the realized per-prove cost, the
 * unattempted leads, the work since the previous call), never a turn cap or a budget-share cap.
 *
 *   (a) the Wave-4 premature-stop pattern at 60% budget left with 20 open tier-0 obligations: reflection -> a trivial
 *       op (a read-only board check, a prove off the tier-0 frontier, a spawned worker's report) -> `finish_scan`
 *       repeats are all held; the scan stays active until every tier-0 obligation was attempted;
 *   (b) the hold can never trap the Root: attempted-but-transient obligations (a dead or flapping target) release it,
 *       as does a runway that cannot fund one more prove at the realized cost, an idle runway (spent since the last
 *       tier-0 attempt) that already covers the realized cost of attempting every unattempted obligation, a spent budget / window, a `$0` spend
 *       with no deadline (no measurable runway), an empty tier-0 frontier, or an unbounded runway.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  RootOrchestrator,
  type RootFrontierLead,
  type RootOrchestrationHost,
  type RootToolOutcome,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'

const NOW = 1_000_000

const lead = (i: number, attempts = 0): RootFrontierLead => ({
  key: `k-o${i}`,
  parentKey: null,
  method: 'POST',
  pathTemplate: `/api/o${i}`,
  oracleFamily: 'idor',
  handlerRef: `src/routes/o${i}.ts`,
  attempts,
  outcome: 'open',
})

interface State {
  spend: number
  elapsed: number
  proves: number
  active: number
  /** Settled attempts per tier-0 obligation (the host ledger's `attempts`). */
  tier0: number[]
}

function harness(
  o: {
    budgetUsd?: number
    windowSec?: number | null
    init?: Partial<State>
  } = {},
) {
  const state: State = {
    spend: 4,
    elapsed: 540,
    proves: 0,
    active: 0,
    tier0: Array.from({ length: 20 }, () => 0),
    ...o.init,
  }
  const counters: string[] = []
  const board = new SwarmBoard(() => {})
  const host: RootOrchestrationHost = {
    launch: () => void (state.active += 1),
    isRunning: () => state.active > 0,
    activeChildren: () => state.active,
    uncollectedReports: () => 0,
    waitForWorkers: async () => '{}',
    provesRun: () => ({ authz: state.proves, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    openFrontier: () => ({ tier0Open: state.tier0.map((attempts, i) => lead(i, attempts)) }),
    sourceModulesProgress: () => ({ inspected: 2, total: 9 }),
    spendUsd: () => state.spend,
    elapsedSec: () => state.elapsed,
    counter: name => void counters.push(name),
  }
  const windowSec = o.windowSec === undefined ? 1260 : o.windowSec
  const root = new RootOrchestrator({
    cfg: {
      budgetUsd: o.budgetUsd ?? 10,
      deadlineMs: windowSec === null ? undefined : NOW + windowSec * 1000,
      concurrencyTopology: { explicitOverride: 3 },
    },
    board,
    host,
    rootId: 'root',
    now: () => NOW,
  })
  const call = (name: string, args: Record<string, unknown>) =>
    root.dispatch({
      id: name,
      type: 'function',
      function: { name, arguments: JSON.stringify(args) },
    })
  const finish = () => call('finish_scan', { disposition: 'inconclusive', summary: 'done' })
  /** The Root proves tier-0 obligation `i` (the host ledger settles one attempt on it, any outcome). */
  const attempt = (...ids: number[]): void => {
    for (const i of ids) {
      state.proves += 1
      state.tier0[i]! += 1
    }
  }
  const count = (name: string) => counters.filter(c => c === name).length
  return { state, counters, board, root, call, finish, attempt, count }
}

const textOf = (r: RootToolOutcome): string => (r.kind === 'output' ? r.text : '')
const HELD_LINE = (n: number) =>
  `[host facts] tier0_unattempted=${n}: finish_scan is applied once every tier-0 obligation was attempted, ` +
  'the runway left cannot fund one more prove at the realized usd_per_prove / sec_per_prove, or ' +
  'the runway spent since the last tier-0 attempt reaches tier0_unattempted_cost.'
const ACCEPTED = { kind: 'finished', disposition: 'inconclusive', summary: 'done' } as const

describe('(a) the Wave-4 reflection -> trivial op -> finish_scan pattern does not end the scan', () => {
  it('holds every repeat at 60% budget left with 20 unattempted tier-0 obligations, with raw facts', async () => {
    const h = harness()
    const reflection = textOf(await h.finish())
    assert.match(reflection, /one reflection per run/)
    assert.ok(reflection.endsWith(`\n${HELD_LINE(20)}`), reflection)
    // Trivial op 1: a read-only board check (no Root tool, no prove). Trivial op 2: a prove off the tier-0 frontier.
    h.board.readDeltaSince(0)
    h.state.proves += 1
    h.state.spend = 4.2
    const held = textOf(await h.finish())
    const lines = held.split('\n')
    assert.equal(lines.length, 5, held)
    assert.ok(
      lines[0]!.startsWith(
        '[host facts] finish_scan not applied: tier0_unattempted=20 (since the previous finish_scan: ' +
          'proves_since=1 spawns_since=0 worker_reports_since=0 tier0_attempted_since=0): elapsed_sec=540 ' +
          'spend=$4.20/$10.00 seconds_to_deadline=1260 left=$5.80 (58%) / 1260s ',
      ),
      lines[0],
    )
    // $4.20 / 1 prove; 20 unattempted owe $84 / 10800s; $0.20 / 0s spent since the reflection without an attempt.
    assert.ok(
      lines[0]!.endsWith(
        ' usd_per_prove=4.2000 sec_per_prove=540 idle_since_tier0_progress=$0.2000/0s ' +
          'tier0_unattempted_cost=$84.0000/10800s',
      ),
      lines[0],
    )
    const shown = Array.from({ length: 10 }, (_, k) => {
      const l = lead(k)
      return `${l.method} ${l.pathTemplate} oracle=${l.oracleFamily} handler=${l.handlerRef}`
    }).join('; ')
    assert.equal(lines[1], `[host facts] tier0_unattempted: ${shown} (+10 more)`)
    assert.equal(
      lines[2],
      '[host facts] runway_unexploited: board_leads_unclaimed=0 tier0_open_rejected_agent_side=0 repeated_reject_classes=none',
    )
    assert.match(lines[3]!, /a reflection or a finish_scan call attempts no obligation/)
    assert.equal(lines[4], HELD_LINE(20))
    // A storm of zero-work repeats: every one is held (no "held once, then accepted" bypass).
    for (let i = 0; i < 5; i++) {
      assert.match(textOf(await h.finish()), /proves_since=0 spawns_since=0 /)
    }
    assert.equal(h.root.disposition, null)
    assert.equal(h.count('root.finish.refused_tier0_unattempted'), 6)
  })

  it('a spawned worker report is not an attempt: still held until the tier-0 obligations are proved', async () => {
    const h = harness()
    await h.finish()
    assert.match(
      textOf(await h.call('spawn_worker', { area: 'src/routes', brief: 'probe' })),
      /^spawned w1/,
    )
    assert.match(textOf(await h.finish()), /sub-worker results not delivered yet/)
    h.state.active = 0
    assert.match(
      textOf(await h.finish()),
      /tier0_unattempted=20 \(since the previous finish_scan: proves_since=0 spawns_since=1 worker_reports_since=1 /,
    )
    // The worker proves half of them: the held line lists only the 10 still unattempted.
    h.attempt(...Array.from({ length: 10 }, (_, i) => i))
    const half = textOf(await h.finish())
    assert.match(half, /tier0_unattempted=10 \(since .* tier0_attempted_since=10\)/)
    assert.match(half, /\n\[host facts\] tier0_unattempted: POST \/api\/o10 oracle=idor /)
    assert.doesNotMatch(half, /POST \/api\/o9 /)
    h.attempt(...Array.from({ length: 10 }, (_, i) => 10 + i))
    assert.deepEqual(await h.finish(), ACCEPTED)
    assert.equal(h.root.disposition, 'inconclusive')
  })
})

describe('(b) the hold never traps the Root', () => {
  it('attempted obligations still open (transient errors, a dead target) do not hold', async () => {
    const h = harness({ init: { proves: 20, tier0: Array.from({ length: 20 }, () => 1) } })
    assert.ok(textOf(await h.finish()).endsWith('accepted.'))
    assert.deepEqual(await h.finish(), ACCEPTED)
    assert.equal(h.count('root.finish.refused_tier0_unattempted'), 0)
  })

  it('accepts once the budget left cannot fund one more prove at the realized usd_per_prove', async () => {
    const h = harness()
    await h.finish()
    h.attempt(0, 1, 2, 3)
    // $9.50 / 4 proves = $2.375 per prove > $0.50 left.
    h.state.spend = 9.5
    assert.deepEqual(await h.finish(), ACCEPTED)
    assert.equal(h.count('root.finish.accepted_runway_below_prove_cost'), 1)
  })

  it('a Root that keeps declining is released once its idle runway covers the cost of the unattempted work', async () => {
    // 40 proves for $2 / 400s at the reflection: 2 unattempted tier-0 obligations owe 2 x $0.05 / 10s.
    const tier0 = Array.from({ length: 20 }, (_, i) => (i < 18 ? 1 : 0))
    const h = harness({ init: { proves: 40, spend: 2, elapsed: 400, tier0 } })
    await h.finish()
    h.state.spend = 2.06
    h.state.elapsed = 410
    assert.match(
      textOf(await h.finish()),
      / usd_per_prove=0\.0515 sec_per_prove=10 idle_since_tier0_progress=\$0\.0600\/10s tier0_unattempted_cost=\$0\.1000\/20s\n/,
    )
    // A tier-0 attempt resets the idle mark: the declining runway restarts from there.
    h.attempt(18)
    h.state.spend = 2.12
    h.state.elapsed = 416
    assert.match(textOf(await h.finish()), / idle_since_tier0_progress=\$0\.0000\/0s /)
    h.state.elapsed = 426 // 10s idle; 1 unattempted owes 416s / 41 proves ~= 10.1s
    assert.equal((await h.finish()).kind, 'output')
    h.state.spend = 2.18 // $0.06 idle >= $2.12 / 41 proves ~= $0.052 (priced at the mark)
    assert.deepEqual(await h.finish(), ACCEPTED)
    assert.equal(h.count('root.finish.accepted_idle_covers_tier0_cost'), 1)
  })

  it('accepts once the window left cannot fund one more prove at the realized sec_per_prove', async () => {
    const h = harness({ windowSec: 60 })
    await h.finish()
    h.attempt(0, 1, 2, 3) // 540s / 4 proves = 135s per prove > 60s left
    assert.deepEqual(await h.finish(), ACCEPTED)
  })

  it('with no prove yet (unmeasured cost) holds until the budget or the window is spent', async () => {
    const h = harness()
    await h.finish()
    assert.match(textOf(await h.finish()), / usd_per_prove=unmeasured sec_per_prove=unmeasured\n/)
    h.state.spend = 10
    assert.deepEqual(await h.finish(), ACCEPTED)
    const late = harness({ windowSec: 0 })
    assert.deepEqual(await late.finish(), ACCEPTED)
  })

  it('a $0 spend with no deadline has no measurable runway: never held', async () => {
    const h = harness({ windowSec: null, init: { spend: 0 } })
    assert.ok(textOf(await h.finish()).endsWith('accepted.'))
    assert.deepEqual(await h.finish(), ACCEPTED)
  })

  it('accepts the second call with no tier-0 obligation open, or on an unbounded runway', async () => {
    for (const h of [
      harness({ init: { tier0: [] } }),
      harness({ budgetUsd: 0, windowSec: null }),
    ]) {
      assert.match(
        textOf(await h.finish()),
        /\n\[host facts\] the next finish_scan call with an explicit disposition is accepted\.$/,
      )
      assert.deepEqual(await h.finish(), ACCEPTED)
    }
  })
})
