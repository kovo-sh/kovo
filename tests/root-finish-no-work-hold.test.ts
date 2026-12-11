/**
 * Root `finish_scan` no-work hold (< 5s): the call right after a reflection with ZERO dispatch / prove work in between
 * is not applied while tier-0 obligations are open on a bounded runway: ONE hold per reflection states raw host facts
 * (exact `$` runway, elapsed / deadline, the open tier-0 leads, the zero work counts), never a loop or a turn cap.
 *
 *   (a) 30% of the budget spent with 40 open tier-0 obligations: the no-op repeat does not end the run (held with
 *       raw facts); the call after that hold is accepted; any landed work (a prove, a closed tier-0 obligation, a
 *       spawn) lets the next call through at once;
 *   (b) a clean finish is accepted: tier-0 closed, the budget or the window spent, or an unbounded runway.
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

const lead = (i: number): RootFrontierLead => ({
  method: 'POST',
  pathTemplate: `/api/o${i}`,
  oracleFamily: 'idor',
  handlerRef: `src/routes/o${i}.ts`,
})

interface State {
  spend: number
  proves: number
  tier0: number
  active: number
}

function harness(o: { budgetUsd?: number; windowSec?: number | null; init?: Partial<State> } = {}) {
  const state: State = { spend: 3, proves: 0, tier0: 40, active: 0, ...o.init }
  const counters: string[] = []
  const host: RootOrchestrationHost = {
    launch: () => void (state.active += 1),
    isRunning: () => state.active > 0,
    activeChildren: () => state.active,
    uncollectedReports: () => 0,
    waitForWorkers: async () => '{}',
    provesRun: () => ({ authz: state.proves, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    openFrontier: () => ({ tier0Open: Array.from({ length: state.tier0 }, (_, i) => lead(i)) }),
    sourceModulesProgress: () => ({ inspected: 2, total: 9 }),
    spendUsd: () => state.spend,
    elapsedSec: () => 540,
    counter: name => void counters.push(name),
  }
  const windowSec = o.windowSec === undefined ? 1260 : o.windowSec
  const root = new RootOrchestrator({
    cfg: {
      budgetUsd: o.budgetUsd ?? 10,
      deadlineMs: windowSec === null ? undefined : NOW + windowSec * 1000,
      concurrencyTopology: { explicitOverride: 3 },
    },
    board: new SwarmBoard(() => {}),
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
  return { state, counters, root, call, finish }
}

const textOf = (r: RootToolOutcome): string => (r.kind === 'output' ? r.text : '')
const NEXT_FINISH_HELD =
  '[host facts] tier0_open=40: the next finish_scan call is accepted once a prove, a spawn_worker or a worker ' +
  'report lands after this reflection; with none, it is held once with these facts, then accepted.'
const NEXT_FINISH_ACCEPTED =
  '[host facts] the next finish_scan call with an explicit disposition is accepted.'
const ACCEPTED = { kind: 'finished', disposition: 'inconclusive', summary: 'done' } as const

describe('(a) a no-op repeat finish_scan with open tier-0 obligations does not end the run', () => {
  it('holds the zero-work repeat at 30% budget with 40 open tier-0 obligations once, with raw facts', async () => {
    const h = harness()
    const reflection = textOf(await h.finish())
    assert.match(reflection, /one reflection per run/)
    assert.ok(reflection.endsWith(`\n${NEXT_FINISH_HELD}`), reflection)
    {
      const held = await h.finish()
      assert.equal(held.kind, 'output', 'the no-op repeat right after the reflection is held')
      const lines = textOf(held).split('\n')
      assert.equal(lines.length, 4)
      assert.ok(
        lines[0]!.startsWith(
          '[host facts] finish_scan not applied: no dispatch or prove work since the previous reflection ' +
            '(proves_since=0 spawns_since=0 worker_reports_since=0 tier0_closed_since=0): ' +
            'elapsed_sec=540 spend=$3.00/$10.00 seconds_to_deadline=1260 left=$7.00 (70%) / 1260s ',
        ),
        lines[0],
      )
      assert.match(lines[0]!, / tier0_open=40 /)
      const shown = Array.from({ length: 10 }, (_, k) => {
        const l = lead(k)
        return `${l.method} ${l.pathTemplate} oracle=${l.oracleFamily} handler=${l.handlerRef}`
      }).join('; ')
      assert.equal(lines[1], `[host facts] tier0_open: ${shown} (+30 more)`)
      assert.equal(
        lines[2],
        '[host facts] a reflection attempts no obligation: tier0_open=40 stays open until a prove attempts each one ' +
          '(directly or through a spawn_worker verify worker).',
      )
      assert.equal(lines[3], NEXT_FINISH_ACCEPTED)
    }
    assert.equal(h.root.disposition, null)
    assert.equal(h.counters.filter(c => c === 'root.finish.refused_no_work').length, 1)
    // The Root saw the raw facts twice and repeats: accepted (one hold per reflection, never a loop).
    assert.deepEqual(await h.finish(), ACCEPTED)
    assert.ok(h.counters.includes('root.finish.accepted_after_no_work_hold'))
  })

  it('lets the next call through once a prove lands', async () => {
    const h = harness()
    await h.finish()
    assert.equal((await h.finish()).kind, 'output')
    h.state.proves += 1
    assert.deepEqual(await h.finish(), ACCEPTED)
    assert.equal(h.root.disposition, 'inconclusive')
  })

  it('lets the next call through once a tier-0 obligation closes', async () => {
    const h = harness()
    await h.finish()
    h.state.tier0 = 39
    assert.deepEqual(await h.finish(), ACCEPTED)
  })

  it('holds while a spawned sub-worker runs, then weighs the work since each later reflection', async () => {
    const h = harness()
    await h.finish()
    assert.match(
      textOf(await h.call('spawn_worker', { area: 'src/routes', brief: 'probe' })),
      /^spawned w1/,
    )
    assert.match(textOf(await h.finish()), /sub-worker results not delivered yet/)
    h.state.active = 0
    // The spawn is work: a delta (its board events), never the no-work hold.
    assert.match(
      textOf(await h.finish()),
      /\(delta since the previous reflection\).* worker_reports_since=1 /,
    )
    // Zero work since that delta with tier-0 still open: held again; one prove lets the next call through.
    assert.match(
      textOf(await h.finish()),
      /no dispatch or prove work since the previous reflection/,
    )
    h.state.proves += 1
    assert.deepEqual(await h.finish(), ACCEPTED)
  })
})

describe('(b) a genuine finish is accepted cleanly', () => {
  it('accepts the second call when no tier-0 obligation is open', async () => {
    const h = harness({ init: { tier0: 0 } })
    assert.match(
      textOf(await h.finish()),
      /\n\[host facts\] the next finish_scan call with an explicit disposition is accepted\.$/,
    )
    assert.deepEqual(await h.finish(), ACCEPTED)
    assert.equal(h.counters.includes('root.finish.refused_no_work'), false)
  })

  it('accepts once the budget is spent after the reflection', async () => {
    const h = harness()
    await h.finish()
    h.state.spend = 10
    assert.deepEqual(await h.finish(), ACCEPTED)
  })

  it('accepts the first call at once when the window is over, even with a sub-worker still running', async () => {
    const h = harness({ windowSec: 0, init: { active: 1 } })
    assert.deepEqual(await h.finish(), ACCEPTED)
  })

  it('never holds an unbounded run without a deadline (no runway to measure against)', async () => {
    const h = harness({ budgetUsd: 0, windowSec: null })
    assert.match(
      textOf(await h.finish()),
      /the next finish_scan call with an explicit disposition is accepted\.$/,
    )
    assert.deepEqual(await h.finish(), ACCEPTED)
  })
})
