/**
 * Root `finish_scan` label honesty (C56 M5a) (< 5s): `disposition=verified` at `confirmed=0` is refused while
 * transport-failed proves are unresolved, tier-0 obligations are open, or board leads are unclaimed, naming every
 * refuting fact; `inconclusive` is accepted at once under the same facts (zero hold-length expansion), and a
 * confirmation or a fully settled run keeps `verified` accepted.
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

const lead = (attempts: number): RootFrontierLead => ({
  key: `cov1:${JSON.stringify(['http://t', 'GET', '/a', 'user', 'idor', 'h'])}`,
  parentKey: null,
  method: 'GET',
  pathTemplate: '/a',
  oracleFamily: 'idor',
  handlerRef: null,
  attempts,
  outcome: attempts === 0 ? 'open' : 'transient_error',
})

interface State {
  confirmed: number
  transportErrors: number
  tier0Open: RootFrontierLead[]
}

/** Spent budget: `heldFinish` accepts at once, so any non-acceptance is the label-honesty refusal alone. */
function harness(init: Partial<State> = {}) {
  const state: State = { confirmed: 0, transportErrors: 0, tier0Open: [], ...init }
  const counters: string[] = []
  const board = new SwarmBoard(() => {})
  const host: RootOrchestrationHost = {
    launch: () => {},
    isRunning: () => false,
    activeChildren: () => 0,
    uncollectedReports: () => 0,
    waitForWorkers: async () => '{}',
    provesRun: () => ({ authz: 1, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: state.confirmed }),
    unresolvedTransportErrorProves: () => state.transportErrors,
    repeatedRejectClasses: () => [],
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    openFrontier: () => ({ tier0Open: state.tier0Open }),
    sourceModulesProgress: () => ({ inspected: 0, total: 0 }),
    spendUsd: () => 5,
    elapsedSec: () => 60,
    counter: name => void counters.push(name),
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 5, deadlineMs: NOW + 600_000, concurrencyTopology: { explicitOverride: 2 } },
    board,
    host,
    rootId: 'root',
    now: () => NOW,
  })
  const finish = (disposition: string) =>
    root.dispatch({
      id: 'f',
      type: 'function',
      function: {
        name: 'finish_scan',
        arguments: JSON.stringify({ disposition, summary: 'done' }),
      },
    })
  return { state, counters, board, root, finish }
}

const textOf = (r: RootToolOutcome): string => (r.kind === 'output' ? r.text : '')

describe('finish_scan verified label honesty', () => {
  it('refuses verified at confirmed=0 naming every refuting fact; inconclusive is accepted at once', async () => {
    const h = harness({ transportErrors: 2, tier0Open: [lead(0), lead(1)] })
    h.board.postLead('w1', 'src/billing', 'tenant id flows unchecked')
    const refused = textOf(await h.finish('verified'))
    assert.match(
      refused,
      new RegExp(
        '^\\[host facts\\] finish_scan disposition=verified refused: confirmed=0 ' +
          'transport_error_unresolved=2 tier0_open=2 board_leads_unclaimed=1 ',
      ),
    )
    assert.match(refused, /disposition=inconclusive is accepted\.$/)
    assert.equal(h.root.disposition, null)
    for (const c of ['transport_error', 'tier0_open', 'board_leads_unclaimed'])
      assert.ok(h.counters.includes(`root.finish.verified_refused_${c}`), c)
    assert.deepEqual(await h.finish('inconclusive'), {
      kind: 'finished',
      disposition: 'inconclusive',
      summary: 'done',
    })
  })

  it('each pending fact alone refuses verified and renders only itself', async () => {
    const cases = [
      { init: { transportErrors: 1 }, fact: 'transport_error_unresolved=1' },
      { init: { tier0Open: [lead(1)] }, fact: 'tier0_open=1' },
      { init: {}, fact: 'board_leads_unclaimed=1', lead: true },
    ]
    for (const c of cases) {
      const h = harness(c.init)
      if (c.lead === true) h.board.postLead('w1', 'src/api', 'unprobed handler')
      const text = textOf(await h.finish('verified'))
      assert.match(text, new RegExp(`confirmed=0 ${c.fact} \\(`), c.fact)
      assert.equal((await h.finish('inconclusive')).kind, 'finished', c.fact)
    }
  })

  it('a lead a worker was spawned on no longer refutes verified', async () => {
    const h = harness()
    h.board.postLead('w9', 'src/api', 'unprobed handler')
    h.board.recordWorkerLifecycle('w1', { phase: 'spawned', area: 'src/api/users' })
    assert.equal((await h.finish('verified')).kind, 'finished')
  })

  it('accepts verified with a confirmation despite pending facts, or on a settled run', async () => {
    const confirmed = harness({ confirmed: 1, transportErrors: 3, tier0Open: [lead(0)] })
    confirmed.board.postLead('w1', 'src/api', 'unprobed handler')
    assert.equal((await confirmed.finish('verified')).kind, 'finished')
    const settled = harness()
    assert.deepEqual(await settled.finish('verified'), {
      kind: 'finished',
      disposition: 'verified',
      summary: 'done',
    })
    assert.ok(!settled.counters.some(c => c.startsWith('root.finish.verified_refused_')))
  })
})
