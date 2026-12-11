/**
 * Root finish_scan gate (G2-LALABASE-FIXES) (< 5s): delta reflection + transport-error disposition honesty, zero turn/budget minimums.
 *
 *   (a) `finish_scan` is never applied while a sub-worker runs or its settled report is uncollected; after the one
 *       reflection, a later call gets a fresh non-terminal `[host facts]` delta when new lead hand-offs / worker
 *       reports landed since the previous reflection; an unchanged snapshot is accepted at once (tier-0 closed);
 *   (b) `disposition=verified` with `confirmed=0` and unresolved transport-error proves is refused (`inconclusive`
 *       is accepted); `ProveTransportErrorLedger` resolves a key on any later non-transport verdict;
 *   (c) a clean finish (no children, no unseen leads, no transport errors) is accepted on the second call at turn 0
 *       with no spend: no turn or budget minimum.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  ProofScriptInput,
  ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { ProveTransportErrorLedger } from '../src/server/engine/coding-swarm/root-finish-runway.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
  type RootToolOutcome,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'

const NOW = 1_000_000

interface State {
  active: number
  uncollected: number
  confirmed: number
  transportErrors: number
}

function harness(init: Partial<State> = {}) {
  const state: State = { active: 0, uncollected: 0, confirmed: 0, transportErrors: 0, ...init }
  const counters: string[] = []
  const board = new SwarmBoard(() => {})
  const host: RootOrchestrationHost = {
    launch: () => {
      state.active += 1
    },
    isRunning: () => state.active > 0,
    activeChildren: () => state.active,
    uncollectedReports: () => state.uncollected,
    waitForWorkers: async () => '{}',
    provesRun: () => ({ authz: 1, nonAuthz: 0 }),
    confirmed: () => ({ authz: state.confirmed, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => state.transportErrors,
    repeatedRejectClasses: () => [],
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    openFrontier: () => ({ tier0Open: [] }),
    sourceModulesProgress: () => ({ inspected: 0, total: 0 }),
    spendUsd: () => 0,
    elapsedSec: () => 0,
    counter: name => void counters.push(name),
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 5, deadlineMs: NOW + 600_000, concurrencyTopology: { explicitOverride: 4 } },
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
  const finish = (disposition: string) => call('finish_scan', { disposition, summary: 'done' })
  return { state, counters, board, root, call, finish }
}

const textOf = (r: RootToolOutcome): string => (r.kind === 'output' ? r.text : '')

describe('G2 (a): fresh [host facts] delta after the one reflection', () => {
  it('never applies finish_scan while a sub-worker runs or its report is uncollected', async () => {
    const h = harness()
    assert.match(
      textOf(await h.call('spawn_worker', { area: 'src/api', brief: 'probe' })),
      /^spawned w1/,
    )
    for (let i = 0; i < 2; i += 1) {
      const held = await h.finish('inconclusive')
      assert.equal(held.kind, 'output', 'an unchanged in-flight snapshot is still held')
      const heldText = textOf(held)
      assert.ok(
        heldText.startsWith(
          '[host facts] finish_scan not applied: sub-worker results not delivered yet ' +
            '(uncollected_reports=0; wait_for_workers delivers them): ',
        ),
        heldText,
      )
      assert.match(heldText, / active_children=1 /)
    }
    h.state.active = 0
    h.state.uncollected = 1
    assert.match(textOf(await h.finish('inconclusive')), /\(uncollected_reports=1; /)
    assert.equal(h.counters.filter(c => c === 'root.finish.refused_children_in_flight').length, 3)
    assert.equal(h.root.disposition, null)
    h.state.uncollected = 0
    assert.match(textOf(await h.finish('inconclusive')), /one reflection per run/)
    const accepted = await h.finish('inconclusive')
    assert.deepEqual(accepted, { kind: 'finished', disposition: 'inconclusive', summary: 'done' })
    assert.equal(h.root.disposition, 'inconclusive')
  })

  it('emits a delta inlining new board leads / worker reports that landed after the reflection', async () => {
    const h = harness()
    h.board.postLead('w9', 'src/old', 'seen before the reflection')
    assert.match(textOf(await h.finish('inconclusive')), /board_leads_unclaimed=1: #1 \(w9\)/)
    h.board.postNote('w9', 'worker report: probed /a')
    h.board.postLead('w9', 'src/billing', 'tenant id flows unchecked')
    const text = textOf(await h.finish('inconclusive'))
    assert.match(text, /worker_reports_since=2 \(board #2\.\.#3\)/)
    assert.match(
      text,
      /\[host facts\] board_leads_unclaimed=1: #3 \(w9\) -> src\/billing: tenant id flows unchecked/,
    )
    assert.doesNotMatch(text, /seen before the reflection/)
    assert.equal((await h.finish('inconclusive')).kind, 'finished')
  })

  it("does not count the Root's own board posts as worker reports", async () => {
    const h = harness()
    await h.finish('inconclusive')
    h.board.postNote('root', 'root scratch note')
    assert.equal((await h.finish('inconclusive')).kind, 'finished')
  })
})

describe('G2 (b): verified needs a confirmation when transport-error proves are unresolved', () => {
  it('refuses verified with confirmed=0 and unresolved transport errors; inconclusive is accepted', async () => {
    const h = harness({ transportErrors: 2 })
    const refused = textOf(await h.finish('verified'))
    assert.match(refused, /disposition=verified refused: confirmed=0 transport_error_unresolved=2/)
    assert.match(refused, /disposition=inconclusive is accepted/)
    assert.ok(h.counters.includes('root.finish.verified_refused_transport_error'))
    assert.equal(h.root.disposition, null)
    assert.match(textOf(await h.finish('verified')), /refused/)
    assert.match(textOf(await h.finish('inconclusive')), /one reflection per run/)
    assert.match(h.root.hostFacts(), / transport_error_unresolved=2 /)
    assert.equal((await h.finish('inconclusive')).kind, 'finished')
    assert.equal(h.root.disposition, 'inconclusive')
  })

  it('accepts verified when a confirmation exists despite transport errors', async () => {
    const h = harness({ transportErrors: 1, confirmed: 1 })
    await h.finish('verified')
    assert.deepEqual(await h.finish('verified'), {
      kind: 'finished',
      disposition: 'verified',
      summary: 'done',
    })
  })

  it('ProveTransportErrorLedger tracks the latest verdict per oracle + operation key', () => {
    const ledger = new ProveTransportErrorLedger()
    const input = (opId: string): ProofScriptInput => ({ oracle: 'idor', script: '', opId })
    const verdict = (o: Partial<ProofScriptOutcome>): ProofScriptOutcome => ({
      confirmed: false,
      oracle: 'idor',
      round: 1,
      ...o,
    })
    ledger.settle(input('GET /a'), verdict({ errorClass: 'http_error' }))
    ledger.settle(input('GET /b'), verdict({ errorClass: 'http_error' }))
    assert.equal(ledger.unresolved(), 2)
    ledger.settle(input('GET /a'), verdict({ failedStage: 'kernel' }))
    assert.equal(ledger.unresolved(), 1)
    ledger.settle(input('GET /b'), verdict({ confirmed: true }))
    assert.equal(ledger.unresolved(), 0)
  })
})

describe('G2 (c): clean finish has zero turn / budget minimums', () => {
  it('accepts the second finish_scan at turn 0 with no spend, no children, no unseen leads', async () => {
    const h = harness()
    assert.match(textOf(await h.finish('verified')), /one reflection per run/)
    assert.deepEqual(await h.finish('verified'), {
      kind: 'finished',
      disposition: 'verified',
      summary: 'done',
    })
    assert.ok(!h.counters.includes('root.finish.reflection_delta'))
  })
})
