/**
 * Root finish_scan (C87 M2) (< 5s): ONE structural hold, zero reflection / delta / label cages.
 *
 *   (a) `finish_scan` is never applied while a sub-worker runs or its settled report is uncollected; once both are
 *       `0` the next valid call is accepted at once (no reflection, no delta on new board leads / worker reports);
 *   (b) `disposition=verified` with `confirmed=0` and unresolved transport-error proves is accepted as the model's
 *       advisory label (`root.finish.verified_refused_*` never counted); the raw transport fact stays on the footer;
 *       `ProveTransportErrorLedger` resolves a key on any later non-transport verdict;
 *   (c) a clean finish is accepted on call #1 at turn 0 with no spend: no turn or budget minimum.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  ProofScriptInput,
  ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { ProveTransportErrorLedger } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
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
    stopWorker: () => 'not_running',
    activeChildren: () => state.active,
    activeModes: () => ({ finder: 0, prover: 0 }),
    uncollectedReports: () => state.uncollected,
    waitForWorkers: async () => ({ text: '{}', reports: 0, openLeads: 0 }),
    provesRun: () => ({ authz: 1, nonAuthz: 0 }),
    confirmed: () => ({ authz: state.confirmed, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => state.transportErrors,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: { notApplicable: 0, noRound: 0, hostUnarmed: 0, kernelOpen: 0, transient: 0 },
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    openFrontier: () => ({ tier0Open: [] }),
    sourceModulesProgress: () => ({ inspected: 0, total: 0, dirsTouched: 0, dirsTotal: 0 }),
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
    spendUsd: () => 0,
    elapsedSec: () => 0,
    counter: name => void counters.push(name),
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 5, deadlineMs: NOW + 600_000, concurrencyTopology: { explicitOverride: 4 } },
    board,
    host,
    rootId: 'root',
    hostMemory: { memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 },
    leadPacket: () => null,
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
const finished = (disposition: string) => ({ kind: 'finished', disposition, summary: 'done' })

describe('(a) the one structural hold: sub-worker results in flight', () => {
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
            '(active_children=1 uncollected_reports=0; wait_for_workers delivers them): ',
        ),
        heldText,
      )
      assert.match(heldText, / active_children=1 /)
    }
    h.state.active = 0
    h.state.uncollected = 1
    assert.match(
      textOf(await h.finish('inconclusive')),
      /\(active_children=0 uncollected_reports=1; /,
    )
    assert.equal(h.counters.filter(c => c === 'root.finish.refused_children_in_flight').length, 3)
    assert.equal(h.root.disposition, null)
    h.state.uncollected = 0
    assert.deepEqual(await h.finish('inconclusive'), finished('inconclusive'))
    assert.equal(h.root.disposition, 'inconclusive')
    assert.match(
      textOf(await h.finish('verified')),
      /already accepted \(disposition=inconclusive\)/,
    )
  })

  it('new board leads and worker reports never hold or re-open a finish', async () => {
    const h = harness()
    h.board.postLead('w9', 'src/old', 'seen before')
    h.board.postNote('w9', 'worker report: probed /a')
    h.board.postLead('w9', 'src/billing', 'tenant id flows unchecked')
    assert.match(h.root.hostFacts(), / board_leads=2 /)
    assert.deepEqual(await h.finish('inconclusive'), finished('inconclusive'))
    assert.ok(!h.counters.some(c => c.startsWith('root.finish.reflection')), h.counters.join(','))
  })
})

describe('(b) the disposition is advisory: no verified-label refusal', () => {
  it('accepts verified with confirmed=0 and unresolved transport errors on call #1', async () => {
    const h = harness({ transportErrors: 2 })
    assert.match(h.root.hostFacts(), / transport_error_unresolved=2 /)
    assert.deepEqual(await h.finish('verified'), finished('verified'))
    assert.equal(h.root.disposition, 'verified')
    assert.ok(
      !h.counters.some(c => c.startsWith('root.finish.verified_refused_')),
      h.counters.join(','),
    )
    assert.ok(h.counters.includes('root.finish.verified'))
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

describe('(c) clean finish has zero turn / budget minimums', () => {
  it('accepts the first finish_scan at turn 0 with no spend, no children', async () => {
    const h = harness()
    assert.deepEqual(await h.finish('verified'), finished('verified'))
    assert.ok(!h.counters.includes('root.finish.refused_children_in_flight'))
  })
})
