/**
 * Flash Conversion S4 (`FCJ-DISPATCH-3: a + b + c + d`) (< 5s):
 *   (a) a `finish_scan` refused for running sub-workers names the live `active_children=N` in its head line;
 *   (b) a `finish_scan` paired in the SAME Root turn with a `wait_for_workers` that delivered new reports / open leads
 *       is held (the model has not read them); the next turn (`beginRoleTurn`) applies it, and an empty wait never holds;
 *   (c) a board lead that went `open -> covering -> open` between two waits is re-emitted in the next `openLeads` delta;
 *   (d) `audit` workers run the full Script API: `kovo-run` is never refused, their head carries the Script API and the
 *       run-facts oracle line, and the false `AUDIT_WORKER_HOST_FACTS` export is gone.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { openBoardLeadsSince } from '../src/server/engine/coding-swarm/board-lead-claims.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
  type RootToolOutcome,
  type RootWaitDelivery,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { beginRoleTurn, countKovoRun } from '../src/server/engine/coding-swarm/root-session.ts'
import { codingSwarmProofApiPreamble } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import * as doctrine from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'

const NOW = 1_000_000

function harness() {
  const state = { active: 0, uncollected: 0, delivery: { reports: 0, openLeads: 0 } }
  const counters: string[] = []
  const board = new SwarmBoard(() => {})
  const host: RootOrchestrationHost = {
    launch: () => void (state.active += 1),
    isRunning: () => state.active > 0,
    stopWorker: () => 'not_running',
    activeChildren: () => state.active,
    uncollectedReports: () => state.uncollected,
    activeWorkerFacts: () => [],
    waitForWorkers: async (): Promise<RootWaitDelivery> => ({ text: '{}', ...state.delivery }),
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
  const role = { kind: 'root', orchestrator: root, brief: '' } as const
  const call = (name: string, args: Record<string, unknown>) =>
    root.dispatch({
      id: name,
      type: 'function',
      function: { name, arguments: JSON.stringify(args) },
    })
  const finish = () => call('finish_scan', { disposition: 'inconclusive', summary: 'done' })
  const wait = () => call('wait_for_workers', {})
  return { state, counters, root, role, call, finish, wait }
}

const textOf = (r: RootToolOutcome): string => (r.kind === 'output' ? r.text : '')

describe('(a) truthful active_children on a refused finish_scan', () => {
  it('names the exact live active_children=N in the refusal head', async () => {
    const h = harness()
    await h.call('spawn_worker', { area: 'src/a', brief: 'probe a' })
    await h.call('spawn_worker', { area: 'src/b', brief: 'probe b' })
    const held = textOf(await h.finish())
    assert.ok(
      held.startsWith(
        '[host facts] finish_scan not applied: sub-worker results not delivered yet ' +
          '(active_children=2 uncollected_reports=0; wait_for_workers delivers them): ',
      ),
      held,
    )
    h.state.active = 1
    assert.match(textOf(await h.finish()), /\(active_children=1 uncollected_reports=0; /)
    assert.equal(h.root.disposition, null)
  })
})

describe('(b) same-turn wait_for_workers + finish_scan hold', () => {
  it('holds a finish_scan after a same-turn wait delivered reports or leads; the next turn applies it', async () => {
    for (const delivery of [
      { reports: 1, openLeads: 0 },
      { reports: 0, openLeads: 2 },
    ]) {
      const h = harness()
      h.state.delivery = delivery
      beginRoleTurn(h.role)
      assert.equal(textOf(await h.wait()), '{}')
      const held = await h.finish()
      assert.equal(held.kind, 'output')
      assert.equal(
        textOf(held),
        `[host facts] finish_scan not applied: wait_for_workers delivered reports=${delivery.reports} ` +
          `open_leads=${delivery.openLeads} earlier in this same turn, not read yet; a finish_scan in a later turn applies`,
      )
      assert.equal(h.counters.filter(c => c === 'root.finish.held_same_turn_delivery').length, 1)
      assert.equal(h.root.disposition, null)
      beginRoleTurn(h.role) // the Root read the delivery: a new turn
      assert.equal((await h.finish()).kind, 'finished')
      assert.equal(h.root.disposition, 'inconclusive')
    }
  })

  it('an empty wait (heartbeat, nothing new) never holds a same-turn finish_scan', async () => {
    const h = harness()
    beginRoleTurn(h.role)
    await h.wait()
    assert.equal((await h.finish()).kind, 'finished')
    assert.ok(!h.counters.includes('root.finish.held_same_turn_delivery'))
  })

  it('accumulates every delivering wait of the turn; a running child keeps the active_children hold first', async () => {
    const h = harness()
    beginRoleTurn(h.role)
    h.state.delivery = { reports: 1, openLeads: 0 }
    await h.wait()
    h.state.delivery = { reports: 0, openLeads: 1 }
    await h.wait()
    assert.match(
      textOf(await h.finish()),
      /delivered reports=1 open_leads=1 earlier in this same turn/,
    )
    h.state.active = 1
    assert.match(textOf(await h.finish()), /\(active_children=1 uncollected_reports=0; /)
  })
})

describe('(c) open -> covering -> open leads are re-emitted', () => {
  it('re-emits a lead whose verify worker exited unproved between two waits', () => {
    const board = new SwarmBoard(() => {})
    const lead = board.postLead('w9', 'src/billing', 'tenant id flows unchecked').event
    const first = openBoardLeadsSince(board.readDeltaSince(0).events, 0)
    assert.deepEqual(
      first.openLeads.map(l => l.seq),
      [lead.seq],
    )
    const cursor = board.head
    assert.deepEqual(openBoardLeadsSince(board.readDeltaSince(0).events, cursor).openLeads, [])
    board.recordWorkerLifecycle('w1', { phase: 'spawned', mode: 'verify', area: 'src' })
    board.recordWorkerLifecycle('w1', { phase: 'stopped', reason: 'finished', proveCalls: 0 })
    const again = openBoardLeadsSince(board.readDeltaSince(0).events, cursor)
    assert.equal(again.openLeadCount, 1)
    assert.deepEqual(
      again.openLeads.map(l => l.seq),
      [lead.seq],
      'open -> covering -> open is re-emitted',
    )
    // An unchanged lead is still reported once per claim change, never again.
    assert.deepEqual(openBoardLeadsSince(board.readDeltaSince(0).events, board.head).openLeads, [])
  })

  it('an audit spawn never changes a claim, so it never re-emits a lead', () => {
    const board = new SwarmBoard(() => {})
    board.postLead('w9', 'src/billing', 'lead')
    const cursor = board.head
    board.recordWorkerLifecycle('w1', { phase: 'spawned', mode: 'audit', area: 'src' })
    board.recordWorkerLifecycle('w1', { phase: 'stopped', reason: 'finished', proveCalls: 0 })
    assert.deepEqual(openBoardLeadsSince(board.readDeltaSince(0).events, cursor).openLeads, [])
  })
})

describe('(d) audit workers on the full Script API', () => {
  it('never refuses an audit kovo-run (explore or prove), counting the egress split', () => {
    const audit = { kind: 'child', mode: 'audit', brief: '' } as const
    const counters: string[] = []
    countKovoRun(audit, n => void counters.push(n), ['--prove', 'bola'])
    countKovoRun(audit, n => void counters.push(n), ['--help'])
    assert.deepEqual(counters, [
      'worker.audit_kovo_run_egress',
      'worker.audit_kovo_run_zero_egress',
    ])
  })

  it('the audit head carries the Script API, safety rules and oracle facts; AUDIT_WORKER_HOST_FACTS is gone', () => {
    const prompt = doctrine.buildWorkerSystemPrompt(
      {
        allowedOrigins: ['http://a.test'],
        personas: [{ id: 'a', authenticated: true, tenant: 't1', role: 'member' }],
        repo: null,
        kernel: { listOracles: () => [] },
        telemetry: { recordCounter: () => {} },
      },
      'http://a.test/',
      'child_audit',
    )
    assert.ok(prompt.startsWith('You are a source audit worker'))
    assert.ok(prompt.includes(codingSwarmProofApiPreamble('bash')))
    assert.ok(prompt.includes(doctrine.NON_DESTRUCTIVE_SAFETY_RULES))
    assert.match(prompt, /^Unavailable this run \(kernel\): /m)
    assert.doesNotMatch(prompt, /egress is disabled|kovo-run calls are refused/)
    assert.equal('AUDIT_WORKER_HOST_FACTS' in doctrine, false)
  })
})
