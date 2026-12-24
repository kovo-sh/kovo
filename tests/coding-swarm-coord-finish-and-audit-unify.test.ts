/**
 * Flash Conversion S4 (`FCJ-DISPATCH-3: a + b + c + d`) (< 5s):
 *   (a) a `finish_scan` refused for running sub-workers names the live `active_children=N` in its head line;
 *   (b) a `finish_scan` paired in the SAME Root turn with a `wait_for_workers` that delivered new reports / open leads
 *       is held (the model has not read them); the next turn (`acknowledgeRoleDeliveries`) applies it, and an empty wait never holds.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
  type RootToolOutcome,
  type RootWaitDelivery,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { acknowledgeRoleDeliveries } from '../src/server/engine/coding-swarm/root-session.ts'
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
    activeModes: () => ({ finder: 0, prover: 0 }),
    uncollectedReports: () => state.uncollected,
    waitForWorkers: async (): Promise<RootWaitDelivery> => ({ text: '{}', ...state.delivery }),
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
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
      acknowledgeRoleDeliveries(h.role)
      assert.equal(textOf(await h.wait()), '{}')
      const held = await h.finish()
      assert.equal(held.kind, 'output')
      assert.equal(
        textOf(held),
        `[host facts] finish_scan not applied: wait_for_workers delivered reports=${delivery.reports} ` +
          `open_leads=${delivery.openLeads} that no earlier turn has read yet; a finish_scan in a later turn applies`,
      )
      assert.equal(h.counters.filter(c => c === 'root.finish.held_same_turn_delivery').length, 1)
      assert.equal(h.root.disposition, null)
      acknowledgeRoleDeliveries(h.role) // the Root read the delivery: a new turn
      assert.equal((await h.finish()).kind, 'finished')
      assert.equal(h.root.disposition, 'inconclusive')
    }
  })

  it('an empty wait (heartbeat, nothing new) never holds a same-turn finish_scan', async () => {
    const h = harness()
    acknowledgeRoleDeliveries(h.role)
    await h.wait()
    assert.equal((await h.finish()).kind, 'finished')
    assert.ok(!h.counters.includes('root.finish.held_same_turn_delivery'))
  })

  it('accumulates every delivering wait of the turn; a running child keeps the active_children hold first', async () => {
    const h = harness()
    acknowledgeRoleDeliveries(h.role)
    h.state.delivery = { reports: 1, openLeads: 0 }
    await h.wait()
    h.state.delivery = { reports: 0, openLeads: 1 }
    await h.wait()
    assert.match(
      textOf(await h.finish()),
      /delivered reports=1 open_leads=1 that no earlier turn has read yet/,
    )
    h.state.active = 1
    assert.match(textOf(await h.finish()), /\(active_children=1 uncollected_reports=0; /)
  })
})
