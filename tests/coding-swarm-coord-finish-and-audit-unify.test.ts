/**
 * Flash Conversion S4 (`FCJ-DISPATCH-3: a + b + c + d`) (< 5s):
 *   (a) a `finish_scan` refused for running sub-workers names the live `active_children=N` in its head line;
 *   (b) a settled report not pushed yet holds it too; once pushed and read, the next call applies.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
  type RootToolOutcome,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'
import { moneyLeft } from './helpers/main-part-money.ts'

const NOW = 1_000_000

function harness() {
  const state = { active: 0, uncollected: 0 }
  const counters: string[] = []
  const board = new SwarmBoard(() => {})
  const host: RootOrchestrationHost = {
    launch: () => void (state.active += 1),
    isRunning: () => state.active > 0,
    stopWorker: () => 'not_running',
    activeChildren: () => state.active,
    uncollectedReports: () => state.uncollected,
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: {
        policySealed: 0,
        notApplicable: 0,
        noRound: 0,
        hostUnarmed: 0,
        kernelOpen: 0,
        transient: 0,
      },
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    ...emptySurfaceHost(),
    spendUsd: () => 0,
    mainPartMoney: () => moneyLeft(5, 0),
    elapsedSec: () => 0,
    counter: name => void counters.push(name),
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 5, deadlineMs: NOW + 600_000, concurrencyTopology: { explicitOverride: 4 } },
    board,
    host,
    rootId: 'root',
    hostMemory: () => ({ memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 }),
    leadPacket: () => null,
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

describe('(a) truthful active_children on a refused finish_scan', () => {
  it('names the exact live active_children=N in the refusal head', async () => {
    const h = harness()
    await h.call('spawn_worker', { duty: 'prover', area: 'src/a', brief: 'probe a' })
    await h.call('spawn_worker', { duty: 'prover', area: 'src/b', brief: 'probe b' })
    const held = textOf(await h.finish())
    assert.ok(
      held.startsWith(
        '[host facts] finish_scan not applied: sub-worker results not delivered yet ' +
          '(active_children=2 uncollected_reports=0): ',
      ),
      held,
    )
    h.state.active = 1
    assert.match(textOf(await h.finish()), /\(active_children=1 uncollected_reports=0\)/)
    assert.equal(h.root.disposition, null)
  })
})

describe('(b) an undelivered report holds finish_scan', () => {
  it('holds without parking the session, and applies once the report was pushed', async () => {
    const h = harness()
    h.state.uncollected = 1
    assert.match(textOf(await h.finish()), /\(active_children=0 uncollected_reports=1\)/)
    assert.equal(h.root.takeYield(), false, 'the report is there: the next turn reads it at once')
    h.state.uncollected = 0
    assert.equal((await h.finish()).kind, 'finished')
    assert.deepEqual(
      h.counters.filter(c => c.startsWith('root.finish.')).filter(c => !c.includes('facts')),
      ['root.finish.refused_children_in_flight', 'root.finish.inconclusive'],
    )
  })
})
