/**
 * Root `finish_scan` without a frontier cage (C87 M2) (< 5s, $0): with `0` active children the first valid call is accepted
 * whatever is still unsent or refused, and the open work rides the per-turn footer (`refused_writes=<n>`,
 * `unsent_operations=<n>`) instead. A running sub-worker still holds the call (the one structural hold).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import type { RefusedWriteRow } from '../src/server/engine/coding-swarm/refused-write-lead.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { emptySurfaceHost, EMPTY_TALLY } from './helpers/root-surface-host.ts'
import { moneyLeft } from './helpers/main-part-money.ts'

const NOW = 1_000_000
const APPROVE: RefusedWriteRow = {
  method: 'POST',
  pathTemplate: '/orders/{id}/approve',
  refusal: { kind: 'shared_recon_destructive' },
}

function harness(open: {
  readonly refused?: readonly RefusedWriteRow[]
  readonly unsent?: number
}) {
  const state = { active: 0 }
  const counters: string[] = []
  const host: RootOrchestrationHost = {
    launch: () => {
      state.active += 1
    },
    isRunning: () => state.active > 0,
    stopWorker: () => 'not_running',
    activeChildren: () => state.active,
    uncollectedReports: () => 0,
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
    confirmed: () => ({ authz: 1, nonAuthz: 0 }),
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
    refusedWrites: () => open.refused ?? [],
    surfaceTally: () => ({ ...EMPTY_TALLY, unsent: open.unsent ?? 0 }),
    spendUsd: () => 4,
    mainPartMoney: () => moneyLeft(10, 4),
    elapsedSec: () => 540,
    counter: name => void counters.push(name),
  }
  const root = new RootOrchestrator({
    cfg: {
      budgetUsd: 10,
      deadlineMs: NOW + 1260 * 1000,
      concurrencyTopology: { explicitOverride: 3 },
    },
    board: new SwarmBoard(),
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
  const finish = (disposition: string) => call('finish_scan', { disposition, summary: 'done' })
  return { state, counters, root, call, finish }
}

const noFrontierCage = (counters: readonly string[]): void => {
  assert.ok(!counters.includes('root.finish.refused_tier0_unattempted'), counters.join(','))
  assert.ok(!counters.some(c => c.startsWith('root.finish.verified_refused_')), counters.join(','))
  assert.ok(!counters.some(c => c.startsWith('root.finish.reflection')), counters.join(','))
}

describe('finish_scan: no frontier cage', () => {
  it('accepts call #1 over six unsent operations', async () => {
    const h = harness({ unsent: 6 })
    assert.match(h.root.hostFacts(), / unsent_operations=6 /)
    const accepted = await h.finish('inconclusive')
    assert.deepEqual(accepted, { kind: 'finished', disposition: 'inconclusive', summary: 'done' })
    noFrontierCage(h.counters)
    assert.ok(h.counters.includes('root.finish.inconclusive'))
  })

  it('accepts call #1 beside a refused POST /orders/{id}/approve no isolated round sent', async () => {
    for (const disposition of ['verified', 'inconclusive', 'budget', 'deadline']) {
      const h = harness({ refused: [APPROVE], unsent: 6 })
      assert.match(h.root.hostFacts(), / refused_writes=1 /)
      const accepted = await h.finish(disposition)
      assert.deepEqual(accepted, { kind: 'finished', disposition, summary: 'done' })
      assert.equal(h.root.disposition, disposition)
      noFrontierCage(h.counters)
    }
  })

  it('still holds while a sub-worker runs (the one structural hold), then accepts', async () => {
    const h = harness({ refused: [APPROVE] })
    await h.call('spawn_worker', { duty: 'prover', area: 'src/orders', brief: 'probe approve' })
    assert.equal(h.state.active, 1)
    const held = await h.finish('inconclusive')
    assert.equal(held.kind, 'output')
    assert.ok(h.counters.includes('root.finish.refused_children_in_flight'))
    h.state.active = 0
    assert.equal((await h.finish('inconclusive')).kind, 'finished')
    noFrontierCage(h.counters)
  })
})
