/**
 * Root `finish_scan` without a tier-0 cage (C87 M2) (< 5s, $0): unattempted tier-0 obligations never hold
 * `finish_scan`. With `0` active children the first valid call is accepted whatever the frontier holds (post-confirm
 * `variant_sweep` duplicates or a distinct unconfirmed endpoint alike), `root.finish.refused_tier0_unattempted` is
 * never counted, and the full frontier rides the per-turn footer (`tier0_open=<n>`) instead. A running sub-worker
 * still holds the call (the one structural hold). Rows are minted by the real ledger producer
 * (`planConfirmedExpansion`) and keyed by the real ledger codec (`coverageObligationKey`).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  planConfirmedExpansion,
  type CoverageActor,
  type LedgerObligation,
} from '../src/server/core/coverage/coverage-summary.ts'
import { coverageObligationKey } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import type { CoverageObligationSignature } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  RootOrchestrator,
  type RootFrontierLead,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'

const NOW = 1_000_000
const ORIGIN = 'http://app.test'
const ACTORS: readonly CoverageActor[] = ['a', 'b', 'c', 'd', 'e', 'f'].map(r => ({
  role: `persona_${r}`,
  authenticated: true,
}))

function keyOf(sig: CoverageObligationSignature): string {
  const key = coverageObligationKey(sig)
  assert.ok(key !== null, `unkeyable signature ${JSON.stringify(sig)}`)
  return key
}

/** A ledger row as the host frontier hands it to the Root (a `LedgerObligation`). */
function row(
  sig: CoverageObligationSignature,
  o: { attempts?: number; parentKey?: string | null; outcome?: 'open' | 'confirmed' } = {},
): LedgerObligation {
  return {
    ...sig,
    key: keyOf(sig),
    tier: 0,
    outcome: o.outcome ?? 'open',
    attempts: o.attempts ?? 0,
    lastReasonCode: null,
    receiptId: o.outcome === 'confirmed' ? 'rcpt-1' : null,
    kind: o.parentKey ? 'variant_sweep' : 'blackbox_frontier',
    handlerRef: null,
    parentKey: o.parentKey ?? null,
  }
}

const sig = (method: string, pathTemplate: string): CoverageObligationSignature => ({
  origin: ORIGIN,
  method,
  pathTemplate,
  actorRole: 'persona_owner',
  oracleFamily: 'idor',
  paramOrBodyShapeHash: 'shape-1',
})

/** The confirmed `GET /items/:id/edit` parent's six real post-confirm `variant_sweep` rows. */
function confirmedEditSweeps(): LedgerObligation[] {
  const parent = row(sig('GET', '/items/:id/edit'), { attempts: 1, outcome: 'confirmed' })
  const sweeps = planConfirmedExpansion(parent, [], ACTORS).map(s =>
    row(s.signature, { parentKey: parent.key }),
  )
  assert.equal(sweeps.length, 6)
  return sweeps
}

function harness(tier0Open: readonly RootFrontierLead[], o: { confirmed?: number } = {}) {
  const state = { active: 0 }
  const counters: string[] = []
  const host: RootOrchestrationHost = {
    launch: () => {
      state.active += 1
    },
    isRunning: () => state.active > 0,
    stopWorker: () => 'not_running',
    activeChildren: () => state.active,
    activeModes: () => ({ finder: 0, prover: 0 }),
    uncollectedReports: () => 0,
    waitForWorkers: async () => ({ text: '{}', reports: 0, openLeads: 0 }),
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
    confirmed: () => ({ authz: o.confirmed ?? 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: { notApplicable: 0, noRound: 0, hostUnarmed: 0, kernelOpen: 0, transient: 0 },
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    openFrontier: () => ({ tier0Open }),
    sourceModulesProgress: () => ({ inspected: 2, total: 9, dirsTouched: 0, dirsTotal: 0 }),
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
    spendUsd: () => 4,
    elapsedSec: () => 540,
    counter: name => void counters.push(name),
  }
  const root = new RootOrchestrator({
    cfg: {
      budgetUsd: 10,
      deadlineMs: NOW + 1260 * 1000,
      concurrencyTopology: { explicitOverride: 3 },
    },
    board: new SwarmBoard(() => {}),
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
  return { state, counters, root, call, finish }
}

const noTier0Cage = (counters: readonly string[]): void => {
  assert.ok(!counters.includes('root.finish.refused_tier0_unattempted'), counters.join(','))
  assert.ok(!counters.some(c => c.startsWith('root.finish.verified_refused_')), counters.join(','))
  assert.ok(!counters.some(c => c.startsWith('root.finish.reflection')), counters.join(','))
}

describe('finish_scan: no tier-0 cage', () => {
  it('accepts call #1 over six unattempted post-confirm sweep rows', async () => {
    const h = harness(confirmedEditSweeps(), { confirmed: 1 })
    assert.match(h.root.hostFacts(), / tier0_open=6 /)
    const accepted = await h.finish('inconclusive')
    assert.deepEqual(accepted, { kind: 'finished', disposition: 'inconclusive', summary: 'done' })
    noTier0Cage(h.counters)
    assert.ok(h.counters.includes('root.finish.inconclusive'))
  })

  it('accepts call #1 beside a distinct unattempted, unconfirmed POST /orders/:id/approve', async () => {
    for (const disposition of ['verified', 'inconclusive', 'budget', 'deadline']) {
      const h = harness([...confirmedEditSweeps(), row(sig('POST', '/orders/:id/approve'))])
      const accepted = await h.finish(disposition)
      assert.deepEqual(accepted, { kind: 'finished', disposition, summary: 'done' })
      assert.equal(h.root.disposition, disposition)
      noTier0Cage(h.counters)
    }
  })

  it('still holds while a sub-worker runs (the one structural hold), then accepts', async () => {
    const h = harness([row(sig('POST', '/orders/:id/approve'))])
    await h.call('spawn_worker', { area: 'src/orders', brief: 'probe approve' })
    assert.equal(h.state.active, 1)
    const held = await h.finish('inconclusive')
    assert.equal(held.kind, 'output')
    assert.ok(h.counters.includes('root.finish.refused_children_in_flight'))
    h.state.active = 0
    assert.equal((await h.finish('inconclusive')).kind, 'finished')
    noTier0Cage(h.counters)
  })
})
