/**
 * Root `finish_scan` label honesty without a label cage (C87 M2) (< 5s, $0): the model's disposition is advisory.
 * `disposition=verified` at `confirmed=0` is accepted on call #1 even while transport-failed proves are unresolved,
 * tier-0 obligations are open and board leads are unclaimed (no `root.finish.verified_refused_*`); honesty lives in
 * the raw facts instead: the per-turn footer names every pending fact, and `/kovo-shared/finish-facts.json` records
 * the advisory label beside the receipt-derived `hostVerified` (`confirmed > 0`).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { FINISH_FACTS_FILE } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  RootOrchestrator,
  type RootFrontierLead,
  type RootOrchestrationHost,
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

/** Budget and window left, `0` active children: any non-acceptance would be a deleted label cage. */
function harness(init: Partial<State> = {}) {
  const state: State = { confirmed: 0, transportErrors: 0, tier0Open: [], ...init }
  const counters: string[] = []
  const board = new SwarmBoard(() => {})
  const host: RootOrchestrationHost = {
    launch: () => {},
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => 0,
    uncollectedReports: () => 0,
    activeWorkerFacts: () => [],
    waitForWorkers: async () => ({ text: '{}', reports: 0, openLeads: 0 }),
    provesRun: () => ({ authz: 1, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: state.confirmed }),
    unresolvedTransportErrorProves: () => state.transportErrors,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: { notApplicable: 0, gap: 0, transient: 0 },
      lastByWorker: new Map(),
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    openFrontier: () => ({ tier0Open: state.tier0Open }),
    sourceModulesProgress: () => ({ inspected: 0, total: 0 }),
    spendUsd: () => 1,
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

const ACCEPTED_VERIFIED = { kind: 'finished', disposition: 'verified', summary: 'done' } as const

/** Accept `verified` on call #1 with the plane bound; returns the spilled `finish-facts.json`. */
async function finishVerified(h: ReturnType<typeof harness>): Promise<Record<string, unknown>> {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-finish-honesty-'))
  try {
    h.root.bindSharedPlane({ hostDir: dir, mountedAt: '/kovo-shared' })
    assert.deepEqual(await h.finish('verified'), ACCEPTED_VERIFIED)
    assert.equal(h.root.disposition, 'verified')
    assert.ok(
      !h.counters.some(c => c.startsWith('root.finish.verified_refused_')),
      h.counters.join(','),
    )
    return JSON.parse(readFileSync(join(dir, FINISH_FACTS_FILE), 'utf8'))
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

describe('finish_scan verified label is advisory', () => {
  it('accepts verified at confirmed=0 on call #1; the footer and the spill carry every pending fact', async () => {
    const h = harness({ transportErrors: 2, tier0Open: [lead(0), lead(1)] })
    h.board.postLead('w1', 'src/billing', 'tenant id flows unchecked')
    assert.match(
      h.root.hostFacts(),
      / confirmed=0 \(authz=0 non_authz=0\) transport_error_unresolved=2 board_leads_unclaimed=1 tier0_open=2 /,
    )
    const facts = await finishVerified(h)
    assert.equal(facts.disposition, 'verified')
    assert.equal(facts.hostVerified, false, 'hostVerified is derived from kernel receipts alone')
    assert.equal((facts.tier0Open as unknown[]).length, 2)
    assert.equal((facts.boardLeadsUnclaimed as unknown[]).length, 1)
  })

  it('a confirmation makes hostVerified true whatever is still pending', async () => {
    const h = harness({ confirmed: 1, transportErrors: 3, tier0Open: [lead(0)] })
    h.board.postLead('w1', 'src/api', 'unprobed handler')
    const facts = await finishVerified(h)
    assert.equal(facts.hostVerified, true)
  })

  it('a lead a worker was spawned on is no longer an unclaimed board lead', async () => {
    const h = harness()
    h.board.postLead('w9', 'src/api', 'unprobed handler')
    h.board.recordWorkerLifecycle('w1', { phase: 'spawned', mode: 'verify', area: 'src/api/users' })
    assert.doesNotMatch(h.root.hostFacts(), /board_leads_unclaimed=/)
    const facts = await finishVerified(h)
    assert.deepEqual(facts.boardLeadsUnclaimed, [])
    assert.equal(facts.hostVerified, false)
  })
})
