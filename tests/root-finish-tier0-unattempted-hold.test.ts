/**
 * Root `finish_scan` without the tier-0 hold (C87 M2) (< 5s, $0): unattempted tier-0 obligations (ledger
 * `attempts === 0`) never hold `finish_scan`. The Root reads them as raw facts instead (`tier0_open=<n>` in every
 * footer, every row unclipped in `/kovo-shared/finish-facts.json`) and decides; the one hold left is structural.
 *
 *   (a) the Wave-4 pattern at 60% budget left with 20 unattempted tier-0 obligations: call #1 is accepted and spills
 *       all 20 rows (zero `(+N more)`), with no `root.finish.refused_tier0_unattempted` / runway-release counter;
 *   (b) a spawned sub-worker still holds the call until its report is delivered (`held_children_in_flight` spilled),
 *       then the next call is accepted with every tier-0 obligation still unattempted.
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
  type RootToolOutcome,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'

const NOW = 1_000_000

const lead = (i: number, attempts = 0): RootFrontierLead => ({
  key: `k-o${i}`,
  parentKey: null,
  method: 'POST',
  pathTemplate: `/api/o${i}`,
  oracleFamily: 'idor',
  handlerRef: `src/routes/o${i}.ts`,
  attempts,
  outcome: 'open',
})

interface State {
  spend: number
  elapsed: number
  proves: number
  active: number
  /** Settled attempts per tier-0 obligation (the host ledger's `attempts`). */
  tier0: number[]
}

function harness(
  o: {
    budgetUsd?: number
    windowSec?: number | null
    init?: Partial<State>
  } = {},
) {
  const state: State = {
    spend: 4,
    elapsed: 540,
    proves: 0,
    active: 0,
    tier0: Array.from({ length: 20 }, () => 0),
    ...o.init,
  }
  const counters: string[] = []
  const board = new SwarmBoard(() => {})
  const host: RootOrchestrationHost = {
    launch: () => void (state.active += 1),
    isRunning: () => state.active > 0,
    stopWorker: () => 'not_running',
    activeChildren: () => state.active,
    uncollectedReports: () => 0,
    activeWorkerFacts: () => [],
    waitForWorkers: async () => ({ text: '{}', reports: 0, openLeads: 0 }),
    provesRun: () => ({ authz: state.proves, nonAuthz: 0 }),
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
    openFrontier: () => ({ tier0Open: state.tier0.map((attempts, i) => lead(i, attempts)) }),
    sourceModulesProgress: () => ({ inspected: 2, total: 9 }),
    spendUsd: () => state.spend,
    elapsedSec: () => state.elapsed,
    counter: name => void counters.push(name),
  }
  const windowSec = o.windowSec === undefined ? 1260 : o.windowSec
  const root = new RootOrchestrator({
    cfg: {
      budgetUsd: o.budgetUsd ?? 10,
      deadlineMs: windowSec === null ? undefined : NOW + windowSec * 1000,
      concurrencyTopology: { explicitOverride: 3 },
    },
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
  const finish = () => call('finish_scan', { disposition: 'inconclusive', summary: 'done' })
  const count = (name: string) => counters.filter(c => c === name).length
  return { state, counters, board, root, call, finish, count }
}

const textOf = (r: RootToolOutcome): string => (r.kind === 'output' ? r.text : '')
const ACCEPTED = { kind: 'finished', disposition: 'inconclusive', summary: 'done' } as const

/** Run `body` with the run plane bound to a fresh dir; `read()` parses the latest spill. */
async function withPlane(
  h: ReturnType<typeof harness>,
  body: (read: () => { status: string; tier0Open: RootFrontierLead[] }) => Promise<void>,
): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-tier0-no-hold-'))
  try {
    h.root.bindSharedPlane({ hostDir: dir, mountedAt: '/kovo-shared' })
    await body(() => JSON.parse(readFileSync(join(dir, FINISH_FACTS_FILE), 'utf8')))
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

const noTier0Cage = (counters: readonly string[]): void =>
  assert.ok(
    !counters.some(
      c =>
        c === 'root.finish.refused_tier0_unattempted' ||
        c.startsWith('root.finish.accepted_') ||
        c.startsWith('root.finish.reflection'),
    ),
    counters.join(','),
  )

describe('(a) unattempted tier-0 obligations never hold finish_scan', () => {
  it('accepts call #1 at 60% budget left with 20 unattempted tier-0 obligations, spilling every row', async () => {
    const h = harness()
    assert.match(h.root.hostFacts(), /^left=\$6\.00 \(60%\) \/ 1260s .* tier0_open=20 /)
    await withPlane(h, async read => {
      assert.deepEqual(await h.finish(), ACCEPTED)
      const facts = read()
      assert.equal(facts.status, 'accepted')
      assert.deepEqual(
        facts.tier0Open.map(l => l.pathTemplate),
        Array.from({ length: 20 }, (_, i) => `/api/o${i}`),
      )
      assert.ok(facts.tier0Open.every(l => l.attempts === 0))
    })
    assert.equal(h.root.disposition, 'inconclusive')
    noTier0Cage(h.counters)
  })
})

describe('(b) the one structural hold: sub-worker results not yet delivered', () => {
  it('holds while a spawned worker runs, then accepts with every tier-0 obligation still unattempted', async () => {
    const h = harness()
    await withPlane(h, async read => {
      assert.match(
        textOf(await h.call('spawn_worker', { area: 'src/routes', brief: 'probe' })),
        /^spawned w1/,
      )
      assert.match(textOf(await h.finish()), /sub-worker results not delivered yet/)
      assert.equal(read().status, 'held_children_in_flight')
      assert.equal(h.count('root.finish.refused_children_in_flight'), 1)
      h.state.active = 0
      assert.deepEqual(await h.finish(), ACCEPTED)
      assert.equal(read().status, 'accepted')
      assert.equal(read().tier0Open.length, 20)
    })
    noTier0Cage(h.counters)
  })
})
