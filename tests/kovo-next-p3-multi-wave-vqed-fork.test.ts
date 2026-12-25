/**
 * KOVO-NEXT-P3: the byte-identical KV-prefix `attempt_group` fork with first-`CONFIRMED` sibling cancel and the board's
 * calibrated-severity confirmation tally.
 */
import { operationKey } from './helpers/branded-seams.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createKvPrefixGuard } from '../src/server/engine/live-turn-kv-prefix.ts'
import type { RouteCoverageFacts } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import type { SwarmConfirmationInput } from '../src/server/engine/coding-swarm/shared-plane-receipts.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  AttemptGroupForks,
  forkBranchFactor,
  forkWorkerPrefix,
} from '../src/server/engine/coding-swarm/worker-prefix-fork.ts'

const NOW = 1_000_000

const EMPTY_ROUTES: RouteCoverageFacts = {
  redirected_writes: [],
  unprovedLive2xxOps: [],
  routeStrataGaps: [],
  untouchedDirs: [],
  unprobedRoutes: [],
  notFoundOnlyRoutes: [],
  observedLivePrefixes: [],
  unprefixedNotFoundOnly: [],
  thrashRoutes: [],
}

const ROUTES: RouteCoverageFacts = {
  ...EMPTY_ROUTES,
  thrashRoutes: [{ op: 'GET /api/a/:id', nonConfirming: 6 }],
  redirected_writes: [],
  unprovedLive2xxOps: [
    {
      op: 'GET /api/b/:id',
      strata2xx: ['tenant=t1,role=user', 'tenant=t2,role=user'],
      sightings: [],
    },
  ],
  notFoundOnlyRoutes: [{ op: 'GET /api/c', strata: ['anonymous'] }],
  unprobedRoutes: ['DELETE /api/d/:id', 'GET /api/a/:id'],
}

function rootHarness() {
  const board = new SwarmBoard(() => assert.fail('no truncation expected'))
  const counters: string[] = []
  const host: RootOrchestrationHost = {
    launch: () => {},
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => 0,
    activeModes: () => ({ finder: 0, prover: 0 }),
    uncollectedReports: () => 0,
    waitForWorkers: async () => ({ text: '{}', reports: 0, openLeads: 0 }),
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
    routeCoverage: () => ROUTES,
    spendUsd: () => 1,
    elapsedSec: () => 30,
    counter: name => void counters.push(name),
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 4, deadlineMs: NOW + 120_000, concurrencyTopology: { explicitOverride: 3 } },
    board,
    host,
    rootId: 'coordinator',
    hostMemory: { memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 },
    leadPacket: () => null,
    now: () => NOW,
  })
  const call = (name: string, args: unknown) =>
    root.dispatch({
      id: `c-${name}`,
      type: 'function',
      function: { name, arguments: JSON.stringify(args) },
    })
  return { board, root, counters, call }
}

describe('byte-identical KV-prefix attempt_group fork', () => {
  const SYSTEM = 'run-constant worker system prompt'
  const LEAD = { route: operationKey('GET /api/items/:id'), oracle: 'bola' }
  const settles = (workerId: string) => ({
    workerId,
    oracle: 'bola',
    operationKey: 'GET /api/items/:id',
  })

  const PRELUDE = 'frozen app prelude'
  const req = (system: string, user: string, prelude = PRELUDE) => [
    { role: 'system' as const, content: system },
    { role: 'user' as const, content: prelude },
    { role: 'user' as const, content: user },
  ]

  it('verifies every sibling request over one frozen head (same bytes, same kvPrefixHash); drift fails closed', () => {
    const counters: string[] = []
    const forks = new AttemptGroupForks(name => void counters.push(name))
    for (const id of ['w1', 'w2', 'w3']) forks.join('g1', id, { lead: LEAD, cancel: () => {} })
    const a = forks.observeRequest('w1', req(SYSTEM, 'opening turn of w1'))!
    const b = forks.observeRequest('w2', req(SYSTEM, 'opening turn of w2, a different brief'))!
    const c = forks.observeRequest('w3', [
      ...req(SYSTEM, 'w3'),
      { role: 'assistant' as const, content: 'x' },
    ])!
    assert.equal(a.kvPrefixHash, b.kvPrefixHash)
    assert.equal(b.kvPrefixHash, c.kvPrefixHash)
    assert.equal(JSON.stringify(a.prefix), JSON.stringify(c.prefix))
    assert.equal(Buffer.compare(Buffer.from(a.prefix[0]!.content), Buffer.from(SYSTEM)), 0)
    assert.deepEqual(
      a.prefix,
      [
        { role: 'system', content: SYSTEM },
        { role: 'user', content: PRELUDE },
      ],
      'only the head is the fork prefix',
    )
    assert.equal(
      forks.observeRequest('solo', req('anything', 'u')),
      null,
      'outside any group: unobserved',
    )
    assert.throws(
      () => forks.observeRequest('w2', req(`${SYSTEM} drifted`, 'u')),
      /drifted from the frozen KV prefix/,
    )
    assert.throws(
      () => forks.observeRequest('w2', req(SYSTEM, 'u', 'another prelude')),
      /drifted from the frozen KV prefix/,
    )
    assert.throws(
      () => forks.observeRequest('w2', req(SYSTEM, 'u').slice(0, 1)),
      /sent 1 of the 2 frozen KV prefix messages/,
    )
    assert.deepEqual(counters.filter(n => n === 'fork.kv_prefix_shared').length, 2)
    const guard = createKvPrefixGuard({ prefixMessages: 2 })
    forkWorkerPrefix(guard, 'g2', 0, 'w5', req(SYSTEM, 'a'))
    forkWorkerPrefix(guard, 'g2', 1, 'w6', req(SYSTEM, 'b'))
    assert.equal(guard.telemetry().kvPrefixStable, true)
  })

  it('cancels the siblings whose anchored lead a confirmation settles through their AbortController, once', () => {
    const forks = new AttemptGroupForks(() => {})
    const controllers = new Map(['w1', 'w2', 'w3', 'x1'].map(id => [id, new AbortController()]))
    for (const id of ['w1', 'w2', 'w3'])
      forks.join('g1', id, {
        lead: LEAD,
        cancel: reason => controllers.get(id)!.abort(new Error(reason)),
      })
    forks.join('other', 'x1', {
      lead: LEAD,
      cancel: reason => controllers.get('x1')!.abort(new Error(reason)),
    })
    assert.deepEqual(forks.onConfirmed(settles('w2')), ['w1', 'w3'])
    assert.deepEqual(
      [...controllers].map(([id, c]) => [id, c.signal.aborted]),
      [
        ['w1', true],
        ['w2', false],
        ['w3', true],
        ['x1', false],
      ],
    )
    assert.match(
      String((controllers.get('w1')!.signal.reason as Error).message),
      /attempt_group g1 confirmed by w2/,
    )
    assert.deepEqual(
      forks.onConfirmed(settles('w3')),
      [],
      'a later confirmation cancels nothing more',
    )
    assert.deepEqual(forks.onConfirmed(settles('nobody')), [])
    for (const id of ['w1', 'w2', 'w3', 'x1']) forks.leave(id)
    assert.equal(
      forks.observeRequest('w1', req(SYSTEM, 'u')),
      null,
      'a settled member leaves its group',
    )
    forks.join('g1', 'w9', { lead: LEAD, cancel: () => {} })
    assert.deepEqual(
      forks.onConfirmed(settles('w9')),
      [],
      'an emptied group was dropped: a fresh group state',
    )
  })

  it('sizes the branch factor from the live burn-bound width, never a static count', () => {
    assert.equal(forkBranchFactor(3, { maxChildren: 2, bound: 'burn_rate' }, 0), 2)
    assert.equal(forkBranchFactor(3, { maxChildren: 8, bound: 'agent_ceiling' }, 1), 3)
    assert.equal(forkBranchFactor(3, { maxChildren: 2, bound: 'topology' }, 2), 0)
  })

  it('the board names a worker attempt group and tallies confirmations by calibrated severity', async () => {
    const { board, call } = rootHarness()
    const out = await call('spawn_worker', {
      area: 'src/items',
      brief: 'b',
      attempt: { group: 'g7', k: 3 },
    })
    assert.match(
      out.kind === 'output' ? out.text : '',
      /attempt=g7#1\/3; .* max_children=2 attempt_fork_room=2$/,
    )
    assert.equal(board.attemptGroupOf('w1'), 'g7')
    assert.equal(board.attemptGroupOf('w2'), null)
    const confirm: SwarmConfirmationInput = {
      kind: 'agentic',
      workerId: 'w1',
      oracle: 'bola',
      receiptId: 'r1',
      operationKey: 'GET /items/:id',
      proof: { kind: 'worker_script', scriptSource: 'return 1' },
    }
    board.markConfirmed(confirm)
    assert.equal(board.confirmedBySeverity.uncalibrated, 1)
    assert.equal(board.confirmedBySeverity.critical, 0)
  })
})
