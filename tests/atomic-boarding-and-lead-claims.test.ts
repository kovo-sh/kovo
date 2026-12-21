/**
 * Atomic host confirmation boarding + structural board lead claims:
 *   1. `recordBoardConfirmation` moves the ledger only when the board appended a NEW row, so floor + agentic boarding
 *      (duplicates included) always leaves `reconcileBoardLedger(board, ledger) === []`;
 *   2. `boardLeadClaims` folds every lead into `open | covering | attempted | settled`: a proving stop is only an
 *      attempt; only a board confirmation of the lead's exact route settles it (counted once by the Root).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  boardFloorConfirmations,
  reconcileBoardLedger,
  recordBoardConfirmation,
} from '../src/server/engine/coding-swarm/host-confirmation-boarding.ts'
import {
  boardLeadClaims,
  openBoardLeadsSince,
} from '../src/server/engine/coding-swarm/board-lead-claims.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import type { SwarmConfirmationInput } from '../src/server/engine/coding-swarm/shared-plane-receipts.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'

const newBoard = () => new SwarmBoard(() => assert.fail('no truncation expected'))
const agentic = (workerId: string, receiptId: string, op: string): SwarmConfirmationInput => ({
  kind: 'agentic',
  workerId,
  oracle: 'bola',
  receiptId,
  operationKey: op,
  proof: { kind: 'worker_script', scriptSource: 'return 1' },
})

describe('recordBoardConfirmation: board and ledger move together', () => {
  it('a new receipt boards + counts once; a duplicate receipt or op touches neither', () => {
    const board = newBoard()
    const ledger = { confirmedByOracle: {} as Record<string, number> }
    const counters: string[] = []
    const count = (n: string) => void counters.push(n)
    assert.equal(
      recordBoardConfirmation(board, ledger, agentic('w1', 'r1', 'GET /a'), count).kind,
      'boarded',
    )
    assert.equal(
      recordBoardConfirmation(board, ledger, agentic('w2', 'r1', 'GET /b'), count).kind,
      'duplicate',
    )
    assert.equal(
      recordBoardConfirmation(board, ledger, agentic('w2', 'r2', 'GET /a'), count).kind,
      'duplicate',
    )
    assert.deepEqual(ledger.confirmedByOracle, { bola: 1 })
    assert.deepEqual(counters, ['host_side_confirmation.boarded'])
    assert.deepEqual(reconcileBoardLedger(board, ledger), [])
  })

  it('floor confirmations duplicating an agentic receipt keep reconcile empty (no pre-count roll-back)', () => {
    const board = newBoard()
    const ledger = { confirmedByOracle: {} as Record<string, number> }
    const counters: string[] = []
    const count = (n: string) => void counters.push(n)
    recordBoardConfirmation(board, ledger, agentic('w1', 'r1', 'GET /a'), count)
    boardFloorConfirmations(
      board,
      ledger,
      'floor',
      [
        { opId: 'GET /a', oracle: 'bola', receiptId: 'r9', personas: ['a', 'b'] },
        { opId: 'GET /c', oracle: 'tenancy_canary', receiptId: 'r3', personas: ['a'] },
      ],
      count,
    )
    assert.deepEqual(ledger.confirmedByOracle, { bola: 1, tenancy_canary: 1 })
    assert.equal(board.confirmedCount, 2)
    assert.deepEqual(counters, [
      'host_side_confirmation.boarded',
      'floor.confirmed_duplicate',
      'host_side_confirmation.boarded',
    ])
    assert.deepEqual(reconcileBoardLedger(board, ledger), [])
  })

  it('reconcile names a drifted ledger (fail closed)', () => {
    const board = newBoard()
    const ledger = { confirmedByOracle: { bola: 1 } }
    assert.match(
      String(reconcileBoardLedger(board, ledger)[0]),
      /ledger confirmations \(1\) != board \(0\)/,
    )
  })
})

describe('boardLeadClaims: open | covering | attempted | settled', () => {
  const claims = (board: SwarmBoard) =>
    boardLeadClaims(board.readDeltaSince(0).events).map(l => l.claim)

  it('a proving stop is attempted (still unclaimed); an exact-route confirmation settles the lead', () => {
    const board = newBoard()
    board.postLead('w9', 'src/billing', 'lead', { route: 'GET /billing', oracle: null })
    assert.deepEqual(claims(board), [{ kind: 'open' }])
    board.recordWorkerLifecycle('w1', { phase: 'spawned', mode: 'verify', area: 'src' })
    assert.deepEqual(claims(board), [{ kind: 'covering', workerId: 'w1' }])
    board.recordWorkerLifecycle('w1', { phase: 'stopped', reason: 'finished', proveCalls: 2 })
    assert.deepEqual(claims(board), [{ kind: 'attempted', workerId: 'w1', proveCalls: 2 }])
    assert.deepEqual(
      openBoardLeadsSince(board.readDeltaSince(0).events, 0).openLeads.map(l => l.seq),
      [1],
    )
    board.recordWorkerLifecycle('w2', { phase: 'spawned', mode: 'verify', area: 'src/billing' })
    board.markConfirmed(agentic('w2', 'r1', 'GET /billing'))
    assert.deepEqual(claims(board), [{ kind: 'settled', workerId: 'w2', receiptId: 'r1' }])
    board.recordWorkerLifecycle('w2', { phase: 'stopped', reason: 'finished', proveCalls: 0 })
    assert.equal(claims(board)[0]!.kind, 'settled', 'settled is final for the run')
    assert.deepEqual(openBoardLeadsSince(board.readDeltaSince(0).events, 0).openLeads, [])
  })

  it('a non-proving stop after an attempt keeps the attempt; audit, poster and floor receipts never settle', () => {
    const board = newBoard()
    board.recordWorkerLifecycle('w1', { phase: 'spawned', mode: 'verify', area: 'src' })
    board.postLead('w1', 'src/billing', 'own hand-off')
    board.markConfirmed(agentic('w1', 'r1', 'GET /a'))
    board.markConfirmed({
      kind: 'floor',
      workerId: 'floor',
      oracle: 'bola',
      receiptId: 'r2',
      operationKey: null,
    })
    board.recordWorkerLifecycle('a1', { phase: 'spawned', mode: 'audit', area: 'src' })
    board.markConfirmed(agentic('a1', 'r3', 'GET /b'))
    assert.deepEqual(
      claims(board),
      [{ kind: 'open' }],
      'poster, floor and audit receipts settle nothing',
    )
    board.recordWorkerLifecycle('w2', { phase: 'spawned', mode: 'verify', area: 'src/billing' })
    board.recordWorkerLifecycle('w2', { phase: 'stopped', reason: 'finished', proveCalls: 1 })
    board.recordWorkerLifecycle('w3', { phase: 'spawned', mode: 'verify', area: 'src/billing' })
    board.recordWorkerLifecycle('w3', {
      phase: 'stopped',
      reason: 'stop_worker: pivot',
      proveCalls: 0,
    })
    assert.deepEqual(claims(board), [{ kind: 'attempted', workerId: 'w2', proveCalls: 1 }])
  })

  it('the Root counts board.lead_settled_structural once per settled lead', () => {
    const board = newBoard()
    const counters: string[] = []
    const zero = { authz: 0, nonAuthz: 0 }
    const host: RootOrchestrationHost = {
      launch: () => {},
      isRunning: () => false,
      stopWorker: () => 'not_running',
      activeChildren: () => 0,
      uncollectedReports: () => 0,
      activeWorkerFacts: () => [],
      waitForWorkers: async () => ({ text: '{}', reports: 0, openLeads: 0 }),
      provesRun: () => zero,
      confirmed: () => zero,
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
      elapsedSec: () => 1,
      counter: n => void counters.push(n),
    }
    const root = new RootOrchestrator({
      cfg: { budgetUsd: 2, deadlineMs: 600_000, concurrencyTopology: { explicitOverride: 3 } },
      board,
      host,
      rootId: 'root',
      now: () => 0,
    })
    board.postLead('w9', 'src', 'lead', { route: 'GET /api', oracle: 'bola' })
    assert.match(root.hostFacts(), / board_leads_unclaimed=1 /)
    board.recordWorkerLifecycle('w1', { phase: 'spawned', mode: 'verify', area: 'src/api' })
    board.markConfirmed(agentic('w1', 'r1', 'GET /api'))
    board.recordWorkerLifecycle('w1', { phase: 'stopped', reason: 'finished', proveCalls: 1 })
    assert.doesNotMatch(root.hostFacts(), /board_leads_unclaimed=/)
    root.hostFacts()
    assert.equal(counters.filter(n => n === 'board.lead_settled_structural').length, 1)
  })
})
