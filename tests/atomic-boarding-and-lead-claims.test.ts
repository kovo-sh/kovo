/**
 * Atomic host confirmation boarding + raw board lead rows:
 *   1. `recordBoardConfirmation` moves the ledger only when the board appended a NEW row, so floor + agentic boarding
 *      (duplicates included) always leaves `reconcileBoardLedger(board, ledger) === []`;
 *   2. `boardLeadRows` lists every `kovo-board lead` note verbatim: the host folds no coverage / settlement claim
 *      over spawns, stops or confirmations (the Root judges that), so the footer's `board_leads` only grows.
 */
import { operationKey } from './helpers/branded-seams.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  boardFloorConfirmations,
  reconcileBoardLedger,
  recordBoardConfirmation,
} from '../src/server/engine/coding-swarm/host-confirmation-boarding.ts'
import { boardLeadRows } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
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

describe('boardLeadRows: raw lead notes, no host claim fold', () => {
  it('lists every lead note in board order without its kind / audience tags; other notes never appear', () => {
    const board = newBoard()
    board.postLead('w9', 'src/billing', 'lead', {
      route: operationKey('GET /billing'),
      oracle: null,
    })
    board.recordWorkerLifecycle('w1', { phase: 'spawned', area: 'src' })
    board.recordWorkerLifecycle('w1', { phase: 'stopped', reason: 'finished' })
    board.markConfirmed(agentic('w2', 'r1', 'GET /billing'))
    board.postLead('w1', 'src', 'second', { route: null, oracle: 'bola' })
    const rows = boardLeadRows(board.readDeltaSince(0).events)
    assert.deepEqual(
      rows.map(({ seq: _seq, ...row }) => row),
      [
        {
          workerId: 'w9',
          targetArea: 'src/billing',
          route: operationKey('GET /billing'),
          oracle: null,
          text: 'lead',
        },
        { workerId: 'w1', targetArea: 'src', route: null, oracle: 'bola', text: 'second' },
      ],
    )
    assert.ok(rows[0]!.seq < rows[1]!.seq)
  })

  it('the Root footer counts every lead note; a confirmation of its route settles nothing host-side', () => {
    const board = newBoard()
    const counters: string[] = []
    const zero = { authz: 0, nonAuthz: 0 }
    const host: RootOrchestrationHost = {
      launch: () => {},
      isRunning: () => false,
      stopWorker: () => 'not_running',
      activeChildren: () => 0,
      activeModes: () => ({ finder: 0, prover: 0 }),
      uncollectedReports: () => 0,
      waitForWorkers: async () => ({ text: '{}', reports: 0, openLeads: 0 }),
      provesRun: () => zero,
      confirmed: () => zero,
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
      elapsedSec: () => 1,
      counter: n => void counters.push(n),
    }
    const root = new RootOrchestrator({
      cfg: { budgetUsd: 2, deadlineMs: 600_000, concurrencyTopology: { explicitOverride: 3 } },
      board,
      host,
      rootId: 'root',
      hostMemory: { memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 },
      leadPacket: () => null,
      now: () => 0,
    })
    board.postLead('w9', 'src', 'lead', { route: operationKey('GET /api'), oracle: 'bola' })
    assert.match(root.hostFacts(), / board_leads=1 /)
    board.recordWorkerLifecycle('w1', { phase: 'spawned', area: 'src/api' })
    board.markConfirmed(agentic('w1', 'r1', 'GET /api'))
    board.recordWorkerLifecycle('w1', { phase: 'stopped', reason: 'finished' })
    assert.match(root.hostFacts(), / board_leads=1 /)
    assert.equal(counters.filter(n => n === 'board.lead_settled_structural').length, 0)
  })
})
