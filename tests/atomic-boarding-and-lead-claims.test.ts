/**
 * Atomic host confirmation boarding + raw board lead rows:
 *   1. `recordBoardConfirmation` moves the ledger only when the board appended a NEW row, so boarding
 *      (duplicates included) always reconciles, and a drifted ledger trips `engine.board.ledger_matches_receipts`;
 *   2. `boardLeadRows` lists every `kovo-board lead` note verbatim: the host folds no coverage / settlement claim
 *      over spawns, stops or confirmations (the Root judges that), so the footer's `board_leads` only grows.
 */
import { confirmedOracleRefs } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { operationKey } from './helpers/branded-seams.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  ContractViolationError,
  createContractScope,
  withContractScope,
} from '../src/server/core/contracts/index.ts'
import {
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
import { emptySurfaceHost } from './helpers/root-surface-host.ts'
import { FINISHED } from './helpers/swarm-board-test-factory.ts'
import { moneyLeft } from './helpers/main-part-money.ts'

const newBoard = () => new SwarmBoard(() => assert.fail('no truncation expected'))
const agentic = (workerId: string, receiptId: string, op: string): SwarmConfirmationInput => ({
  kind: 'agentic',
  workerId,
  oracle: 'bola',
  settles: confirmedOracleRefs('bola', []),
  receiptId,
  operationKey: op,
  origin: null,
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
    reconcileBoardLedger(board, ledger)
  })

  it('a drifted ledger trips at the run end and at the very next boarding (fail closed)', () => {
    const board = newBoard()
    const ledger = { confirmedByOracle: { bola: 1 } }
    const scope = createContractScope({ kind: 'enforce', expectDiagnostics: [] })
    withContractScope(scope, () => {
      assert.throws(() => reconcileBoardLedger(board, ledger), ContractViolationError)
      const boarding = () =>
        recordBoardConfirmation(board, ledger, agentic('w1', 'r1', 'GET /a'), () => {})
      assert.throws(boarding, ContractViolationError)
    })
    const [trip] = scope.trips()
    assert.equal(trip?.first.id, 'engine.board.ledger_matches_receipts')
    assert.deepEqual([trip?.first.facts, trip?.count], [{ ledger: 1, board: 0 }, 2])
  })
})

describe('boardLeadRows: raw lead notes, no host claim fold', () => {
  it('lists every lead note in board order without its kind / audience tags; other notes never appear', () => {
    const board = newBoard()
    board.postLead(
      'w9',
      'src/billing',
      'lead',
      { kind: 'model_authored' },
      {
        origin: null,
        route: operationKey('GET /billing'),
        oracle: null,
      },
    )
    board.recordWorkerLifecycle('w1', { phase: 'spawned', area: 'src' })
    board.recordWorkerLifecycle('w1', { phase: 'stopped', cause: FINISHED })
    board.markConfirmed(agentic('w2', 'r1', 'GET /billing'))
    board.postLead(
      'w1',
      'src',
      'second',
      { kind: 'model_authored' },
      { origin: null, route: null, oracle: 'bola' },
    )
    const rows = boardLeadRows(board.leads.rows())
    assert.deepEqual(
      rows.map(({ seq: _seq, ...row }) => row),
      [
        {
          workerId: 'w9',
          targetArea: 'src/billing',
          origin: null,
          route: operationKey('GET /billing'),
          oracle: null,
          text: 'lead',
        },
        {
          workerId: 'w1',
          targetArea: 'src',
          origin: null,
          route: null,
          oracle: 'bola',
          text: 'second',
        },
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
      uncollectedReports: () => 0,
      provesRun: () => zero,
      confirmed: () => zero,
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
      mainPartMoney: () => moneyLeft(2, 0),
      elapsedSec: () => 1,
      counter: n => void counters.push(n),
    }
    const root = new RootOrchestrator({
      cfg: { budgetUsd: 2, deadlineMs: 600_000, concurrencyTopology: { explicitOverride: 3 } },
      board,
      host,
      rootId: 'root',
      hostMemory: () => ({ memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 }),
      leadPacket: () => null,
      now: () => 0,
    })
    board.postLead(
      'w9',
      'src',
      'lead',
      { kind: 'model_authored' },
      {
        origin: null,
        route: operationKey('GET /api'),
        oracle: 'bola',
      },
    )
    assert.match(root.hostFacts(), / board_leads=1 /)
    board.recordWorkerLifecycle('w1', { phase: 'spawned', area: 'src/api' })
    board.markConfirmed(agentic('w1', 'r1', 'GET /api'))
    board.recordWorkerLifecycle('w1', { phase: 'stopped', cause: FINISHED })
    assert.match(root.hostFacts(), / board_leads=1 /)
    assert.equal(counters.filter(n => n === 'board.lead_settled_structural').length, 0)
  })
})
