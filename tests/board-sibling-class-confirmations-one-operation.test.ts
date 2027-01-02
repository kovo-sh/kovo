/**
 * One multi-class oracle proves two sibling classes on one operation: the real board and ledger hold both
 * confirmations and settle both leads, while a repeat of either class still scores once.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  reconcileBoardLedger,
  recordBoardConfirmation,
} from '../src/server/engine/coding-swarm/host-confirmation-boarding.ts'
import { settledOracleRefsOf } from '../src/server/engine/coding-swarm/seam-receipt-identity.ts'
import { agenticConfirmationOf } from '../src/server/engine/coding-swarm/shared-plane-receipts.ts'
import { operationKey } from './helpers/branded-seams.ts'
import { hostProofOf } from './helpers/host-proof.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'

const ORACLE = 'compute_expr'
const ROUTE = 'POST /api/items/:id'
const INPUT = { kind: 'param', name: 'expr' } as const

function runOf(t: TestContext) {
  const { board } = factBoundBoard()
  t.after(() => board.dispose())
  const ledger = { confirmedByOracle: {} as Record<string, number> }
  const confirm = (vulnClass: string, receiptId: string) => {
    const round = { vulnClass }
    const outcome: ProofScriptOutcome = {
      confirmed: true,
      oracle: ORACLE,
      round: 2,
      receipt: { round1: round, round2: round },
    }
    const settles = settledOracleRefsOf(ORACLE, null, outcome)
    const c = { oracle: ORACLE, settles, subject: ROUTE, origin: null, receiptId }
    const input = agenticConfirmationOf(
      hostProofOf(receiptId, { kind: 'input', input: INPUT }),
      ...(['w1', c, 'return 1'] as const),
    )
    return recordBoardConfirmation(board, ledger, input, () => undefined).kind
  }
  const lead = (oracle: string) =>
    board.postLead(
      'w1',
      'src',
      `lead ${oracle}`,
      { kind: 'model_authored' },
      { origin: null, route: operationKey(ROUTE), oracle },
      ...([null, null, INPUT] as const),
    )
  const leadStates = () => board.leads.rows().map(r => r.state.kind)
  return { board, ledger, confirm, lead, leadStates }
}

describe('sibling classes of one oracle on one operation', () => {
  test('each class boards its own receipt and settles its own lead', t => {
    const { board, ledger, confirm, lead, leadStates } = runOf(t)
    lead('cmdi')
    lead('ssti')
    assert.equal(confirm('cmdi', 'r1'), 'boarded')
    assert.deepEqual(leadStates(), ['settled_confirmed', 'open'])
    assert.equal(confirm('ssti', 'r2'), 'boarded')
    assert.deepEqual(leadStates(), ['settled_confirmed', 'settled_confirmed'])
    assert.equal(board.confirmedCount, 2)
    assert.deepEqual(ledger.confirmedByOracle, { [ORACLE]: 2 })
    reconcileBoardLedger(board, ledger)
  })

  test('a repeat of a class, or of a receipt, never scores twice', t => {
    const { board, ledger, confirm, lead, leadStates } = runOf(t)
    lead('ssti')
    assert.equal(confirm('cmdi', 'r1'), 'boarded')
    assert.equal(confirm('cmdi', 'r2'), 'duplicate')
    assert.equal(confirm('ssti', 'r1'), 'duplicate')
    assert.deepEqual(leadStates(), ['open'])
    assert.equal(confirm('ssti', 'r3'), 'boarded')
    assert.equal(confirm('cmdi', 'r4'), 'duplicate')
    assert.equal(board.confirmedCount, 2)
    assert.deepEqual(ledger.confirmedByOracle, { [ORACLE]: 2 })
  })
})
