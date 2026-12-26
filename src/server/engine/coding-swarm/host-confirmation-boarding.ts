/**
 * Atomic host confirmation boarding (C98 M3b): the ONE write path a kernel-settled confirmation takes onto the run
 * board AND the run ledger. Every `kovo-run --prove` confirmation goes through {@link recordBoardConfirmation}: the
 * ledger's per-oracle tally moves only when the board appended a NEW row (no pre-count + duplicate roll-back pair), and
 * `reconcileBoardLedger(board, ledger)` checks both sides after each new row and at the run's end.
 */
import type { SwarmConfirmationInput } from './shared-plane-receipts.ts'
import type { SwarmBoard, SwarmBoardEvent } from './swarm-board.ts'
import { ledgerMatchesBoard } from './swarm-contracts.ts'
import type { SwarmFloorLedger } from './swarm-floor.ts'

/** The board + ledger outcome of one confirmation: a new row, or the board already held its receipt / op. */
export type BoardConfirmationOutcome =
  | { readonly kind: 'boarded'; readonly event: SwarmBoardEvent }
  | { readonly kind: 'duplicate' }

type ConfirmationLedger = Pick<SwarmFloorLedger, 'confirmedByOracle'>

/**
 * Board one kernel-settled confirmation and, only when the board appended it, count it in the ledger
 * (`host_side_confirmation.boarded`); a duplicate receipt / oracle + op touches neither.
 */
export function recordBoardConfirmation(
  board: SwarmBoard,
  ledger: ConfirmationLedger,
  input: SwarmConfirmationInput,
  counter: (name: string) => void,
): BoardConfirmationOutcome {
  const event = board.markConfirmed(input)
  if (event === null) return { kind: 'duplicate' }
  ledger.confirmedByOracle[input.oracle] = (ledger.confirmedByOracle[input.oracle] ?? 0) + 1
  counter('host_side_confirmation.boarded')
  reconcileBoardLedger(board, ledger)
  return { kind: 'boarded', event }
}

/** The run invariant: the ledger's per-oracle total equals the board's distinct receipts (a breach throws). */
export function reconcileBoardLedger(board: SwarmBoard, ledger: ConfirmationLedger): void {
  const inLedger = Object.values(ledger.confirmedByOracle).reduce((a, n) => a + n, 0)
  ledgerMatchesBoard(inLedger, board.confirmedCount)
}
