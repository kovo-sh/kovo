/**
 * Atomic host confirmation boarding (C98 M3b): the ONE write path a kernel-settled confirmation takes onto the run
 * board AND the run ledger. Floor (`$0` grant-seed / differential / auto-matrix) and agentic (`kovo-run --prove`,
 * explore auto-matrix, auto refused-then-done) confirmations alike go through {@link recordBoardConfirmation}: the
 * ledger's per-oracle tally moves only when the board appended a NEW row, so `reconcileBoardLedger(board, ledger)`
 * is `[]` by construction (no pre-count + duplicate roll-back pair).
 *
 * The receipt projections those boardings read live here too: an explore round's settled auto-matrix proofs (the run
 * seam settles admitted planted owner readbacks as tracked two-round proofs inside `runExploreScript`) and its persisted
 * auto refused-then-done receipts. A confirmed row is a real kernel receipt, boarded exactly like a `kovo-run --prove`
 * confirmation; a rejected / unpersisted row is counted, never scored.
 */
import { exploreAutoMatrixProofsOf } from '../../core/ports/explore-auto-matrix.ts'
import type { ExploreScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import { assertNever } from './seam-contracts.ts'
import type { SwarmConfirmationInput } from './shared-plane-receipts.ts'
import type { SwarmBoard, SwarmBoardEvent } from './swarm-board.ts'
import type { SwarmFloorConfirmation, SwarmFloorLedger } from './swarm-floor.ts'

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
  return { kind: 'boarded', event }
}

/** Board the host `$0` confirmations (floor, depth-0 seed) under `floorId`; a duplicate counts `floor.confirmed_duplicate`. */
export function boardFloorConfirmations(
  board: SwarmBoard,
  ledger: ConfirmationLedger,
  floorId: string,
  confirmations: readonly SwarmFloorConfirmation[],
  counter: (name: string) => void,
): void {
  for (const c of confirmations) {
    const input: SwarmConfirmationInput = {
      kind: 'floor',
      workerId: floorId,
      oracle: c.oracle,
      receiptId: c.receiptId,
      operationKey: c.opId,
    }
    if (recordBoardConfirmation(board, ledger, input, counter).kind === 'duplicate')
      counter('floor.confirmed_duplicate')
  }
}

/** The run invariant: the ledger's per-oracle total equals the board's distinct receipts (`[]` when it holds). */
export function reconcileBoardLedger(board: SwarmBoard, ledger: ConfirmationLedger): Error[] {
  const onBoard = board.confirmedCount
  const inLedger = Object.values(ledger.confirmedByOracle).reduce((a, n) => a + n, 0)
  return inLedger === onBoard
    ? []
    : [new Error(`ledger confirmations (${inLedger}) != board (${onBoard})`)]
}

/**
 * A confirmed auto-matrix receipt: what a confirmation board records. `pathTemplate` is the origin-less route template;
 * `operationKey` (`<METHOD> <pathTemplate>`, the method read off the host row's `endpoint`) is the ONE board subject
 * every path boards it under (Turn-0 floor and worker explore rounds alike: oracle + subject dedupe).
 */
export interface ExploreAutoMatrixConfirmation {
  readonly oracle: string
  readonly pathTemplate: string
  readonly operationKey: string
  readonly receiptId: string
  readonly owner: string
}

/** The wire method of a host auto-matrix `endpoint` (`<METHOD> <origin><path template>`); `null` when it has none. */
function endpointMethodOf(endpoint: string): string | null {
  const at = endpoint.indexOf(' ')
  return at > 0 ? endpoint.slice(0, at).toUpperCase() : null
}

/** The round's confirmed auto-matrix receipts; each rejected row is counted as `auto_matrix.rejected.<reasonCode>`. */
export function exploreAutoMatrixConfirmationsOf(
  out: Pick<ExploreScriptOutcome, 'autoMatrix'>,
  counter: (name: string) => void,
): ExploreAutoMatrixConfirmation[] {
  const confirmed: ExploreAutoMatrixConfirmation[] = []
  for (const { endpoint, pathTemplate, owner, verdict: v } of exploreAutoMatrixProofsOf(out)) {
    if (v.kind === 'rejected') {
      counter(`auto_matrix.rejected.${v.reasonCode}`)
      continue
    }
    const method = endpointMethodOf(endpoint)
    // A confirmed row without a method-exact subject can be neither deduplicated nor cited: fail closed (count it).
    if (method === null) {
      counter('auto_matrix.confirmed_without_method')
      continue
    }
    counter('auto_matrix.confirmed')
    const operationKey = `${method} ${pathTemplate}`
    confirmed.push({ oracle: v.oracle, pathTemplate, operationKey, receiptId: v.receiptId, owner })
  }
  return confirmed
}

/**
 * The Turn-0 floor's view of a bootstrap round's confirmed auto-matrix receipts, returned for the floor's
 * `confirmations` (the ledger counts each only when `boardFloorConfirmations` boards it: board == ledger).
 */
export function floorAutoMatrixConfirmationsOf(
  out: Pick<ExploreScriptOutcome, 'autoMatrix' | 'autoRefusedThenDone'>,
  counter: (name: string) => void,
): SwarmFloorConfirmation[] {
  const matrix = exploreAutoMatrixConfirmationsOf(out, counter).map(c => ({
    opId: c.operationKey,
    oracle: c.oracle,
    receiptId: c.receiptId,
    personas: [c.owner],
  }))
  const rtd = autoRefusedThenDoneConfirmationsOf(out, counter).map(c => ({
    opId: c.endpoint,
    oracle: c.oracle,
    receiptId: c.receiptId,
    personas: c.personas,
  }))
  return [...matrix, ...rtd]
}

/**
 * A kernel-confirmed auto refused-then-done receipt the run FindingSink persisted (`persisted` rows only): boarded like
 * a `kovo-run --prove` confirmation, `endpoint` (`<METHOD> <origin><path template>`) its oracle + subject dedupe key.
 */
export interface AutoRefusedThenDoneConfirmation {
  readonly oracle: string
  readonly endpoint: string
  readonly receiptId: string
  readonly personas: readonly string[]
}

/**
 * The round's persisted auto refused-then-done receipts (explore round or `--prove` rounds). A kernel confirmation the
 * sink never persisted, a sink refusal or a rejection is counted, never scored (strict: receipt-bearing rows only).
 */
export function autoRefusedThenDoneConfirmationsOf(
  out: Pick<ExploreScriptOutcome, 'autoRefusedThenDone'>,
  counter: (name: string) => void,
): AutoRefusedThenDoneConfirmation[] {
  const confirmed: AutoRefusedThenDoneConfirmation[] = []
  for (const { endpoint, actor, readbackPersona, verdict: v } of out.autoRefusedThenDone ?? []) {
    switch (v.kind) {
      case 'persisted':
        counter('auto_refused_then_done.confirmed')
        confirmed.push({
          oracle: v.oracle,
          endpoint,
          receiptId: v.findingId,
          personas: [actor, readbackPersona],
        })
        break
      case 'kernel_confirmed':
        counter('auto_refused_then_done.unpersisted')
        break
      case 'sink_refused':
        counter(`auto_refused_then_done.sink_refused.${v.reasonCode}`)
        break
      case 'rejected':
        counter(`auto_refused_then_done.rejected.${v.rejectedBy}`)
        break
      default:
        return assertNever(v, 'AutoRefusedThenDoneVerdict')
    }
  }
  return confirmed
}
