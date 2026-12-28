/**
 * Runtime contracts of one coding-swarm run (`core/contracts`), checked by the board, the worker pool and the Root
 * orchestrator. Every `hard_abort` here is a state only host code can cause, so no target or model action trips one.
 */
import {
  ContractViolationError,
  defineContract,
  invariant,
  post,
  unreachable,
} from '../../core/contracts/index.ts'
import type { BoardLeadLifecycle } from './board-lead-lifecycle.ts'

const LEAD_ON_BOARD = defineContract('engine.board.lead_on_board', 'hard_abort')
const LEAD_CLAIMS = defineContract('engine.board.lead_claim_conservation', 'hard_abort')
const LEDGER_MATCHES_BOARD = defineContract('engine.board.ledger_matches_receipts', 'hard_abort')
const FINISH_DRAINED = defineContract('engine.swarm.finish_scan_drain_conservation', 'hard_abort')

/** The host named lead `seq` itself (never a model's argument), and the board holds no such lead. */
export function leadMissingFromBoard(seq: number): never {
  return unreachable(LEAD_ON_BOARD, { seq })
}

/** Every confirmation the ledger counts is one receipt on the board, and the other way round. */
export function ledgerMatchesBoard(inLedger: number, onBoard: number): void {
  invariant(LEDGER_MATCHES_BOARD, inLedger === onBoard, { ledger: inLedger, board: onBoard })
}

/** A stopped worker holds no claim: each lead, operation and directory it had is settled, or open again for another session. */
export function stoppedWorkerHoldsNoClaim(
  leases: Pick<BoardLeadLifecycle, 'rows' | 'frontierLeases'>,
  workerId: string,
): void {
  const leads = leases
    .rows()
    .filter(r => r.state.kind === 'claimed' && r.state.workerId === workerId)
  const frontier = leases.frontierLeases().filter(l => l.workerId === workerId).length
  const first = leads[0]?.lead.seq ?? null
  post(LEAD_CLAIMS, leads.length + frontier === 0, { held: leads.length, first, frontier })
}

/** An accepted `finish_scan` leaves no running child and no undelivered report, unless the runway is spent. */
export function finishScanDrained(f: {
  readonly runwaySpent: boolean
  readonly active: number
  readonly uncollected: number
}): void {
  const { runwaySpent, active, uncollected } = f
  post(FINISH_DRAINED, runwaySpent || (active === 0 && uncollected === 0), { active, uncollected })
}

/**
 * The contract breach a session's builtins hit. A builtin that throws settles as a host error the model reads, direct or
 * relayed from its shell, so the breach is kept here and rethrown once the turn's tool calls have settled.
 */
export class ContractBreachLatch {
  private breach: ContractViolationError | null = null

  note(err: unknown): void {
    if (err instanceof ContractViolationError) this.breach ??= err
  }

  async watch<T>(run: () => Promise<T>): Promise<T> {
    try {
      return await run()
    } catch (err) {
      this.note(err)
      throw err
    }
  }

  rethrow(): void {
    if (this.breach !== null) throw this.breach
  }
}
