/**
 * Runtime contracts of one coding-swarm run (`core/contracts`), checked by the board, the worker pool and the Root
 * orchestrator. Every `hard_abort` here is a state only host code can cause, so no target or model action trips one.
 * `prover_starved_with_open_leads` is an observation for the run's reader: it forces no spawn and gates nothing.
 */
import {
  ContractViolationError,
  defineContract,
  invariant,
  post,
  tokenFact,
  unreachable,
} from '../../core/contracts/index.ts'
import type { BoardLeadRow } from './board-lead-lifecycle.ts'
import type { WireAnomalyKind } from './seam-surface-anomaly.ts'

const LEAD_ON_BOARD = defineContract('engine.board.lead_on_board', 'hard_abort')
const LEAD_CLAIMS = defineContract('engine.board.lead_claim_conservation', 'hard_abort')
const LEDGER_MATCHES_BOARD = defineContract('engine.board.ledger_matches_receipts', 'hard_abort')
const FINISH_DRAINED = defineContract('engine.swarm.finish_scan_drain_conservation', 'hard_abort')
const WIRE_LEAD_IN_QUEUE = defineContract('engine.swarm.wire_lead_in_prover_queue', 'hard_abort')
const PROVER_STARVED = defineContract('engine.swarm.prover_starved_with_open_leads', 'diagnostic')

/** The host named lead `seq` itself (never a model's argument), and the board holds no such lead. */
export function leadMissingFromBoard(seq: number): never {
  return unreachable(LEAD_ON_BOARD, { seq })
}

/** Every confirmation the ledger counts is one receipt on the board, and the other way round. */
export function ledgerMatchesBoard(inLedger: number, onBoard: number): void {
  invariant(LEDGER_MATCHES_BOARD, inLedger === onBoard, { ledger: inLedger, board: onBoard })
}

/** A stopped worker holds no claim: each lead it had is settled, or open again for another session. */
export function stoppedWorkerHoldsNoClaim(rows: readonly BoardLeadRow[], workerId: string): void {
  const held = rows.filter(r => r.state.kind === 'claimed' && r.state.workerId === workerId)
  post(LEAD_CLAIMS, held.length === 0, { held: held.length, first: held[0]?.lead.seq ?? null })
}

/** The anomaly names a trip may print (a new kind fails to compile until it is listed). */
const ANOMALY_TOKENS = Object.keys({
  authentication_split: true,
  principal_split: true,
  multi_persona_write: true,
  foreign_canary: true,
  redirect_canary: true,
  vertical_canary: true,
  unexplored_template: true,
} satisfies Record<WireAnomalyKind, true>)

/**
 * The lead the host is starting a Prover on is no raw wire fact. Only the dispatcher names that lead, so a wire fact here
 * means the Prover queue itself let one through; a session's own `kovo-board claim` of a wire fact never comes this way.
 */
export function proverLeadIsNoWireFact({ lead, origin }: BoardLeadRow): void {
  if (origin.kind !== 'wire_fact') return
  unreachable(WIRE_LEAD_IN_QUEUE, {
    seq: lead.seq,
    anomaly: tokenFact(ANOMALY_TOKENS, origin.anomaly),
  })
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
 * Whether open leads wait right after a dispatch while no prover runs. Recorded once per episode: `was` is the answer of
 * the previous dispatch.
 */
export function observeProverStarvation(
  was: boolean,
  f: { readonly queuedProvers: number; readonly provers: number; readonly finders: number },
): boolean {
  const starved = f.queuedProvers > 0 && f.provers === 0
  invariant(PROVER_STARVED, was || !starved, { queued: f.queuedProvers, finders: f.finders })
  return starved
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
