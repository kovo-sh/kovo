/**
 * Canonical test factory for a run's `SwarmBoard` with its REQUIRED fact plane (exact-value vault scrubber, counter sink,
 * durable mirror) and an empty surface ledger bound — the same binding `coordinator-engine.ts` performs right after construction.
 */
import { RunSurfaceLedger } from '../../src/server/core/coverage/run-surface-ledger.ts'
import type { BoardLeadHost } from '../../src/server/engine/coding-swarm/board-lead-lifecycle.ts'
import type { WorkerStopCause } from '../../src/server/engine/coding-swarm/worker-stop-cause.ts'
import type { NamedSecret } from '../../src/server/redact.ts'
import {
  buildBoardVaultScrubber,
  SwarmBoard,
  type SwarmSharedFact,
} from '../../src/server/engine/coding-swarm/swarm-board.ts'

/** The stop of a worker whose session ended by itself. */
export const FINISHED: WorkerStopCause = { kind: 'session_ended', status: 'finished' }

export interface FactBoundBoard {
  readonly board: SwarmBoard
  /** Every fact the board handed to its durable mirror, in post order. */
  readonly mirrored: SwarmSharedFact[]
  /** Fact-plane counters (`board.fact_posted`, `board.vault_scrubber_exact_values`, ...). */
  readonly counters: Map<string, number>
}

export function factBoundBoard(
  opts: {
    readonly secrets?: readonly NamedSecret[]
  } = {},
): FactBoundBoard {
  const board = new SwarmBoard()
  const mirrored: SwarmSharedFact[] = []
  const counters = new Map<string, number>()
  board.bindFactPlane({
    scrubber: buildBoardVaultScrubber(() => opts.secrets ?? []),
    count: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    mirror: fact => void mirrored.push(fact),
  })
  board.leads.bindDeclaredVariants(new RunSurfaceLedger())
  return { board, mirrored, counters }
}

/** The lead verbs' host facts for a run with no recorded exchange (`over` replaces members). */
export function boardLeadHost(over: Partial<BoardLeadHost> = {}): BoardLeadHost {
  return {
    readWire: cursor => ({ rows: [], cursor }),
    recordAcquittal: () => undefined,
    ...over,
  }
}
