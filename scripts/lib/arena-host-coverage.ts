/**
 * C39-E7: one in-process arena cell's stop accounting, read from the host runtime at engine stop: the attested stop reason
 * and the raw counts of the run's one surface ledger (`rt.surfaceLedger`), never engine self-report.
 */
import type { RunSurfaceLedger } from '../../src/server/core/coverage/run-surface-ledger.ts'
import { stopReasonFromCounters, type HostSurfaceCounts } from './arena-fairness.ts'

/** Stop accounting of one in-process arena cell, read at engine stop (before the runtime is disposed). */
export interface CellHostStop {
  readonly stopReason: string
  readonly budgetUsd: number
  readonly surface: HostSurfaceCounts
}

function surfaceCountsOf(ledger: RunSurfaceLedger): HostSurfaceCounts {
  const { operations } = ledger.snapshot()
  const unsent = operations.filter(o => o.answers.length === 0 && o.proofs.length === 0)
  return { operations: operations.length, unsentOperations: unsent.length }
}

/** Attested engine stop reason (`*.stop.<reason>` counters) plus the host ledger's counts. */
export function hostCellStop(
  rt: { readonly surfaceLedger: RunSurfaceLedger },
  counters: Readonly<Record<string, number>>,
  budgetUsd: number,
): CellHostStop {
  return {
    stopReason: stopReasonFromCounters(counters),
    budgetUsd,
    surface: surfaceCountsOf(rt.surfaceLedger),
  }
}
