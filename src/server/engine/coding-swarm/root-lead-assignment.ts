/**
 * Which board leads the Root's `unassigned_leads` / `new_leads` facts count, read live from host facts: a lead is taken
 * while any worker spawned on it still runs, and settled once a boarded confirmation proves its exact route and oracle.
 * A worker that stops without that confirmation gives the lead back. An observation only: it never gates a spawn.
 */
import { boardLeadRows, type OpenBoardLead } from './root-finish-telemetry.ts'
import type { SwarmBoardEvent } from './swarm-board.ts'
import { confirmationSettlesLead } from './worker-prefix-fork.ts'

/** The workers the Root launched on each board lead (one per run). */
export class RootLeadAssignment {
  /** Lead board `#seq` -> every worker launched on it (a pass@k group puts several on one lead). */
  private readonly workersOf = new Map<number, Set<string>>()

  /** `workerId` was launched on lead `seq`. */
  assign(seq: number, workerId: string): void {
    const workers = this.workersOf.get(seq)
    if (workers === undefined) this.workersOf.set(seq, new Set([workerId]))
    else workers.add(workerId)
  }

  /** The leads of `events` (board order) no running worker follows and no confirmation settled. */
  unassigned(
    events: readonly SwarmBoardEvent[],
    isRunning: (workerId: string) => boolean,
  ): OpenBoardLead[] {
    const confirmations = events.filter(e => e.kind === 'confirmed')
    return boardLeadRows(events).filter(
      l =>
        ![...(this.workersOf.get(l.seq) ?? [])].some(isRunning) &&
        !confirmations.some(c => confirmationSettlesLead(l, c)),
    )
  }
}
