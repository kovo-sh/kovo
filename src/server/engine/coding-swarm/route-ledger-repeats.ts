/**
 * The `seen_before` repeats of one explore round: every `(METHOD template, persona, status)` it sent that an earlier
 * round (any worker's, or the deterministic floor) already drew, with that first sighting. A raw fact on the round
 * footer (Harness Law 3): the round still ran and nothing is refused, deduplicated by the model alone.
 */
import type { RouteLedgerRepeat, RouteSighting } from './swarm-route-ledger-types.ts'

export class RoundRepeats {
  private readonly byRoute = new Map<string, Map<string, RouteSighting>>()
  private readonly round: { readonly workerId: string; readonly roundId: string }

  constructor(round: { readonly workerId: string; readonly roundId: string }) {
    this.round = round
  }

  /** Note the route's first sighting an exchange repeated; one the SAME round drew is no repeat. */
  note(route: string, first: RouteSighting): void {
    if (first.workerId === this.round.workerId && first.roundId === this.round.roundId) return
    const seen = this.byRoute.get(route) ?? new Map<string, RouteSighting>()
    this.byRoute.set(route, seen.set(`${first.persona} ${first.status}`, first))
  }

  /** One row per repeated route, in send order (complete, unclipped). */
  rows(): RouteLedgerRepeat[] {
    return [...this.byRoute].map(([op, seen]) => ({ op, firstSightings: [...seen.values()] }))
  }
}
