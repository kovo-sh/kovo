/**
 * RECALL-UNLOCK S1: a shared explore/recon hop's destructive write refused before the wire
 * (`shared_recon_destructive_refused`) becomes an open board obligation instead of dying inside the worker's script:
 * a host-authored lead anchored on the exact `METHOD /routeShape`, so the Root sees it as an unclaimed lead and routes
 * it to an isolated `kovo-run --prove` round or `kovo.fork()`, and a later method-exact confirmation settles it. Raw
 * method + route shape only (no verdict, no gate); an identical refusal is deduplicated by the board's lead key.
 */
import type { RefusedWriteSink } from '../../core/ports/kovo-scan-runtime.ts'
import type { SwarmBoard } from './swarm-board.ts'

/** The lead text of one refused shared-explore write (raw facts + the isolated-round alternative). */
export const refusedWriteLeadText = (method: string, routeShape: string): string =>
  `[refused_write] ${method} ${routeShape}: shared explore refused it before the wire ` +
  '(shared_recon_destructive_refused); open obligation: re-send it in an isolated kovo-run --prove round or kovo.fork().'

/**
 * The worker's `refusedWrites` sink: one route-anchored board lead per refused write, targeted at the route shape's own
 * area (`board.refused_write_posted` / `_duplicate`; a refusal after the board's disposal is only counted).
 */
export function refusedWriteLeadSink(
  board: SwarmBoard,
  workerId: string,
  counter: (name: string) => void,
): RefusedWriteSink {
  return {
    refusedWrite(method, routeShape) {
      if (board.isDisposed()) return counter('board.refused_write_after_dispose')
      const anchor = { route: `${method} ${routeShape}`, oracle: null }
      const post = board.postLead(
        workerId,
        routeShape,
        refusedWriteLeadText(method, routeShape),
        anchor,
      )
      counter(`board.refused_write_${post.kind}`)
    },
  }
}
