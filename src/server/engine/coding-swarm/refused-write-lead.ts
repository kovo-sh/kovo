/**
 * RECALL-UNLOCK S1: a shared explore/recon hop's destructive write refused before the wire
 * (`shared_recon_destructive_refused`) becomes an open board obligation instead of dying inside the worker's script:
 * a host-authored lead anchored on the exact `METHOD /routeShape`, so the Root sees it as an unclaimed lead and routes
 * it to an isolated `kovo-run --prove` round or `kovo.fork()`, and a later method-exact confirmation settles it. Raw
 * method + route shape only (no verdict, no gate); an identical refusal is deduplicated by the board's lead key.
 */
import { normalizeRouteShape } from '../../core/coverage/obligation-priority.ts'
import { canonicalMethod } from '../../core/http/method-semantics.ts'
import type {
  ProofScriptTimelineExchange,
  RefusedWriteSink,
} from '../../core/ports/kovo-scan-runtime.ts'
import type { RootFrontierLead } from './root-orchestration.ts'
import type { SwarmBoard } from './swarm-board.ts'

/**
 * W3-2: the run's refused-write Tier-0 frontier. Each distinct refused `METHOD /routeShape` is one open obligation
 * (`oracleFamily: 'refused_write'`) in the Root's `tier0Open` until an isolated prove round (`kovo-run --prove` or
 * `kovo.fork()`: never an explore hop) records a host-sent hop with that exact method on that exact route shape.
 */
export class RefusedWriteFrontier {
  private readonly open = new Map<string, RootFrontierLead>()
  private readonly sent = new Set<string>()

  /** Register one refusal (deduplicated; an op an isolated round already sent is never reopened). */
  register(method: string, routeShape: string): void {
    const m = canonicalMethod(method)
    const op = `${m} ${routeShape}`
    if (this.sent.has(op) || this.open.has(op)) return
    this.open.set(op, {
      key: `refused_write:${op}`,
      parentKey: null,
      method: m,
      pathTemplate: routeShape,
      oracleFamily: 'refused_write',
      handlerRef: null,
      attempts: 0,
      outcome: 'open',
    })
  }

  /** One settled isolated prove round's host-recorded hops: a method-exact hop on a refused shape retires it. */
  settleProveHops(hops: readonly ProofScriptTimelineExchange[]): void {
    for (const h of hops) {
      if (h.wireRoute === null) continue
      const op = `${canonicalMethod(h.method)} ${normalizeRouteShape(h.wireRoute)}`
      this.sent.add(op)
      this.open.delete(op)
    }
  }

  /** The still-open refused-write obligations, registration order. */
  tier0Open(): readonly RootFrontierLead[] {
    return [...this.open.values()]
  }
}

/** The lead text of one refused shared-explore write (raw facts + the isolated-round alternative). */
export const refusedWriteLeadText = (method: string, routeShape: string): string =>
  `[refused_write] ${method} ${routeShape}: shared explore refused it before the wire ` +
  '(shared_recon_destructive_refused); open obligation: re-send it in an isolated kovo-run --prove round or kovo.fork().'

/**
 * The worker's `refusedWrites` sink: one route-anchored board lead per refused write, targeted at the route shape's own
 * area (`board.refused_write_posted` / `_duplicate`; a refusal after the board's disposal is only counted), and one
 * `RefusedWriteFrontier` Tier-0 obligation.
 */
export function refusedWriteLeadSink(
  board: SwarmBoard,
  frontier: RefusedWriteFrontier,
  workerId: string,
  counter: (name: string) => void,
): RefusedWriteSink {
  return {
    refusedWrite(method, routeShape) {
      frontier.register(method, routeShape)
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
