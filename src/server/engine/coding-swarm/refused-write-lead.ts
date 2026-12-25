/**
 * RECALL-UNLOCK S1: a shared explore/recon hop's destructive write refused before the wire
 * (`shared_recon_destructive_refused`) becomes an open board obligation instead of dying inside the worker's script:
 * a host-authored lead anchored on the exact `METHOD /routeShape`, so the Root sees it as an unclaimed lead and routes
 * it to an isolated `kovo-run --prove` round (or `kovo.fork()` only while the host attests a forkable universe), and a
 * later method-exact confirmation settles it. Raw method + route shape + host fork fact only (no verdict, no gate); an
 * identical refusal is deduplicated by the board's lead key.
 */
import { parseCanonicalOperationKey } from '../../core/url/lead-operation-key.ts'
import { normalizeRouteShape } from '../../core/coverage/obligation-priority.ts'
import { canonicalMethod } from '../../core/http/method-semantics.ts'
import type {
  ProofScriptTimelineExchange,
  RefusedWriteForkFact,
  RefusedWriteSink,
} from '../../core/ports/kovo-scan-runtime.ts'
import { checkoutFailureReasonOf } from '../../verify/coding-prove/prove-fork-checkout.ts'
import type { ProveForkUniversePort } from '../../verify/coding-prove/prove-host-ports.ts'
import type { RootFrontierLead } from './root-orchestration.ts'
import { assertNever } from './seam-contracts.ts'
import type { SwarmBoard } from './swarm-board.ts'

/**
 * W3-2: the run's refused-write Tier-0 frontier. Each distinct refused `METHOD /routeShape` is one open obligation
 * (`oracleFamily: 'refused_write'`) in the Root's `tier0Open` until an isolated prove round (`kovo-run --prove` or
 * `kovo.fork()` on a forkable universe: never an explore hop) records a host-sent hop with that exact method on that exact route shape.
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

type BoundForkUniverse = Extract<ProveForkUniversePort, { readonly kind: 'bound' }>

/** Latest checkout outcome per bound fork universe object (run-scoped: the entry dies with the run's universe). */
const latestCheckout = new WeakMap<BoundForkUniverse, RefusedWriteForkFact>()

/**
 * The prove host's view of the seam's fork universe with every checkout outcome recorded against that universe (a
 * thrown checkout records its redacted `checkout failed: <every cause>`, or `aborted: ...`, and rethrows), so {@link forkFactOf} reads what
 * the host saw. `onUnavailable` persists each refused or failed checkout's reason (the counters carry only its head).
 */
export function recordingForkUniverse(
  universe: ProveForkUniversePort,
  onUnavailable: (reason: string) => void,
): ProveForkUniversePort {
  if (universe.kind !== 'bound') return universe
  const record = (fact: RefusedWriteForkFact): void => {
    latestCheckout.set(universe, fact)
    if (fact.kind === 'fork_unavailable') onUnavailable(fact.reason)
  }
  return {
    kind: 'bound',
    port: {
      forkability: signal => universe.port.forkability(signal),
      async fork(signal) {
        try {
          const out = await universe.port.fork(signal)
          if (out.kind === 'forked') record({ kind: 'fork_available' })
          else record({ kind: 'fork_unavailable', reason: out.reason })
          return out
        } catch (err) {
          record({ kind: 'fork_unavailable', reason: checkoutFailureReasonOf(err, signal) })
          throw err
        }
      },
    },
  }
}

/**
 * The host-attested fork fact of the seam's fork universe (`undefined`: an undeclared universe, fail closed): an
 * unbound universe is `fork_unavailable (<its reason>)`; a bound one reports its latest checkout outcome
 * (`engine_unforkable`, a failed launch, ...) and is `fork_available` until a checkout answers otherwise.
 */
export function forkFactOf(universe: ProveForkUniversePort | undefined): RefusedWriteForkFact {
  if (universe === undefined)
    return { kind: 'fork_unavailable', reason: 'seam_fork_universe_undeclared' }
  if (universe.kind !== 'bound') return { kind: 'fork_unavailable', reason: universe.reason }
  return latestCheckout.get(universe) ?? { kind: 'fork_available' }
}

/** The isolated re-send a refused write's lead directs to, gated on the host fork fact. */
function isolatedAlternativeOf(fork: RefusedWriteForkFact): string {
  switch (fork.kind) {
    case 'fork_available':
      return 'open obligation: re-send it in an isolated kovo-run --prove round or kovo.fork().'
    case 'fork_unavailable':
      return (
        `fork unavailable (${fork.reason}); open obligation: re-send it in an isolated kovo.prove(...) round ` +
        '(kovo-run --prove).'
      )
    default:
      return assertNever(fork, 'RefusedWriteForkFact')
  }
}

/** The lead text of one refused shared-explore write (raw facts + the host-attested isolated-round alternative). */
export const refusedWriteLeadText = (
  method: string,
  routeShape: string,
  fork: RefusedWriteForkFact,
): string =>
  `[refused_write] ${method} ${routeShape}: shared explore refused it before the wire ` +
  `(shared_recon_destructive_refused); ${isolatedAlternativeOf(fork)}`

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
    refusedWrite(method, routeShape, fork) {
      frontier.register(method, routeShape)
      if (board.isDisposed()) return counter('board.refused_write_after_dispose')
      const route = parseCanonicalOperationKey(`${method} ${routeShape}`)
      if (route === null) throw new Error(`refused write '${routeShape}' is not a rooted path`)
      const anchor = { route, oracle: null }
      const post = board.postLead(
        workerId,
        routeShape,
        refusedWriteLeadText(method, routeShape, fork),
        anchor,
      )
      counter(`board.refused_write_${post.kind}`)
    },
  }
}
