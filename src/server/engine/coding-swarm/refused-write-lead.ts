/**
 * RECALL-UNLOCK S1: a write the host refused before the wire (`PreWireWriteRefusal`: a shared explore hop's destructive
 * write, or a hop a forkable live target may not take) becomes one open row of the run's `RefusedWriteFrontier` (the Root's
 * `refused_writes`) instead of dying inside the worker's script. The frontier is its only record: no board lead repeats it.
 * Raw method, route shape and reason only (no verdict, no gate). Also the host's fork fact (`forkFactOf`).
 */
import { normalizeRouteShape } from '../../core/coverage/obligation-priority.ts'
import { canonicalMethod } from '../../core/http/method-semantics.ts'
import { WS_EXCHANGE_METHOD } from '../../core/http/request-method.ts'
import type {
  PreWireWriteRefusal,
  ProofScriptTimelineExchange,
  RefusedWriteForkFact,
  RefusedWriteSink,
} from '../../core/ports/kovo-scan-runtime.ts'
import {
  checkoutFailureOf,
  checkoutFailureText,
  checkoutRefusalOf,
} from '../../verify/coding-prove/prove-fork-checkout.ts'
import type { ProveForkUniversePort } from '../../verify/coding-prove/prove-host-ports.ts'
import type { SwarmBoard } from './swarm-board.ts'

/** One refused write no isolated round has sent since. */
export interface RefusedWriteRow {
  /** `WS`: a WebSocket message; `CONNECT`: a tunnel the host cannot read. */
  readonly method: string
  /** Its route shape (every object id `{id}`); a tunnel's `host:port`. */
  readonly pathTemplate: string
  /** Why the host first refused it. */
  readonly refusal: PreWireWriteRefusal
}

/**
 * W3-2: the run's open refused writes (the Root's `refused_writes`). Each distinct refused `METHOD /routeShape` stays
 * open until an isolated prove round (`kovo-run --prove` or `kovo.fork()` on a forkable universe: never an explore hop)
 * records a host-sent hop with that exact method on that exact route shape. No round records a tunnel, so a refused one
 * stays open.
 */
export class RefusedWriteFrontier {
  private readonly open = new Map<string, RefusedWriteRow>()
  private readonly sent = new Set<string>()

  /** Register one refusal (deduplicated; an op an isolated round already sent is never reopened). */
  register(method: string, routeShape: string, refusal: PreWireWriteRefusal): void {
    const m = canonicalMethod(method)
    const op = `${m} ${routeShape}`
    if (this.sent.has(op) || this.open.has(op)) return
    this.open.set(op, { method: m, pathTemplate: routeShape, refusal })
  }

  /** One settled isolated prove round's host-recorded hops: a method-exact hop on a refused shape retires it. */
  settleProveHops(hops: readonly ProofScriptTimelineExchange[]): void {
    for (const h of hops) {
      if (h.wireRoute === null) continue
      const method = canonicalMethod(h.method)
      const op = `${method} ${normalizeRouteShape(h.wireRoute)}`
      // One socket path carries every message of an app: an earlier conversation there never hides a later refused one.
      if (method !== WS_EXCHANGE_METHOD) this.sent.add(op)
      this.open.delete(op)
    }
  }

  /** The still-open refused writes, registration order. */
  rows(): readonly RefusedWriteRow[] {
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
    ...universe,
    port: {
      forkability: signal => universe.port.forkability(signal),
      async fork(signal, purpose, need) {
        try {
          const out = await universe.port.fork(signal, purpose, need)
          if (out.kind === 'forked') record({ kind: 'fork_available' })
          else {
            const reason = checkoutFailureText(checkoutRefusalOf(out))
            record({ kind: 'fork_unavailable', reason })
          }
          return out
        } catch (err) {
          const reason = checkoutFailureText(checkoutFailureOf(err, signal))
          record({ kind: 'fork_unavailable', reason })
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

/**
 * The worker's `refusedWrites` sink: one open `RefusedWriteFrontier` row per refused `METHOD /routeShape`
 * (`board.refused_write_registered`), never a board lead. `_board` and `_workerId` are unread, kept so existing callers
 * still compile.
 */
export function refusedWriteLeadSink(
  _board: SwarmBoard,
  frontier: RefusedWriteFrontier,
  _workerId: string,
  counter: (name: string) => void,
): RefusedWriteSink {
  return {
    refusedWrite(method, routeShape, _fork, refusal) {
      frontier.register(method, routeShape, refusal)
      counter('board.refused_write_registered')
    },
  }
}
