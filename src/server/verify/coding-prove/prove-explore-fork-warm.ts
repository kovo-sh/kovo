/**
 * Warm explore forks (`layer: verify`): each coding-swarm worker holds at most ONE idle explore fork between its explore
 * rounds, so a run of read-only rounds pays one checkout instead of one per round. Custody is unchanged: every round
 * still dials a fork (`isolated_fork_explore`), never the live target.
 *
 *   - Exclusive: a round takes its worker's fork out of the slot for its whole life ({@link WarmExploreForks.take}); a
 *     concurrent round of the same worker finds the slot empty and checks out its own, and no other worker sees it.
 *   - Fail closed: a round's fork is kept only when the round is proven read-only ({@link spentReasonOf} is `null`):
 *     it settled clean, every fork hop was `GET` / `HEAD` and was answered, and it drew no host mint (an FS
 *     sentinel, an OOB canary or an exec challenge can leave a side effect behind even on a `GET`).
 *     Anything else disposes the fork when the round drains, so no write reaches a later round.
 *   - Bounded: an idle fork is disposed when its worker stops or its session ends, and every one at run close.
 *     Callers without a session of their own (run session, host probe, adjudicator) never keep a fork.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { RuntimeRoundCaller } from '../../core/ports/kovo-scan-runtime-http.ts'
import type { ProveForkUniverse } from './prove-host-ports.ts'
import type { RoundState } from './prove-round-state.ts'

type Counter = ((name: string, delta?: number) => void) | undefined

/** What one explore round did on the fork it leases, recorded as its hops are prepared and answered. */
interface ExploreForkUse {
  /** Hops prepared on the fork's dial, answered or not. */
  prepared: number
  /** A hop of another method than `GET` / `HEAD` was prepared (it may have reached the fork even if it failed). */
  mutating: boolean
  /** The round ended ok with every cleanup done; stays `false` on an error, abort or timeout. */
  settledClean: boolean
}

type SpentReason = 'round_failed' | 'mutating_hop' | 'host_mint' | 'unanswered_hop'

/** Why a drained round's fork may no longer equal `S_0` (`null`: the round was proven read-only). */
function spentReasonOf(
  use: ExploreForkUse,
  { fork, mints }: Pick<RoundState, 'fork' | 'mints'>,
): SpentReason | null {
  if (!use.settledClean) return 'round_failed'
  if (use.mutating) return 'mutating_hop'
  if (mints.size > 0) return 'host_mint'
  const answered = fork.scopes.filter(s => s.role === 'explore').length
  return answered === use.prepared ? null : 'unanswered_hop'
}

/** The worker session a caller's idle fork belongs to, and the signals that end it (`null`: keeps no fork). */
interface WarmForkOwner {
  readonly workerId: string
  readonly ends: readonly AbortSignal[]
}

function warmForkOwnerOf(caller: RuntimeRoundCaller): WarmForkOwner | null {
  switch (caller.kind) {
    case 'swarm_worker':
      return { workerId: caller.workerId, ends: [caller.signal, caller.sessionEnd] }
    case 'root_agent':
      return { workerId: caller.workerId, ends: [] } // the Root's session is the run: released at run close
    case 'run_session':
    case 'host_probe':
    case 'post_worker_adjudicator':
      return null
    default:
      return assertNever(caller, 'RuntimeRoundCaller')
  }
}

interface IdleFork {
  readonly fork: ProveForkUniverse
  readonly unwatch: () => void
}

/** The run's idle explore forks, one slot per worker session. */
export class WarmExploreForks {
  readonly #idle = new Map<string, IdleFork>()
  /** The use record of every fork a live round leases, by fork id (dropped when its lease settles). */
  readonly #leased = new Map<string, ExploreForkUse>()
  /** Teardowns a worker's end started, awaited by {@link close}. */
  readonly #ending = new Set<Promise<void>>()
  readonly #onCounter: Counter
  #closed = false

  constructor(onCounter: Counter) {
    this.#onCounter = onCounter
  }

  /** Take the caller's idle fork out of its slot (`null`: none; the round checks out a fresh one). */
  take(caller: RuntimeRoundCaller): ProveForkUniverse | null {
    const owner = warmForkOwnerOf(caller)
    if (owner === null) return null
    const idle = this.#idle.get(owner.workerId)
    if (idle === undefined) return null
    this.#idle.delete(owner.workerId)
    idle.unwatch()
    this.#onCounter?.('coding_prove.fork.explore_reused')
    return idle.fork
  }

  /** `fork` as one round holds it: the round's `dispose` returns a read-only round's fork to the slot, else tears it down. */
  leaseTo(
    state: Pick<RoundState, 'fork' | 'mints' | 'caller'>,
    fork: ProveForkUniverse,
  ): ProveForkUniverse {
    const use: ExploreForkUse = { prepared: 0, mutating: false, settledClean: false }
    this.#leased.set(fork.forkId, use)
    const settle = async (): Promise<void> => {
      this.#leased.delete(fork.forkId)
      const owner = warmForkOwnerOf(state.caller)
      if (owner !== null) {
        const spent = spentReasonOf(use, state)
        if (spent === null && this.#keep(owner, fork)) return
        if (spent !== null) this.#onCounter?.(`coding_prove.fork.explore_spent.${spent}`)
      }
      await fork.dispose()
    }
    let settled: Promise<void> | null = null
    return { ...fork, dispose: () => (settled ??= settle()) }
  }

  /** Record one hop prepared on a leased explore fork, before it can reach the wire. */
  noteHop(forkId: string, method: string): void {
    const use = this.#leased.get(forkId)
    if (use === undefined) return // no live lease: this fork is never kept
    use.prepared += 1
    const verb = method.toUpperCase()
    if (verb !== 'GET' && verb !== 'HEAD') use.mutating = true
  }

  /** The round dialing `active` ended ok with every cleanup done (a round on no explore fork has no lease to mark). */
  noteSettledClean({ active }: Pick<RoundState['fork'], 'active'>): void {
    const use = active.kind === 'fork' ? this.#leased.get(active.fork.forkId) : undefined
    if (use !== undefined) use.settledClean = true
  }

  /** Run close: dispose every idle fork and await the teardowns already started; a later round keeps none. */
  async close(): Promise<void> {
    this.#closed = true
    for (const workerId of [...this.#idle.keys()]) this.#end(workerId)
    await Promise.all(this.#ending)
  }

  #keep({ workerId, ends }: WarmForkOwner, fork: ProveForkUniverse): boolean {
    if (this.#closed || this.#idle.has(workerId) || ends.some(s => s.aborted)) return false
    const onEnd = (): void => this.#end(workerId)
    for (const s of ends) s.addEventListener('abort', onEnd, { once: true })
    const unwatch = (): void => {
      for (const s of ends) s.removeEventListener('abort', onEnd)
    }
    this.#idle.set(workerId, { fork, unwatch })
    return true
  }

  #end(workerId: string): void {
    const idle = this.#idle.get(workerId)
    if (idle === undefined) return
    this.#idle.delete(workerId)
    idle.unwatch()
    const ending = disposeExploreFork(idle.fork, this.#onCounter)
    this.#ending.add(ending)
    void ending.finally(() => this.#ending.delete(ending))
  }
}

/**
 * Dispose an explore round's fork, or a proof round's probe fork at round end. A teardown failure never voids a drained round (its wire exchanges are already recorded): the
 * lab keeps the artifact it could not remove tracked for `disposeRun` / `recoverAll()` orphan reaping, so it surfaces as
 * the `coding_prove.fork.dispose_retained` counter plus a warning naming the fork and the teardown error.
 */
export async function disposeExploreFork(
  fork: Pick<ProveForkUniverse, 'forkId' | 'dispose'>,
  onCounter: Counter,
): Promise<void> {
  try {
    await fork.dispose()
  } catch (error) {
    onCounter?.('coding_prove.fork.dispose_retained')
    console.warn(
      `[coding-prove] round fork ${fork.forkId}: teardown left artifacts retained for orphan reaping: ` +
        forkErrorText(error),
    )
  }
}

/**
 * A fork error's full text: every member of an `AggregateError` (each names its container / volume) and its whole
 * `cause` chain (a drained standby's refill error wraps the engine's own error); a cyclic chain ends at its first repeat.
 */
export function forkErrorText(error: unknown, seen: ReadonlySet<unknown> = new Set()): string {
  if (!(error instanceof Error)) return String(error)
  const chain = new Set([...seen, error])
  const textOf = (inner: unknown): string => forkErrorText(inner, chain)
  const members =
    error instanceof AggregateError
      ? ` [${error.errors
          .filter(e => !chain.has(e))
          .map(textOf)
          .join('; ')}]`
      : ''
  const { cause } = error
  const caused = cause === undefined || chain.has(cause) ? '' : ` (cause: ${textOf(cause)})`
  return `${error.message}${members}${caused}`
}
