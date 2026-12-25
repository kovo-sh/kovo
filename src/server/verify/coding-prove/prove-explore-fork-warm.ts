/**
 * Warm explore forks (`layer: verify`): each coding-swarm worker holds at most ONE idle explore fork between its explore
 * rounds, so a run of read-only rounds pays one checkout instead of one per round. Custody is unchanged: every round
 * still dials a fork (`isolated_fork_explore`), never the live target.
 *
 *   - Exclusive: a round takes its worker's fork out of the slot for its whole life ({@link WarmExploreForks.take}); a
 *     concurrent round of the same worker finds the slot empty and checks out its own, and no other worker sees it.
 *   - Alive: a fork that idled is asked whether its containers still run before a round gets it. One that died, or whose
 *     engine gives no answer, is disposed and the round checks out a fresh one.
 *   - Fail closed: a round's fork is kept only when the round is proven read-only ({@link spentReasonOf} is `null`):
 *     it settled clean, every fork hop was answered, it drew no host mint (an FS sentinel, an OOB canary or an exec
 *     challenge can leave a side effect behind) and the fork's OWN database reads back byte-identical: the host reads
 *     the fork's whole DB scope through the fork's snapshot port when the round leases it and again when it drains
 *     ({@link dbStateDigestOf}: a host-only digest of EVERY verified DB of the fork, never sealed, so no row ceiling),
 *     so a `GET` that writes is caught, never trusted by its verb. A round that only drifted the DB (a session touch) is
 *     put back through the fork's own reset port and the DB is read AGAIN: the fork is kept only when that digest is
 *     exactly the pre-round one, else it is discarded as `db_rows_changed`. A DB the host cannot read whole (no fork port, an
 *     unverified candidate, a failed read) attests nothing, under its typed reason, and the fork goes cold. No sensor attests the
 *     app's persistent mounts yet, so a round that sent any other method than `GET` / `HEAD` still leaves them
 *     `mutated` (cold). Anything else disposes the fork when the round drains, so no write reaches a later round.
 *   - Bounded: an idle fork is disposed when its worker stops or its session ends, and every one at run close.
 *     Callers without a session of their own (run session, host probe) never keep a fork.
 *   - Pod policy (`lab-fork-warm-pod.ts`): each kept fork counts the rounds its app heap served (`heapEpoch`); only an
 *     explore round ever checks a warm one out, and a spent round's fork is reused, reset to `S_0`, or torn down as
 *     the pod decides (a drifted fork with no bound reset port, or a round spent for any other reason, goes cold).
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { RuntimeRoundCaller } from '../../core/ports/kovo-scan-runtime-http.ts'
import type { DbScopeDigest, DbScopeDigestRefusal } from '../../runtime/lab/db-row-digest-stream.ts'
import {
  checkoutWarmPod,
  resetOrReuseWarmPod,
  resetWarmPod,
} from '../../runtime/lab/lab-fork-warm-pod.ts'
import type { WarmPodResetOutcome, WarmPodResetPort } from '../../runtime/lab/lab-fork-warm-pod.ts'
import { activeDialOf, type RoundForkLedger } from './prove-fork-round-ledger.ts'
import type { ProveForkUniverse } from './prove-host-ports.ts'
import type { RoundState } from './prove-round-state.ts'

type Counter = ((name: string, delta?: number) => void) | undefined

/** Why a fork's DB attests no read: the digest's own typed refusal, or a fork / caller that has no read to make. */
type DbUnattestedReason = DbScopeDigestRefusal | 'fork_db_port_unbound' | 'caller_keeps_no_fork'

/**
 * The fork's own databases as the host read them whole (`attested`: the host-only digest of every row of every
 * verified DB), or why the read attests nothing (its typed reason, plus the failure's own text).
 */
type DbStateDigest =
  | Extract<DbScopeDigest, { readonly kind: 'attested' }>
  | { readonly kind: 'unattested'; readonly reason: DbUnattestedReason; readonly detail: string }

/** Read `fork`'s whole DB scope through its own snapshot port (never throws; never the live lab DB). */
async function dbStateDigestOf(
  fork: Pick<ProveForkUniverse, 'dbSnapshots'>,
  signal: AbortSignal,
): Promise<DbStateDigest> {
  const port = fork.dbSnapshots
  if (port.kind !== 'bound')
    return { kind: 'unattested', reason: 'fork_db_port_unbound', detail: port.kind }
  return port.digestScope(signal)
}

/**
 * `port`'s reset once `fork`'s own read sessions are gone: an open client could still hold a lock on a table the reset
 * drops. A session that outlives its kill refuses the reset.
 */
async function drainThenReset(
  { dbSnapshots }: Pick<ProveForkUniverse, 'dbSnapshots'>,
  port: Extract<WarmPodResetPort, { kind: 'bound' }>,
  signal: AbortSignal,
): Promise<WarmPodResetOutcome> {
  try {
    if (dbSnapshots.kind === 'bound') await dbSnapshots.drainSessions()
  } catch (error) {
    return { kind: 'cold_fork', reason: `db_sessions_undrained: ${forkErrorText(error)}` }
  }
  return resetWarmPod(port, signal)
}

/** What one explore round did on the fork it leases, recorded as its hops are prepared and answered. */
interface ExploreForkUse {
  /** Hops prepared on the fork's dial, answered or not. */
  prepared: number
  /** A hop of another method than `GET` / `HEAD` was prepared: no sensor attests the app's persistent mounts after it. */
  mountUnattested: boolean
  /** The round ended ok with every cleanup done; stays `false` on an error, abort or timeout. */
  settledClean: boolean
  /** Rounds the fork's app heap served before this one (`0`: a fresh checkout). */
  readonly heapEpoch: number
  /** The fork's DB as read before the round's first hop (a kept fork's: as read when its last round drained). */
  readonly dbBefore: DbStateDigest
}

const EXPLORE = { kind: 'explore' } as const

type SpentReason =
  | 'round_failed'
  | 'host_mint'
  | 'unanswered_hop'
  | { readonly kind: 'db_unattested'; readonly reason: DbUnattestedReason; readonly detail: string }
  | 'db_rows_changed'

/** Why a drained round's fork may no longer hold the state it was leased with, before the DB read-back. */
function preReadSpentOf(
  use: ExploreForkUse,
  { fork, mints }: Pick<RoundState, 'fork' | 'mints'>,
): SpentReason | null {
  if (!use.settledClean) return 'round_failed'
  if (mints.size > 0) return 'host_mint'
  const answered = fork.scopes.filter(s => s.role === 'explore').length
  return answered === use.prepared ? null : 'unanswered_hop'
}

/** The fork's DB read back unchanged across the round (`null`), or why it attests no read-only round. */
function dbSpentOf(before: DbStateDigest, after: DbStateDigest): SpentReason | null {
  if (before.kind !== 'attested')
    return { kind: 'db_unattested', reason: before.reason, detail: before.detail }
  if (after.kind !== 'attested')
    return { kind: 'db_unattested', reason: after.reason, detail: after.detail }
  return before.digest === after.digest ? null : 'db_rows_changed'
}

/** The drained round's counter: a DB that attests nothing names its typed reason (`db_unattested.<reason>`). */
const spentCounterOf = (spent: SpentReason): string =>
  typeof spent === 'string' ? spent : `${spent.kind}.${spent.reason}`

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
      return null
    default:
      return assertNever(caller, 'RuntimeRoundCaller')
  }
}

interface IdleFork {
  readonly fork: ProveForkUniverse
  readonly heapEpoch: number
  /** The fork's DB as read when its last round drained (the next round's `dbBefore`). */
  readonly db: DbStateDigest
  readonly unwatch: () => void
}

/** What {@link WarmExploreForks.take} handed a round: the kept fork's heap epoch and its last DB read. */
type TakenFork = Pick<IdleFork, 'heapEpoch' | 'db'>

/** The run's idle explore forks, one slot per worker session. */
export class WarmExploreForks {
  readonly #idle = new Map<string, IdleFork>()
  /** The use record of every fork a live round leases, by fork id (dropped when its lease settles). */
  readonly #leased = new Map<string, ExploreForkUse>()
  /** The heap epoch and DB read of every fork {@link take} handed out, until its round leases it. */
  readonly #taken = new Map<string, TakenFork>()
  /** Teardowns a worker's end started, awaited by {@link close}. */
  readonly #ending = new Set<Promise<void>>()
  readonly #onCounter: Counter
  /** The `db_unattested` reasons already logged this run (one bounded entry per {@link DbUnattestedReason}). */
  readonly #warned = new Set<DbUnattestedReason>()
  /** Whether this run already logged a refused reset (the counter counts every one). */
  #resetWarned = false
  /** Aborts at run close: ends every read and reset a draining round still runs. */
  readonly #closing = new AbortController()

  constructor(onCounter: Counter) {
    this.#onCounter = onCounter
  }

  /**
   * Take the caller's idle fork out of its slot, once its containers are read running (`null`: none, or it is not
   * proven alive and was disposed; the round checks out a fresh one). The slot empties before the read, so no other
   * round sees the fork meanwhile.
   */
  async take(caller: RuntimeRoundCaller, signal: AbortSignal): Promise<ProveForkUniverse | null> {
    const owner = warmForkOwnerOf(caller)
    if (owner === null) return null
    const idle = this.#idle.get(owner.workerId)
    if (idle === undefined) return null
    const pod = {
      heapEpoch: idle.heapEpoch,
      reset: idle.fork.warmReset,
      persistentMounts: 'unmutated',
    } as const
    if (checkoutWarmPod(EXPLORE, pod).kind !== 'warm') return null // stays idle: a fresh checkout serves the round
    this.#idle.delete(owner.workerId)
    idle.unwatch()
    if (!(await this.#tracked(this.#aliveOrDisposed(idle.fork, signal)))) return null
    this.#taken.set(idle.fork.forkId, { heapEpoch: idle.heapEpoch, db: idle.db })
    this.#onCounter?.('coding_prove.fork.explore_reused')
    return idle.fork
  }

  /** Whether `fork`'s containers still run; one that died or cannot be read is disposed (counted and warned). */
  async #aliveOrDisposed(fork: ProveForkUniverse, signal: AbortSignal): Promise<boolean> {
    const bound = AbortSignal.any([signal, this.#closing.signal])
    try {
      const vitality = await fork.isAlive(bound)
      if (vitality.kind === 'alive') return true
      this.#onCounter?.('coding_prove.fork.explore_idle_dead')
      console.warn(
        `[coding-prove] idle explore fork ${fork.forkId} died: ${vitality.container}: ${vitality.detail}`,
      )
    } catch (error) {
      this.#onCounter?.('coding_prove.fork.explore_idle_unread')
      if (!bound.aborted)
        console.warn(
          `[coding-prove] idle explore fork ${fork.forkId} vitality unread: ${forkErrorText(error)}`,
        )
    }
    await disposeExploreFork(fork, this.#onCounter)
    return false
  }

  /**
   * `fork` as one round holds it: the round's `dispose` returns a read-only round's fork to the slot, else tears it
   * down. A fresh fork's DB is read here, before the round's first hop can reach it (the caller awaits the lease).
   */
  async leaseTo(
    state: Pick<RoundState, 'fork' | 'mints' | 'caller'>,
    fork: ProveForkUniverse,
    signal: AbortSignal,
  ): Promise<ProveForkUniverse> {
    const taken = this.#taken.get(fork.forkId)
    this.#taken.delete(fork.forkId)
    const keepable = warmForkOwnerOf(state.caller) !== null
    const dbBefore: DbStateDigest =
      taken?.db ??
      (keepable
        ? await dbStateDigestOf(fork, signal)
        : { kind: 'unattested', reason: 'caller_keeps_no_fork', detail: state.caller.kind })
    const heapEpoch = taken?.heapEpoch ?? 0
    const use: ExploreForkUse = {
      prepared: 0,
      mountUnattested: false,
      settledClean: false,
      heapEpoch,
      dbBefore,
    }
    this.#leased.set(fork.forkId, use)
    const settle = async (): Promise<void> => {
      this.#leased.delete(fork.forkId)
      const owner = warmForkOwnerOf(state.caller)
      if (owner !== null && (await this.#settlePod(owner, fork, use, state))) return
      await fork.dispose()
    }
    let settled: Promise<void> | null = null
    return { ...fork, dispose: () => (settled ??= this.#tracked(settle())) }
  }

  /** Record one hop prepared on a leased explore fork, before it can reach the wire. */
  noteHop(forkId: string, method: string): void {
    const use = this.#leased.get(forkId)
    if (use === undefined) return // no live lease: this fork is never kept
    use.prepared += 1
    const verb = method.toUpperCase()
    if (verb !== 'GET' && verb !== 'HEAD') use.mountUnattested = true
  }

  /** The round dialing `active` ended ok with every cleanup done (a round on no explore fork has no lease to mark). */
  noteSettledClean(ledger: Pick<RoundForkLedger, 'universe'>): void {
    const active = activeDialOf(ledger)
    const use = active.kind === 'fork' ? this.#leased.get(active.fork.forkId) : undefined
    if (use !== undefined) use.settledClean = true
  }

  /** Run close: dispose every idle fork and await every teardown and settle under way; a later round keeps none. */
  async close(): Promise<void> {
    this.#closing.abort(new Error('run closed'))
    for (const workerId of [...this.#idle.keys()]) this.#end(workerId)
    while (this.#ending.size > 0) await Promise.all(this.#ending)
  }

  /** `settling`, awaited by {@link close} too; its answer or failure stays its round's. */
  #tracked<T>(settling: Promise<T>): Promise<T> {
    const quiet = settling.then(
      () => undefined,
      () => undefined,
    )
    const ending = quiet.finally(() => this.#ending.delete(ending))
    this.#ending.add(ending)
    return settling
  }

  /** Whether the drained round's fork went back to its worker's slot (reused, or reset to `S_0`). */
  async #settlePod(
    owner: WarmForkOwner,
    fork: ProveForkUniverse,
    use: ExploreForkUse,
    state: Pick<RoundState, 'fork' | 'mints'>,
  ): Promise<boolean> {
    const ended = AbortSignal.any([...owner.ends, this.#closing.signal])
    const pre = preReadSpentOf(use, state)
    // The fork's DB is read back only for a round that could still be read-only (a spent one goes cold anyway).
    const dbAfter = pre === null ? await dbStateDigestOf(fork, ended) : null
    const spent = dbAfter === null ? pre : dbSpentOf(use.dbBefore, dbAfter)
    if (spent === null) this.#onCounter?.('coding_prove.fork.explore_db_attested_unchanged')
    // Until a sensor attests the app's mounts, only a settled round whose DB was read whole twice and that sent no
    // other method than `GET` / `HEAD` counts as leaving them untouched: only its DB drift can be reset.
    const dbReadWhole = spent === null || spent === 'db_rows_changed'
    const mountsKept = dbReadWhole && !use.mountUnattested
    if (spent === null && use.mountUnattested)
      this.#onCounter?.('coding_prove.fork.explore_spent.mount_unattested')
    const pod = {
      heapEpoch: use.heapEpoch,
      reset: fork.warmReset,
      persistentMounts: mountsKept ? 'unmutated' : 'mutated',
    } as const
    const effect =
      spent === null
        ? ({ kind: 'read_only' } as const)
        : ({ kind: 'dirty', reason: spentCounterOf(spent) } as const)
    const settled = resetOrReuseWarmPod(pod, EXPLORE, effect)
    if (spent !== null && settled.kind !== 'reset') this.#noteSpent(spent)
    switch (settled.kind) {
      case 'reuse':
        return dbAfter !== null && this.#keep(owner, fork, settled.heapEpoch, dbAfter)
      case 'reset': {
        const restored = await this.#restoredDb(fork, settled.port, use.dbBefore, ended)
        if (restored !== null) return this.#keep(owner, fork, settled.heapEpoch, restored)
        this.#noteSpent('db_rows_changed')
        return false
      }
      case 'cold_fork':
        return false
      default:
        return assertNever(settled, 'WarmPodSettle')
    }
  }

  /**
   * Put a drifted fork's DB back through `port`, then read it again: that read when it is exactly `before` (counted
   * `explore_pod_reset`), else `null`. A reset is never taken at its word (`explore_reset_refused`: it failed;
   * `explore_reset_unverified`: the DB read after it is not the pre-round one).
   */
  async #restoredDb(
    fork: ProveForkUniverse,
    port: Extract<WarmPodResetPort, { kind: 'bound' }>,
    before: DbStateDigest,
    ended: AbortSignal,
  ): Promise<DbStateDigest | null> {
    const outcome = await drainThenReset(fork, port, ended)
    if (outcome.kind === 'cold_fork') {
      this.#onCounter?.('coding_prove.fork.explore_reset_refused')
      if (!this.#resetWarned && !ended.aborted) {
        this.#resetWarned = true
        console.warn(`[coding-prove] warm explore fork reset refused: ${outcome.reason}`)
      }
      return null
    }
    const after = await dbStateDigestOf(fork, ended)
    if (dbSpentOf(before, after) !== null) {
      this.#onCounter?.('coding_prove.fork.explore_reset_unverified')
      return null
    }
    this.#onCounter?.('coding_prove.fork.explore_pod_reset')
    return after
  }

  /**
   * Count a spent round (`explore_spent.<reason>`). A DB that attests nothing counts both `db_unattested` and its typed
   * `db_unattested.<reason>`, and its failure text is logged once per reason per run (a stuck lab DB fails every round).
   */
  #noteSpent(spent: SpentReason): void {
    this.#onCounter?.(
      `coding_prove.fork.explore_spent.${typeof spent === 'string' ? spent : spent.kind}`,
    )
    if (typeof spent === 'string') return
    this.#onCounter?.(`coding_prove.fork.explore_spent.${spentCounterOf(spent)}`)
    if (this.#warned.has(spent.reason)) return
    this.#warned.add(spent.reason)
    console.warn(
      `[coding-prove] warm explore fork DB unattested (${spent.reason}): ${spent.detail}`,
    )
  }

  #keep(
    { workerId, ends }: WarmForkOwner,
    fork: ProveForkUniverse,
    heapEpoch: number,
    db: DbStateDigest,
  ): boolean {
    if (this.#closing.signal.aborted || this.#idle.has(workerId) || ends.some(s => s.aborted))
      return false
    const onEnd = (): void => this.#end(workerId)
    for (const s of ends) s.addEventListener('abort', onEnd, { once: true })
    const unwatch = (): void => {
      for (const s of ends) s.removeEventListener('abort', onEnd)
    }
    this.#idle.set(workerId, { fork, heapEpoch, db, unwatch })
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
