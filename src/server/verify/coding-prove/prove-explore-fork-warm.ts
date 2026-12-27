/**
 * Warm explore forks (`layer: verify`): each coding-swarm worker leaves at most ONE idle explore fork between its explore
 * rounds, and any worker of the same run may take it, so read-only rounds share checkouts instead of paying one each.
 * Custody is unchanged: every round still dials a fork (`isolated_fork_explore`), never the live target.
 *
 *   - Exclusive: a round takes an idle fork out of the pool for its whole life ({@link WarmExploreForks.take}): its own
 *     worker's first, else any other worker's. No concurrent round sees it; one that finds the pool empty checks out its own.
 *   - Owned: a taken fork belongs to the worker whose round drains it, never to the one that left it idle.
 *   - Alive: a fork that idled is asked whether its containers still run before a round gets it. One that died, or whose
 *     engine gives no answer, is disposed and the round asks the next idle one, else checks out a fresh one.
 *   - Fail closed: a fork whose container has a writable mount a reset may leave dirty serves one round (`ForkWriteSurface`): no
 *     sensor attests what such a mount holds, and a `GET` writes a file as well as a `POST`, so no method is ever asked. The
 *     fork's own clones of its primary's mounts are snapshotted before its first round and put back after every one.
 *   - A round's fork is kept only when the round is proven read-only: it settled clean, every fork hop was answered, it drew no host mint (an FS sentinel, an OOB canary or an exec
 *     challenge can leave a side effect behind) and the fork's OWN database reads back byte-identical: the host reads
 *     the fork's whole DB scope (rows, key counters, declared catalog) through the fork's snapshot port when the round leases it and again when it drains
 *     ({@link dbStateDigestOf}: a host-only digest of EVERY verified DB of the fork, never sealed, so no row ceiling),
 *     so a `GET` that writes is caught, never trusted by its verb. A round that only drifted the DB (a session touch) is
 *     put back through the fork's own reset port and the DB is read AGAIN: the fork is kept only when that digest is
 *     exactly the pre-round one, else it is discarded as `db_rows_changed`. A DB the host cannot read whole (no fork port, an
 *     unverified candidate, a failed read) attests nothing, under its typed reason, and the fork goes cold. Anything
 *     else disposes the fork when the round drains, so no write reaches a later round.
 *   - Bounded: an idle fork is disposed when its owner stops or its session ends, and every one at run close.
 *     Callers without a session of their own (run session, host probe) never keep a fork.
 *   - Pod policy (`lab-fork-warm-pod.ts`): each kept fork counts the rounds its app heap served (`PodHeapIsolation`); a
 *     proof round takes a `FreshForkUniverse` alone, so none is ever proven on, and a spent round's fork is reused, reset to `S_0`, or torn down as
 *     the pod decides (a drifted fork with no bound reset port, or a round spent for any other reason, goes cold).
 */
import { assertNever } from '../../../shared/run-status.ts'
import { entropyServes, type ForkNeed } from '../../core/ports/fork-entropy.ts'
import type { RuntimeRoundCaller } from '../../core/ports/kovo-scan-runtime-http.ts'
import type { DbScopeDigest, DbScopeDigestRefusal } from '../../runtime/lab/db-row-digest-stream.ts'
import {
  clonedMountResets,
  mountsAttestable,
  resetOrReuseWarmPod,
  resetWarmPod,
  takeDbBaselines,
} from '../../runtime/lab/lab-fork-warm-pod.ts'
import type {
  PodHeapIsolation,
  WarmPodResetOutcome,
  WarmPodResetPort,
} from '../../runtime/lab/lab-fork-warm-pod.ts'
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
 * `port`'s reset once `fork`'s snapshot sessions are gone: an open transaction would hold a lock on a table the reset
 * takes. The idle read client holds none and stays connected. A session that outlives its kill refuses the reset.
 */
async function drainThenReset(
  { dbSnapshots }: Pick<ProveForkUniverse, 'dbSnapshots'>,
  port: Extract<WarmPodResetPort, { kind: 'bound' }>,
  signal: AbortSignal,
): Promise<WarmPodResetOutcome> {
  try {
    if (dbSnapshots.kind === 'bound') await dbSnapshots.drainSessions('snapshots')
  } catch (error) {
    return { kind: 'cold_fork', reason: `db_sessions_undrained: ${forkErrorText(error)}` }
  }
  return resetWarmPod(port, signal)
}

/** What one explore round did on the fork it leases, recorded as its hops are prepared and answered. */
interface ExploreForkUse {
  /** Hops prepared on the fork's dial, answered or not. */
  prepared: number
  /** The round ended ok with every cleanup done; stays `false` on an error, abort or timeout. */
  settledClean: boolean
  /** The fork's DB as read before the round's first hop (a kept fork's: as read when its last round drained). */
  readonly dbBefore: DbStateDigest
}

type SpentReason =
  | 'round_failed'
  | 'host_mint'
  | 'unanswered_hop'
  | 'writable_mounts'
  | 'cloned_mounts_changed'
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
  /** Its `heap` already counts the round that just drained. */
  readonly fork: ProveForkUniverse
  /** The fork's DB as read when its last round drained (the next round's `dbBefore`). */
  readonly db: DbStateDigest
  readonly unwatch: () => void
}

/** The run's idle explore forks: every worker of the run takes from them, each one leaves at most one. */
export class WarmExploreForks {
  /** By the worker that left it idle: whose end disposes it, and who gets it first. */
  readonly #idle = new Map<string, IdleFork>()
  /** The use record of every fork a live round leases, by fork id (dropped when its lease settles). */
  readonly #leased = new Map<string, ExploreForkUse>()
  /** The last DB read of every fork {@link take} handed out, until its round leases it. */
  readonly #taken = new Map<string, DbStateDigest>()
  /** Teardowns a worker's end started, awaited by {@link close}. */
  readonly #ending = new Set<Promise<void>>()
  readonly #onCounter: Counter
  /** The `db_unattested` reasons already logged this run (one bounded entry per {@link DbUnattestedReason}). */
  readonly #warned = new Set<DbUnattestedReason>()
  /** Whether this run already logged a refused reset (the counter counts every one). */
  #resetWarned = false
  /** Whether this run already logged a failed post-boot DB baseline (the counter counts every one). */
  #baselineWarned = false
  /** Whether this run already logged a failed mount snapshot (the counter counts every one). */
  #snapshotWarned = false
  /** Aborts at run close: ends every read and reset a draining round still runs. */
  readonly #closing = new AbortController()

  constructor(onCounter: Counter) {
    this.#onCounter = onCounter
  }

  /**
   * Take an idle fork out of the pool once its containers are read running: the caller's own, else any other worker's
   * (`null`: none is left that is proven alive; the round checks out a fresh one). A fork leaves the pool before its
   * read, so no other round sees it meanwhile and its last owner's end no longer reaches it.
   */
  async take(
    caller: RuntimeRoundCaller,
    signal: AbortSignal,
    need: ForkNeed,
  ): Promise<ProveForkUniverse | null> {
    const owner = warmForkOwnerOf(caller)
    if (owner === null) return null
    while (!signal.aborted) {
      const idle = this.#popIdle(owner.workerId, need)
      if (idle === null) return null
      if (!(await this.#tracked(this.#aliveOrDisposed(idle.fork, signal)))) continue
      this.#taken.set(idle.fork.forkId, idle.db)
      this.#onCounter?.('coding_prove.fork.explore_reused')
      return idle.fork
    }
    return null // an ended round reads no fork, so it disposes none another worker could take
  }

  /** Of the idle forks that serve `need`: the one `workerId` left, else the one idle longest, off its owner's watch. */
  #popIdle(workerId: string, need: ForkNeed): IdleFork | null {
    const serving = [...this.#idle].flatMap(([id, { fork }]) =>
      entropyServes(fork.entropy, need) ? [id] : [],
    )
    const from = serving.includes(workerId) ? workerId : serving[0]
    const idle = from === undefined ? undefined : this.#idle.get(from)
    if (from === undefined || idle === undefined) return null
    this.#idle.delete(from)
    idle.unwatch()
    return idle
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
   * `fork` as one round holds it: the round's `dispose` returns a read-only round's fork to the pool, else tears it
   * down. A fresh fork's DB is read here, before the round's first hop can reach it (the caller awaits the lease).
   */
  async leaseTo(
    state: Pick<RoundState, 'fork' | 'mints' | 'caller'>,
    fork: ProveForkUniverse,
    signal: AbortSignal,
  ): Promise<ProveForkUniverse> {
    const taken = this.#taken.get(fork.forkId)
    this.#taken.delete(fork.forkId)
    const dbBefore = taken ?? (await this.#atFirstLease(state.caller, fork, signal))
    const use: ExploreForkUse = { prepared: 0, settledClean: false, dbBefore }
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

  /**
   * A fresh fork's DB before its first hop, its reset points taken; neither for a fork no later round can get. The DB
   * baseline comes first: the digest then speaks for it, and a baseline file in a cloned mount is in that mount's snapshot.
   */
  async #atFirstLease(
    caller: RuntimeRoundCaller,
    fork: ProveForkUniverse,
    signal: AbortSignal,
  ): Promise<DbStateDigest> {
    if (warmForkOwnerOf(caller) === null)
      return { kind: 'unattested', reason: 'caller_keeps_no_fork', detail: caller.kind }
    await this.#takeBaselines(fork, signal)
    const [db] = await Promise.all([this.#readDb(fork, signal), this.#snapshotMounts(fork, signal)])
    return db
  }

  /** Take `fork`'s post-boot DB baselines (never throws: a store without its baseline refuses its reset, so goes cold). */
  async #takeBaselines(fork: ProveForkUniverse, signal: AbortSignal): Promise<void> {
    if (!mountsAttestable({ reset: fork.warmReset, writeSurface: fork.writeSurface })) return
    try {
      await takeDbBaselines(fork.warmReset, signal)
    } catch (error) {
      this.#onCounter?.('coding_prove.fork.explore_db_baseline_failed')
      if (this.#baselineWarned || signal.aborted) return
      this.#baselineWarned = true
      console.warn(
        `[coding-prove] warm explore fork DB baseline not taken: ${forkErrorText(error)}`,
      )
    }
  }

  /** Snapshot the mounts `fork` cloned (never throws: a fork without its snapshot is refused by its reset, so goes cold). */
  async #snapshotMounts(fork: ProveForkUniverse, signal: AbortSignal): Promise<void> {
    if (!mountsAttestable({ reset: fork.warmReset, writeSurface: fork.writeSurface })) return
    try {
      for (const mounts of clonedMountResets(fork.warmReset)) await mounts.takeSnapshot(signal)
    } catch (error) {
      this.#onCounter?.('coding_prove.fork.explore_mount_snapshot_failed')
      if (this.#snapshotWarned || signal.aborted) return
      this.#snapshotWarned = true
      console.warn(
        `[coding-prove] warm explore fork mounts not snapshotted: ${forkErrorText(error)}`,
      )
    }
  }

  /** {@link dbStateDigestOf}, counting a digest that proved the kept catalog instead of introspecting it again. */
  async #readDb(fork: ProveForkUniverse, signal: AbortSignal): Promise<DbStateDigest> {
    const read = await dbStateDigestOf(fork, signal)
    if (read.kind === 'attested' && read.catalog === 'cached')
      this.#onCounter?.('coding_prove.fork.explore_digest_cached_catalog')
    return read
  }

  /** Record one hop prepared on a leased explore fork, before it can reach the wire. */
  noteHop(forkId: string): void {
    const use = this.#leased.get(forkId)
    if (use !== undefined) use.prepared += 1 // no live lease: this fork is never kept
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

  /** Whether the drained round's fork went back to the pool under `owner` (reused, or reset to `S_0`). */
  async #settlePod(
    owner: WarmForkOwner,
    fork: ProveForkUniverse,
    use: ExploreForkUse,
    state: Pick<RoundState, 'fork' | 'mints'>,
  ): Promise<boolean> {
    const ended = AbortSignal.any([...owner.ends, this.#closing.signal])
    const pre = preReadSpentOf(use, state)
    // The fork's DB is read back only for a round that could still be read-only (a spent one goes cold anyway).
    const dbAfter = pre === null ? await this.#readDb(fork, ended) : null
    const spent = dbAfter === null ? pre : dbSpentOf(use.dbBefore, dbAfter)
    if (spent === null) this.#onCounter?.('coding_prove.fork.explore_db_attested_unchanged')
    // Only a DB read whole twice can be put back: any other spent round leaves nothing to compare a reset with.
    if (spent !== null && spent !== 'db_rows_changed') {
      this.#noteSpent(spent)
      return false
    }
    // The DB's own answer stands whatever the mounts are; a writable one ends reuse below all the same.
    const pod = { heap: fork.heap, reset: fork.warmReset, writeSurface: fork.writeSurface }
    if (mountsAttestable(pod)) {
      this.#onCounter?.('coding_prove.fork.explore_mounts_clean')
      this.#onCounter?.(`coding_prove.fork.explore_mounts_clean.rootfs_${fork.writeSurface.rootfs}`)
    } else this.#noteSpent('writable_mounts')
    const settled = resetOrReuseWarmPod(
      pod,
      spent === null ? { kind: 'read_only' } : { kind: 'dirty', reason: spent },
    )
    if (spent !== null && settled.kind !== 'reset') this.#noteSpent(spent)
    switch (settled.kind) {
      case 'reuse':
        return dbAfter !== null && this.#keep(owner, fork, settled.heap, dbAfter)
      case 'reset': {
        const restored = await this.#restoredDb(fork, settled.port, use.dbBefore, ended)
        if (restored !== null) return this.#keep(owner, fork, settled.heap, restored)
        this.#noteSpent(spent ?? 'cloned_mounts_changed')
        return false
      }
      case 'cold_fork':
        return false
      default:
        return assertNever(settled, 'WarmPodSettle')
    }
  }

  /**
   * Put a spent fork's stores back through `port`, then read its DB again: that read when it is exactly `before` (counted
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
    const after = await this.#readDb(fork, ended)
    if (dbSpentOf(before, after) !== null) {
      this.#onCounter?.('coding_prove.fork.explore_reset_unverified')
      return null
    }
    this.#onCounter?.('coding_prove.fork.explore_pod_reset')
    for (const store of port.sidecars)
      if (store.kind !== 'unresettable')
        this.#onCounter?.(
          `coding_prove.fork.explore_pod_reset.${store.kind === 'cloned_mounts' ? store.kind : store.engine}`,
        )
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

  /** Keep the fork idle under the worker whose round drained it, on offer to a checkout that waits for its memory. */
  #keep(
    { workerId, ends }: WarmForkOwner,
    fork: ProveForkUniverse,
    heap: PodHeapIsolation,
    db: DbStateDigest,
  ): boolean {
    if (this.#closing.signal.aborted || this.#idle.has(workerId) || ends.some(s => s.aborted))
      return false
    const onEnd = (): void => this.#end(workerId)
    for (const s of ends) s.addEventListener('abort', onEnd, { once: true })
    let withdraw = (): void => {} // the offer below may be taken up before it returned
    const unwatch = (): void => {
      withdraw()
      for (const s of ends) s.removeEventListener('abort', onEnd)
    }
    const idle: IdleFork = { fork: { ...fork, heap }, db, unwatch }
    this.#idle.set(workerId, idle)
    withdraw = fork.markReclaimable(() => {
      if (this.#idle.get(workerId) !== idle) return false
      this.#idle.delete(workerId)
      unwatch()
      this.#onCounter?.('coding_prove.fork.explore_idle_reclaimed')
      return true
    })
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
