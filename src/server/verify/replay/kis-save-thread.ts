/**
 * One run's Kernel-Input Snapshot saves, off the event loop (`layer: verify`). Sanitizing, encoding and replaying a
 * capsule costs time that grows with the run's exchange history, so a worker thread the run holds does it
 * (`kis-save-worker.ts`); this thread captures the capsule, sends what the worker does not hold yet (`kis-save-delta.ts`)
 * and writes the row.
 *
 *   - Saves run one at a time, in the order they were asked for.
 *   - The row is written, then read back: the worker replays what the store answers, never what it meant to store.
 *   - Whoever settles on a kernel evaluation awaits {@link KisSaveThread.drain} first. A live rejection whose saved copy
 *     confirms rejects its own save and every later drain.
 *   - Every wait takes its turn on the run's `HostRuntime` ({@link rejoin}), so when the thread happens to answer never
 *     orders the run's other work.
 *   - A worker that dies fails the save it was on (`persist_failed`); the next save starts another one from nothing.
 *   - Loading the kernel costs a thread more than a short run's saves do, so a closing run leaves its thread, emptied of
 *     everything it was sent, to the next one ({@link idle}). No two runs ever hold the same thread at once.
 */
import { getCompileCacheDir } from 'node:module'
import { dirname } from 'node:path'
import { Worker } from 'node:worker_threads'
import { assertNever } from '../../../shared/run-status.ts'
import type { HostRuntime } from '../../core/fx/host-runtime.ts'
import { resolveAppAsset } from '../../runtime/app-paths.ts'
import type { KernelInputSnapshotInsert } from '../../store.ts'
import { ContractViolationError } from '../../core/contracts/index.ts'
import type { V11KisPersistResult, V11KisSink } from '../adjudicator/v11-claim-adjudicator.ts'
import type { SnapshotId } from '../coding-prove/prove-evaluation-identity.ts'
import type { KernelInputSnapshotV1, KisOracle } from './kernel-input-snapshot.ts'
import { kisArmsOf } from './kis-capsule-arms.ts'
import { checkKisParity, type KisReadBack } from './kis-live-parity.ts'
import { KisDeltaEncoder, type KisDelta } from './kis-save-delta.ts'

/** The operation a row is stored under: the capsule's own, or (`probe`) where it has none, its decisive probe's. */
export type KisOperation = 'captured' | 'probe'

/** What the run's thread is asked. Every `prepare` that was stored is followed by its `stored`. */
export type KisSaveAsk =
  | {
      readonly kind: 'prepare'
      readonly runId: string
      readonly operation: KisOperation
      readonly capsule: KisDelta
    }
  | {
      readonly kind: 'stored'
      /** The row's JSON, when the store answered another one than it was handed. */
      readonly alteredJson: string | null
      /** The bodies the store does not answer as it was handed them (`null`: absent). */
      readonly alteredBodies: readonly (readonly [sha256: string, body: string | null])[]
    }
/** Not asked but told: the run is over, and nothing it sent outlives it. */
export interface KisSaveForget {
  readonly kind: 'forget'
}
export type KisSaveReply =
  /** `exchanges`: only the bodies the run store does not hold yet. */
  | { readonly kind: 'prepared'; readonly insert: KernelInputSnapshotInsert }
  | { readonly kind: 'over_cap'; readonly bytes: number }
  | { readonly kind: 'read_back'; readonly readBack: KisReadBack }
  | { readonly kind: 'failed'; readonly errorName: string }

export interface KisSaveRequest {
  readonly oracle: KisOracle
  readonly operation: KisOperation
  /** Called at once: what it reads may move on before the save's turn. */
  readonly capture: () => KernelInputSnapshotV1
  /** Called when the save's turn comes; `undefined`: nothing is saved. */
  readonly sink: () => V11KisSink | undefined
}

export interface KisSaveThread {
  /** Resolves to the result its sink was handed (`null`: no sink). Rejects only on a `soundness` breach. */
  save(request: KisSaveRequest): Promise<V11KisPersistResult | null>
  /** Every save asked for so far has settled; throws the run's first breach, on every call. */
  drain(): Promise<void>
  /** Drain, then give the thread up for good. Throws a breach no {@link drain} has thrown yet. */
  close(): Promise<void>
}

/** The worker failed a save by name (`failed`), died on it, or was asked after `close`. */
class KisSaveFailure extends Error {
  constructor(name: string, message: string) {
    super(message)
    this.name = name
  }
}

const closedFailure = (): KisSaveFailure =>
  new KisSaveFailure('KisSaveThreadClosed', 'the run closed its save thread')

/** `err`'s name, for a structured report; a `soundness` breach is no diagnostic failure and rethrows. */
function reportableErrorName(err: unknown): string {
  if (err instanceof ContractViolationError && err.violation.severity === 'soundness') throw err
  return err instanceof Error ? err.name : typeof err
}

const warn = (what: string, err: unknown): void =>
  process.emitWarning(`${what} (${reportableErrorName(err)})`, { code: 'KOVO_KIS_PERSIST' })

/** The run's clock and timers: this module reads no other. */
type SaveClock = Pick<HostRuntime, 'monotonicNow' | 'schedule'>

/** One turn of the run's timers; every other event waiting on the loop is served first. */
const nextTurn = (clock: SaveClock): Promise<void> =>
  new Promise(resolve => void clock.schedule(0, resolve, 'ref'))

/**
 * `work` done on another thread, rejoining the run on a turn armed when the work was asked for. The thread answers at an
 * instant no clock of the run decides: resumed right there, the save would interleave with the run's other work
 * differently every time, and a simulated run could not repeat its schedule.
 */
async function rejoin<T>(clock: SaveClock, work: Promise<T>): Promise<T> {
  const [settled] = await Promise.allSettled([work, nextTurn(clock)])
  if (settled.status === 'rejected') throw settled.reason
  return settled.value
}

/** Who hears that a thread is gone: the run that holds it. */
type OnGone = (err: unknown) => void

/**
 * Node's compiled-module cache, where this process runs with one: loading the kernel from it costs a third of compiling
 * it. A thread takes the setting, whose folder holds the one Node names after its own version.
 */
function compileCacheEnv(): { readonly NODE_COMPILE_CACHE?: string } {
  const dir = getCompileCacheDir()
  return dir === undefined ? {} : { NODE_COMPILE_CACHE: dirname(dir) }
}

/** One live worker thread. The process stays up for it only while it owes a reply. */
class SaveWorker {
  readonly #worker = new Worker(
    resolveAppAsset('src/server/verify/replay/kis-save-worker.ts', import.meta.url),
    // It handles recorded target bytes: no host environment but where compiled modules are kept, no inherited flags.
    { execArgv: [], env: compileCacheEnv() },
  )
  #owed: PromiseWithResolvers<KisSaveReply> | null = null
  /** Why the thread is gone: a message to it would never be answered. */
  #gone: { readonly err: unknown } | null = null
  /** `null`: no run holds it. */
  #holder: OnGone | null = null

  constructor() {
    const gone = (err: unknown): void => {
      idle.delete(this)
      this.#gone ??= { err }
      const owed = this.#owed
      this.#owed = null
      this.#holder?.(err)
      owed?.reject(err)
    }
    this.#worker.unref()
    this.#worker.on('message', (reply: KisSaveReply) => {
      const owed = this.#owed
      this.#owed = null
      this.#worker.unref()
      owed?.resolve(reply)
    })
    this.#worker.on('error', err => {
      if (this.#owed === null) warn('KIS save thread failed while idle', err)
      gone(err)
    })
    this.#worker.on('exit', code =>
      gone(new KisSaveFailure('KisSaveThreadExited', `the KIS save thread exited (${code})`)),
    )
  }

  /** A thread an earlier run left, or a new one. */
  static hold(onGone: OnGone): SaveWorker {
    const [held = new SaveWorker()] = idle
    idle.delete(held)
    held.#holder = onGone
    return held
  }

  ask(ask: KisSaveAsk): Promise<KisSaveReply> {
    if (this.#gone !== null) return Promise.reject(this.#gone.err)
    const owed = Promise.withResolvers<KisSaveReply>()
    this.#owed = owed
    this.#worker.ref()
    this.#worker.postMessage(ask)
    return owed.promise
  }

  /**
   * The holder is done with it: the thread stays for the next run, unless it still owes this one a reply. The run does
   * not wait for that thread's exit: nothing it does hangs on it, and the thread takes as long as the host lets it. Node
   * holds the process until the thread is gone.
   */
  leave(): void {
    this.#holder = null
    if (this.#gone !== null) return
    if (this.#owed !== null) {
      void this.#worker.terminate()
      return
    }
    const forget: KisSaveForget = { kind: 'forget' }
    this.#worker.postMessage(forget)
    idle.add(this)
  }
}

/** The threads no run holds, modules loaded and state empty: at most as many as runs were ever open at once. */
const idle = new Set<SaveWorker>()

/** One run's hold on a thread, and what the run sent it. */
class SaveLease {
  readonly delta = new KisDeltaEncoder()
  readonly #clock: SaveClock
  readonly #worker: SaveWorker
  /** Why the run holds the thread no longer: it is gone, or another run's by now. */
  #over: { readonly err: unknown } | null = null

  constructor(clock: SaveClock, onOver: () => void) {
    this.#clock = clock
    this.#worker = SaveWorker.hold(err => {
      this.#over ??= { err }
      onOver()
    })
  }

  ask(ask: KisSaveAsk): Promise<KisSaveReply> {
    if (this.#over !== null) return Promise.reject(this.#over.err)
    return rejoin(this.#clock, this.#worker.ask(ask))
  }

  end(): void {
    if (this.#over !== null) return
    this.#over = { err: closedFailure() }
    this.#worker.leave()
  }
}

type Captured =
  | { readonly kind: 'live'; readonly live: KernelInputSnapshotV1 }
  | { readonly kind: 'failed'; readonly err: unknown }

function captureNow(capture: () => KernelInputSnapshotV1): Captured {
  try {
    return { kind: 'live', live: capture() }
  } catch (err) {
    return { kind: 'failed', err }
  }
}

/** How long one stretch of encoding holds the event loop before other work gets its turn. */
const ENCODE_SLICE_MS = 20

/**
 * `live` as what `delta` has yet to send. The first save of a long history has all of it to send, so its exchanges are
 * encoded a slice at a time; the capsule around them then only names them.
 */
async function encodeInSlices(
  clock: SaveClock,
  delta: KisDeltaEncoder,
  live: KernelInputSnapshotV1,
): Promise<KisDelta> {
  let sliceStart = clock.monotonicNow()
  for (const { arm } of kisArmsOf(live)) {
    delta.learn(arm)
    if (clock.monotonicNow() - sliceStart < ENCODE_SLICE_MS) continue
    await nextTurn(clock)
    sliceStart = clock.monotonicNow()
  }
  return delta.encode(live)
}

/** Write the prepared row, then say where the store's copy of it is not what it was handed. */
async function storeRow(
  clock: SaveClock,
  { store }: V11KisSink,
  insert: KernelInputSnapshotInsert,
) {
  // Receiving the bodies, writing them and reading them back each get a turn of the event loop.
  await nextTurn(clock)
  const row = store.insertKernelInputSnapshot(insert)
  if ('refused' in row) return row
  await nextTurn(clock)
  const stored: KisSaveAsk = {
    kind: 'stored',
    alteredJson: row.snapshotJson === insert.snapshotJson ? null : row.snapshotJson,
    alteredBodies: insert.exchanges.flatMap(({ sha256, body }) => {
      const kept = store.readKisExchange(row.runId, sha256)
      return kept === body ? [] : [[sha256, kept] as const]
    }),
  }
  return { snapshotId: row.id as SnapshotId, stored }
}

const unexpected = (reply: KisSaveReply): KisSaveFailure =>
  reply.kind === 'failed'
    ? new KisSaveFailure(reply.errorName, 'the KIS save thread could not process the capsule')
    : new KisSaveFailure('KisSaveProtocolError', `unexpected reply ${reply.kind}`)

/** The first error a save of the run rejected with, and whether `drain` or `close` has thrown it yet. */
type Breach =
  | { readonly kind: 'none' }
  | { readonly kind: 'unthrown' | 'thrown'; readonly err: unknown }

/** Any phase can meet any breach: saves go on after one, and one asked for after `close` can still be the first. */
type SaveThreadState =
  /** Before the first save, and after the thread died. */
  | { readonly phase: 'threadless'; readonly breach: Breach }
  | { readonly phase: 'holding'; readonly breach: Breach; readonly lease: SaveLease }
  | { readonly phase: 'closed'; readonly breach: Breach }

/** The run's save thread. */
export function createKisSaveThread(clock: SaveClock): KisSaveThread {
  let state: SaveThreadState = { phase: 'threadless', breach: { kind: 'none' } }
  let tail: Promise<void> = Promise.resolve()

  const liveLease = (): SaveLease => {
    switch (state.phase) {
      case 'closed':
        throw closedFailure()
      case 'holding':
        return state.lease
      case 'threadless': {
        const lease: SaveLease = new SaveLease(clock, () => {
          // A thread is reported gone twice (`error`, `exit`): by the second time the run may hold another one.
          if (state.phase === 'holding' && state.lease === lease)
            state = { phase: 'threadless', breach: state.breach }
        })
        state = { phase: 'holding', breach: state.breach, lease }
        return lease
      }
      default:
        return assertNever(state)
    }
  }

  async function saved(
    sink: V11KisSink,
    { oracle, operation }: KisSaveRequest,
    live: KernelInputSnapshotV1,
  ): Promise<V11KisPersistResult> {
    const { probe } = live.claims
    const thread = liveLease()
    const { runId } = sink
    const capsule = await encodeInSlices(clock, thread.delta, live)
    const prepared = await thread.ask({ kind: 'prepare', runId, operation, capsule })
    if (prepared.kind === 'over_cap')
      return { saved: false, oracle, probe, reason: 'snapshot_over_cap', bytes: prepared.bytes }
    if (prepared.kind !== 'prepared') throw unexpected(prepared)
    const row = await storeRow(clock, sink, prepared.insert)
    if ('refused' in row)
      return { saved: false, oracle, probe, reason: row.refused, bytes: row.incomingBytes }
    const reply = await thread.ask(row.stored)
    if (reply.kind !== 'read_back') throw unexpected(reply)
    return { saved: true, oracle, snapshotId: row.snapshotId, readBack: reply.readBack }
  }

  async function run(
    request: KisSaveRequest,
    captured: Captured,
  ): Promise<V11KisPersistResult | null> {
    const sink = request.sink()
    if (sink === undefined) return null
    const live = captured.kind === 'live' ? captured.live : null
    let result: V11KisPersistResult
    try {
      if (captured.kind === 'failed') throw captured.err
      result = await saved(sink, request, captured.live)
    } catch (err) {
      const { oracle } = request
      const errorName = reportableErrorName(err)
      const probe = live?.claims.probe ?? null
      result = { saved: false, oracle, probe, reason: 'persist_failed', errorName }
    }
    try {
      sink.onResult(result)
    } catch (err) {
      warn('KIS onResult callback threw', err)
    }
    if (live !== null && result.saved) checkKisParity(live, result.readBack.parity)
    return result
  }

  return {
    save: request => {
      const captured = captureNow(request.capture)
      const turn = tail.then(() => run(request, captured))
      tail = turn.then(
        () => undefined,
        (err: unknown) => {
          if (state.breach.kind === 'none') state = { ...state, breach: { kind: 'unthrown', err } }
        },
      )
      return turn
    },
    drain: async () => {
      await tail
      const { breach } = state
      if (breach.kind === 'none') return
      state = { ...state, breach: { kind: 'thrown', err: breach.err } }
      throw breach.err
    },
    close: async () => {
      await tail
      const { breach } = state
      if (state.phase === 'holding') state.lease.end()
      if (breach.kind !== 'unthrown') {
        state = { phase: 'closed', breach }
        return
      }
      state = { phase: 'closed', breach: { kind: 'thrown', err: breach.err } }
      throw breach.err
    },
  }
}
