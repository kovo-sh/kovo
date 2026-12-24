/**
 * The run's pure worker shell pool: `WorkerBackend.openSession` containers serving `shell_exec` only. Every session
 * mounts the run's `/repos` snapshot; dedicated (sticky) leases additionally mount a private `/kovo-scratch` and the
 * run-shared read-only `/kovo-shared` plane. No session ever mounts `/kovo-rpc` or boots a host RPC server: workers
 * reach the target exclusively through the run's `kovo-run` / `CodingProveHost` spine.
 *
 *   - `acquire(signal)`               -> a warm shared session (capacity-bounded, returned to the pool on release);
 *   - `acquire(signal, shared_plane)` -> the same capacity-bounded shared session, with `/kovo-shared` mounted read-only.
 *                                        It outlives the lane that opened it: `signal` bounds only the wait and the open;
 *   - `acquire(signal, sticky)`       -> a dedicated session (its own container) disposed on release; the caller's
 *                                        registered lane width bounds these, so lanes parked on a barrier never starve
 *                                        a sibling;
 *   - `close()`                       -> disposes every idle and dedicated session and wakes every waiter (run-scoped).
 *
 * A backend session that cannot `shell_exec` fails the open (fail closed; never a silent no-shell lease).
 */
import type {
  ShellExecRequest,
  ShellExecResult,
  WorkerSessionOptions,
} from '../runtime/sandbox/worker-backend.ts'

/** The `shell_exec`-capable worker session a lease hands out. */
export interface WorkerShellSession {
  shellExec(req: ShellExecRequest, signal: AbortSignal): Promise<ShellExecResult>
  close(): Promise<void>
}

/** Structural subset of `WorkerBackend` the pool opens sessions on (`shellExec` is checked at open). */
export interface WorkerShellBackendPort {
  openSession(
    assignmentId: string,
    signal: AbortSignal,
    options: WorkerSessionOptions,
  ): Promise<{ shellExec?: WorkerShellSession['shellExec']; close(): Promise<void> }>
}

/**
 * Mounts of a lease beyond `/repos`, DooD-translated by the worker backend (`resolveScratchMountArgs`). `sharedDir` is
 * the run-shared host-written plane, read-only at `/kovo-shared` (`KOVO_SHARED`).
 */
export type WorkerShellMounts =
  /** A pooled session many workers multiplex: read-only mounts alone, so it counts against `capacity`. */
  | { readonly kind: 'shared_plane'; readonly sharedDir: string }
  /** A dedicated session with one worker's private `scratchDir` read/write at `/kovo-scratch` (`KOVO_SCRATCH`). */
  | { readonly kind: 'sticky'; readonly scratchDir: string; readonly sharedDir: string }

export interface WorkerShellLease {
  readonly session: WorkerShellSession
  release(broken?: boolean): Promise<void>
}

export interface WorkerShellPoolOptions {
  readonly backend: WorkerShellBackendPort
  readonly assignmentId: string
  readonly runId: string
  /** The run's repo checkout mounted at `/repos` (`null`: black-box run, no repo mount). */
  readonly reposDir: string | null
  /** Warm shared sessions (one container each); the caller sizes it from the run's registered pool budget. */
  readonly capacity: number
  /** A session close that failed (the container is reaped by the backend's live-resource ledger); never silent. */
  readonly onCloseFailed: (error: unknown) => void
}

export interface WorkerShellPool {
  acquire(signal: AbortSignal, mounts?: WorkerShellMounts): Promise<WorkerShellLease>
  stats(): { live: number; idle: number; waiting: number; created: number; dedicated: number }
  close(): Promise<void>
}

/** A pooled session and the plane it mounts (`null`: `/repos` only). */
interface SharedSession {
  readonly session: WorkerShellSession
  readonly plane: string | null
}

interface SharedWaiter {
  readonly plane: string | null
  /** A session to lease, or `null`: a capacity slot may be free, acquire again. */
  readonly wake: (handed: SharedSession | null) => void
}

/** A session serves a lease that needs no plane, or exactly the plane it mounts. */
const serves = (s: SharedSession, plane: string | null): boolean =>
  plane === null || s.plane === plane

export function createWorkerShellPool(options: WorkerShellPoolOptions): WorkerShellPool {
  const capacity = Math.max(1, Math.floor(options.capacity))
  const idle: SharedSession[] = []
  const waiters: SharedWaiter[] = []
  const dedicated = new Set<WorkerShellLease>()
  const closing = new AbortController()
  let live = 0
  let created = 0
  let closed = false

  const dispose = (session: Pick<WorkerShellSession, 'close'>): Promise<void> =>
    session.close().catch((error: unknown) => options.onCloseFailed(error))
  const open = async (
    signal: AbortSignal,
    mounts?: WorkerShellMounts,
  ): Promise<WorkerShellSession> => {
    const slot = created++
    const session = await options.backend.openSession(
      `${options.assignmentId}-shell-${slot}`,
      signal,
      {
        runId: options.runId,
        ...(options.reposDir ? { reposDir: options.reposDir } : {}),
        ...(mounts?.kind === 'sticky' ? { scratchDir: mounts.scratchDir } : {}),
        ...(mounts ? { sharedDir: mounts.sharedDir } : {}),
      },
    )
    const shellExec = session.shellExec?.bind(session)
    if (!shellExec || signal.aborted) {
      await dispose(session)
      throw new Error(
        shellExec ? 'Worker shell open aborted.' : 'Worker session cannot shell_exec.',
      )
    }
    return { shellExec, close: () => session.close() }
  }
  // A backend session dies with the signal it was opened under, and a pooled one is reused by later lanes: the
  // acquiring lane (or `close()`) aborts the open, never the opened session.
  const openShared = async (signal: AbortSignal, plane: string | null): Promise<SharedSession> => {
    const opening = new AbortController()
    const abandon = AbortSignal.any([signal, closing.signal])
    const onAbort = () => opening.abort(abandon.reason)
    abandon.addEventListener('abort', onAbort, { once: true })
    if (abandon.aborted) onAbort() // aborted already: its event never fires again
    try {
      const mounts =
        plane === null ? undefined : { kind: 'shared_plane' as const, sharedDir: plane }
      return { session: await open(opening.signal, mounts), plane }
    } finally {
      abandon.removeEventListener('abort', onAbort)
    }
  }
  /** Free one capacity slot whose session is gone and let the next waiter open its own. */
  const freeSlot = (): void => {
    live -= 1
    waiters.shift()?.wake(null)
  }
  const sharedLease = (held: SharedSession): WorkerShellLease => {
    let released = false
    return {
      session: held.session,
      async release(broken = false) {
        if (released) return
        released = true
        const next = waiters.findIndex(w => serves(held, w.plane))
        // A session no parked waiter can use gives its slot up, or those waiters would starve beside an idle one.
        if (broken || closed || (next < 0 && waiters.length > 0)) {
          await dispose(held.session)
          freeSlot()
        } else if (next >= 0) waiters.splice(next, 1)[0]!.wake(held)
        else idle.push(held)
      },
    }
  }
  const dedicatedLease = (session: WorkerShellSession): WorkerShellLease => {
    let releasing: Promise<void> | undefined
    const lease: WorkerShellLease = {
      session,
      release: () => (releasing ??= dispose(session).finally(() => dedicated.delete(lease))),
    }
    dedicated.add(lease)
    return lease
  }
  const waitForSession = (
    signal: AbortSignal,
    plane: string | null,
  ): Promise<SharedSession | null> =>
    new Promise((resolve, reject) => {
      const onAbort = () => {
        const i = waiters.indexOf(waiter)
        if (i >= 0) waiters.splice(i, 1)
        reject(new Error('Worker shell acquire aborted.'))
      }
      const waiter: SharedWaiter = {
        plane,
        wake: handed => {
          signal.removeEventListener('abort', onAbort)
          resolve(handed)
        },
      }
      signal.addEventListener('abort', onAbort, { once: true })
      waiters.push(waiter)
    })

  const pool: WorkerShellPool = {
    async acquire(signal, mounts) {
      if (closed) throw new Error('Worker shell pool is closed.')
      // A pre-aborted signal never fires 'abort' again: refuse up front instead of parking a waiter forever.
      if (signal.aborted) throw new Error('Worker shell acquire aborted.')
      if (mounts?.kind === 'sticky') {
        const session = await open(AbortSignal.any([signal, closing.signal]), mounts)
        if (!closed) return dedicatedLease(session)
        await dispose(session)
        throw new Error('Worker shell pool is closed.')
      }
      const plane = mounts?.sharedDir ?? null
      const warm = idle.findLastIndex(s => serves(s, plane))
      if (warm >= 0) return sharedLease(idle.splice(warm, 1)[0]!)
      // At capacity, an idle session without this plane is replaced in its own slot.
      const evicted = live < capacity ? undefined : idle.pop()
      if (live < capacity || evicted) {
        if (evicted) await dispose(evicted.session)
        else live += 1
        try {
          return sharedLease(await openShared(signal, plane))
        } catch (error) {
          freeSlot()
          throw error
        }
      }
      const handed = await waitForSession(signal, plane)
      return handed ? sharedLease(handed) : pool.acquire(signal, mounts)
    },
    stats: () => ({
      live,
      idle: idle.length,
      waiting: waiters.length,
      created,
      dedicated: dedicated.size,
    }),
    async close() {
      closed = true
      closing.abort(new Error('Worker shell pool is closed.'))
      for (const waiter of waiters.splice(0)) waiter.wake(null)
      const sessions = idle.splice(0)
      live -= sessions.length
      await Promise.allSettled([
        ...sessions.map(s => dispose(s.session)),
        ...[...dedicated].map(l => l.release()),
      ])
    },
  }
  return pool
}
