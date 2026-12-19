/**
 * The run's pure worker shell pool: `WorkerBackend.openSession` containers serving `shell_exec` only. Every session
 * mounts the run's `/repos` snapshot; dedicated (sticky) leases additionally mount a private `/kovo-scratch` and the
 * run-shared read-only `/kovo-shared` plane. No session ever mounts `/kovo-rpc` or boots a host RPC server: workers
 * reach the target exclusively through the run's `kovo-run` / `CodingProveHost` spine.
 *
 *   - `acquire(signal)`         -> a warm shared session (capacity-bounded, returned to the pool on release);
 *   - `acquire(signal, mounts)` -> a dedicated session (its own container) disposed on release; the caller's registered
 *                                  lane width bounds these, so lanes parked on a barrier never starve a sibling;
 *   - `close()`                 -> disposes every idle and dedicated session and wakes every waiter (run-scoped).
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

/** Private mounts of a dedicated (sticky) lease, DooD-translated by the worker backend (`resolveScratchMountArgs`). */
export interface WorkerShellMounts {
  /** Mounted read/write at `/kovo-scratch` (`KOVO_SCRATCH`). */
  readonly scratchDir: string
  /** Run-shared host-written plane mounted read-only at `/kovo-shared` (`KOVO_SHARED`). */
  readonly sharedDir: string
}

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

export function createWorkerShellPool(options: WorkerShellPoolOptions): WorkerShellPool {
  const capacity = Math.max(1, Math.floor(options.capacity))
  const idle: WorkerShellSession[] = []
  const waiters: Array<(session: WorkerShellSession | null) => void> = []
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
        ...(mounts ? { scratchDir: mounts.scratchDir, sharedDir: mounts.sharedDir } : {}),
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
  const sharedLease = (session: WorkerShellSession): WorkerShellLease => {
    let released = false
    return {
      session,
      async release(broken = false) {
        if (released) return
        released = true
        if (broken || closed) {
          live -= 1
          await dispose(session)
          waiters.shift()?.(null)
          return
        }
        const next = waiters.shift()
        if (next) next(session)
        else idle.push(session)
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
  const waitForSession = (signal: AbortSignal): Promise<WorkerShellSession | null> =>
    new Promise((resolve, reject) => {
      const onAbort = () => {
        const i = waiters.indexOf(wake)
        if (i >= 0) waiters.splice(i, 1)
        reject(new Error('Worker shell acquire aborted.'))
      }
      const wake = (session: WorkerShellSession | null) => {
        signal.removeEventListener('abort', onAbort)
        resolve(session)
      }
      signal.addEventListener('abort', onAbort, { once: true })
      waiters.push(wake)
    })

  const pool: WorkerShellPool = {
    async acquire(signal, mounts) {
      if (closed) throw new Error('Worker shell pool is closed.')
      // A pre-aborted signal never fires 'abort' again: refuse up front instead of parking a waiter forever.
      if (signal.aborted) throw new Error('Worker shell acquire aborted.')
      if (mounts) {
        const session = await open(AbortSignal.any([signal, closing.signal]), mounts)
        if (!closed) return dedicatedLease(session)
        await dispose(session)
        throw new Error('Worker shell pool is closed.')
      }
      const warm = idle.pop()
      if (warm) return sharedLease(warm)
      if (live < capacity) {
        live += 1
        try {
          return sharedLease(await open(signal))
        } catch (error) {
          live -= 1
          throw error
        }
      }
      const handed = await waitForSession(signal)
      return handed ? sharedLease(handed) : pool.acquire(signal)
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
      for (const wake of waiters.splice(0)) wake(null)
      const sessions = idle.splice(0)
      live -= sessions.length
      await Promise.allSettled([...sessions.map(dispose), ...[...dedicated].map(l => l.release())])
    },
  }
  return pool
}
