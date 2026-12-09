import { join } from 'node:path'
import { resolveAppAsset } from '../runtime/app-paths.ts'
import type { WorkerSessionOptions } from '../runtime/sandbox/worker-backend.ts'
import { runCandidateLocally } from '../verify/script/verify-runner.ts'
import {
  VERIFY_RPC_CONTEXT_NAME,
  VERIFY_RPC_SOCKET_NAME,
  VERIFY_RPC_TOKEN_NAME,
} from '../core/ports/runtime-and-boundary.ts'
import type { ExploreRpcServer } from '../verify/rpc/explore-rpc.ts'
const DEFAULT_TIMEOUT_MS = 30_000

export interface SandboxReplExecRequest {
  readonly runtime: 'ts'
  readonly code: string
  readonly nonce: string
  readonly timeoutMs?: number
}

export interface SandboxReplExecResult {
  readonly exitCode: number
  readonly result: unknown
  readonly stdout: string
  readonly stderr: string
  readonly durationMs: number
  readonly timedOut: boolean
}

/** Structural subset of `WorkerSession` the REPL needs. */
export interface SandboxReplSessionPort {
  verifyScript?(req: SandboxReplExecRequest, signal: AbortSignal): Promise<SandboxReplExecResult>
  close(): Promise<void>
}

/** Structural subset of `WorkerBackend` (`rpcMountDir` is mounted read-only at `/kovo-rpc`). */
export interface SandboxReplBackendPort {
  openSession(
    assignmentId: string,
    signal: AbortSignal,
    options: WorkerSessionOptions & { rpcMountDir: string },
  ): Promise<SandboxReplSessionPort>
}

export interface SandboxReplPoolOptions {
  readonly backend: SandboxReplBackendPort
  /** Host-owned factory: one `ExploreRpcServer` (broker + grant + personas) per pooled session. */
  readonly createServer: (slot: number) => ExploreRpcServer
  readonly assignmentId: string
  readonly runId: string
  readonly reposDir?: string
  /** Warm sessions (one container each); the caller derives it from the run's worker-slot budget. */
  readonly capacity?: number
}

/**
 * Private mounts of a dedicated (sticky) lease, DooD-translated and permission-checked by the worker backend
 * (`resolveScratchMountArgs`). The caller provisions `scratchDir` (`prepareStickyScratchDir`) and owns its cleanup.
 */
export interface SandboxReplMounts {
  /** Mounted read/write at `/kovo-scratch` (`KOVO_SCRATCH`). */
  readonly scratchDir?: string
  /** Run-shared host-written plane mounted read-only at `/kovo-shared` (`KOVO_SHARED`). */
  readonly sharedDir?: string
}

type PoolEntry = Pick<SandboxReplLease, 'server' | 'session'>

export interface SandboxReplLease {
  readonly server: ExploreRpcServer
  readonly session: SandboxReplSessionPort
  release(broken?: boolean): Promise<void>
}

export interface SandboxReplPool {
  readonly options: SandboxReplPoolOptions
  /**
   * Without `mounts`: a warm shared session (capacity-bounded, returned to the pool on release). With `mounts`: a
   * dedicated sticky session (its own container) held for a worker lane's lifetime and disposed on release. Dedicated
   * leases sit outside `capacity` — the caller's registered lane width bounds them — so lanes parked on the coverage
   * barrier never starve a sibling of its workspace.
   */
  acquire(signal: AbortSignal, mounts?: SandboxReplMounts): Promise<SandboxReplLease>
  stats(): { live: number; idle: number; waiting: number; created: number; dedicated: number }
  close(): Promise<void>
}

export function createSandboxReplPool(options: SandboxReplPoolOptions): SandboxReplPool {
  const capacity = Math.max(1, Math.floor(options.capacity ?? 1)) // caller sizes from run budgets
  const idle: PoolEntry[] = []
  const waiters: Array<(entry: PoolEntry | null) => void> = []
  const dedicated = new Set<SandboxReplLease>()
  const closing = new AbortController()
  let live = 0
  let created = 0
  let closed = false

  const dispose = async (entry: PoolEntry): Promise<void> => {
    await Promise.allSettled([entry.session.close(), entry.server.close()])
  }
  const open = async (signal: AbortSignal, mounts?: SandboxReplMounts): Promise<PoolEntry> => {
    const slot = created++
    const server = options.createServer(slot)
    let session: SandboxReplSessionPort | undefined
    try {
      // REPL-1: start() inside the try so a listen/chmod failure still removes hostDir (token + context.json).
      await server.start()
      const { reposDir, runId } = options
      const mount: WorkerSessionOptions & { rpcMountDir: string } = {
        rpcMountDir: server.hostDir,
        runId,
        ...(reposDir ? { reposDir } : {}),
        ...(mounts?.scratchDir !== undefined ? { scratchDir: mounts.scratchDir } : {}),
        ...(mounts?.sharedDir !== undefined ? { sharedDir: mounts.sharedDir } : {}),
      }
      session = await options.backend.openSession(
        `${options.assignmentId}-repl-${slot}`,
        signal,
        mount,
      )
      if (typeof session.verifyScript !== 'function') {
        throw new Error('Sandbox REPL backend session cannot run scripts.')
      }
      signal.throwIfAborted()
      return { server, session }
    } catch (error) {
      await Promise.allSettled([session?.close(), server.close()])
      throw error
    }
  }
  const lease = (entry: PoolEntry): SandboxReplLease => {
    let released = false
    return {
      server: entry.server,
      session: entry.session,
      async release(broken = false) {
        if (released) return
        released = true
        if (broken || closed) {
          live -= 1
          await dispose(entry)
          waiters.shift()?.(null)
          return
        }
        const next = waiters.shift()
        if (next) next(entry)
        else idle.push(entry)
      },
    }
  }
  const dedicatedLease = (entry: PoolEntry): SandboxReplLease => {
    let releasing: Promise<void> | undefined
    const value: SandboxReplLease = {
      server: entry.server,
      session: entry.session,
      release() {
        releasing ??= dispose(entry).finally(() => dedicated.delete(value))
        return releasing
      },
    }
    dedicated.add(value)
    return value
  }

  return {
    options,
    async acquire(signal, mounts) {
      if (closed) throw new Error('Sandbox REPL pool is closed.')
      // BH7: a pre-aborted signal never fires 'abort' again — refuse up front instead of parking a waiter forever.
      if (signal.aborted) throw new Error('Sandbox REPL acquire aborted.')
      if (mounts) {
        const entry = await open(AbortSignal.any([signal, closing.signal]), mounts)
        if (!closed) return dedicatedLease(entry)
        await dispose(entry)
        throw new Error('Sandbox REPL pool is closed.')
      }
      const warm = idle.pop()
      if (warm) return lease(warm)
      if (live < capacity) {
        live += 1
        try {
          return lease(await open(signal))
        } catch (error) {
          live -= 1
          throw error
        }
      }
      const handed = await new Promise<PoolEntry | null>((resolveWaiter, reject) => {
        const onAbort = () => {
          const i = waiters.indexOf(wake)
          if (i >= 0) waiters.splice(i, 1)
          reject(new Error('Sandbox REPL acquire aborted.'))
        }
        const wake = (entry: PoolEntry | null) => {
          signal.removeEventListener('abort', onAbort)
          resolveWaiter(entry)
        }
        signal.addEventListener('abort', onAbort, { once: true })
        waiters.push(wake)
      })
      return handed ? lease(handed) : this.acquire(signal)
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
      closing.abort(new Error('Sandbox REPL pool is closed.'))
      for (const wake of waiters.splice(0)) wake(null)
      const entries = idle.splice(0)
      live -= entries.length
      await Promise.allSettled([...entries.map(dispose), ...[...dedicated].map(l => l.release())])
    },
  }
}

/** Hermetic host-process adapter (unit tests / local-lab only): runs the script with host `node`. */
export function createLocalLoopbackReplBackend(sdkDir?: string): SandboxReplBackendPort {
  const dir = sdkDir ?? resolveAppAsset('worker/kovo_verify', import.meta.url)
  return {
    async openSession(assignmentId, _signal, { rpcMountDir, scratchDir, sharedDir }) {
      if (scratchDir !== undefined || sharedDir !== undefined) {
        throw new Error(
          'Private /kovo-scratch and /kovo-shared mounts require the Docker worker backend.',
        )
      }
      return {
        async verifyScript(req, signal) {
          const exec = await runCandidateLocally(
            { name: `${assignmentId}.ts`, runtime: 'ts', code: req.code },
            {
              socketPath: join(rpcMountDir, VERIFY_RPC_SOCKET_NAME),
              tokenPath: join(rpcMountDir, VERIFY_RPC_TOKEN_NAME),
              contextPath: join(rpcMountDir, VERIFY_RPC_CONTEXT_NAME),
              nonce: req.nonce,
              sdkDir: dir,
              timeoutMs: req.timeoutMs ?? DEFAULT_TIMEOUT_MS,
              signal,
            },
          )
          return { ...exec, timedOut: exec.timedOut === true }
        },
        close: async () => undefined,
      }
    },
  }
}
