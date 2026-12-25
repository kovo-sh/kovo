/**
 * Worker sessions (Council 15 split of `worker-backend.ts`): long-lived cold-created `--session`
 * containers driven over a bounded NDJSON stdio channel (`shell_exec` only).
 */
import type { ChildProcess } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { readMountedIpcRef } from './worker-ipc.ts'
import {
  decodeSessionReplyLine,
  decodeSpilledReply,
  type SessionReply,
} from './sandbox-reply-codecs.ts'
import type { WorkerSession, WorkerSessionOptions } from './worker-backend.ts'
import {
  allocateSessionIpcDir,
  disposePtcHostDir,
  formatWorkerFailure,
} from './worker-backend-docker.ts'
import { SessionExecFaultError, WorkerBackendCore } from './worker-backend-exec.ts'
import {
  classifyWorkerCreateFailure,
  WORKER_CREATE_PROBE_TIMEOUT_MS,
} from './worker-sandbox-startup-error.ts'
import {
  SHELL_EXEC_BUDGETS,
  SHELL_EXEC_RPC_GRACE_MS,
} from '../../core/budgets/run-safety-budgets-shell.ts'
import {
  BoundedDockerStderr,
  BoundedLineDecoder,
  shellExecRequestSchema,
  shellExecResultSchema,
  type WorkerHost,
} from './worker-backend-types.ts'

/** Interactive session layer over the container core; `LinuxWorkerBackend` adds the host reaping policy. */
export abstract class WorkerSessionBackend extends WorkerBackendCore {
  private firstOpenSweep: Promise<void> | undefined

  async openSession(
    assignmentId: string,
    signal: AbortSignal,
    options?: WorkerSessionOptions,
  ): Promise<WorkerSession> {
    signal.throwIfAborted()
    await this.host.ensureWorkerImageAvailable(this.image, this.docker, signal)
    signal.throwIfAborted()
    // One background sweep per backend covers standalone CLI runs (no 30s scheduler) without delaying the open.
    this.firstOpenSweep ??= this.reclaimInactive().catch((error: unknown) => {
      console.warn('[worker-docker] first-open sweep failed:', error)
    })
    const name = 'kovo-' + randomUUID()
    this.sessionCreates += 1
    this.activeContainers.add(name)
    this.host.trackLiveContainer(name)
    let repoAcquisition: { mountDir: string; release: () => void } | null = null
    let ipcDir: string | undefined
    const releaseHostDirs = () => {
      const current = repoAcquisition
      repoAcquisition = null
      current?.release()
      disposePtcHostDir(this.host, ipcDir)
      ipcDir = undefined
    }
    const discard = async () => {
      await this.removeContainer(name)
      releaseHostDirs()
      this.activeContainers.delete(name)
      this.host.liveContainers.delete(name)
    }
    try {
      repoAcquisition = this.acquireReposForCall(options, `sess-${randomUUID()}`)
      const effectiveOptions = repoAcquisition
        ? { ...options, reposDir: repoAcquisition.mountDir }
        : options
      ipcDir = allocateSessionIpcDir(this.host, 'sess-ipc')
      await this.docker(
        this.containerCreateArgs(name, assignmentId, ['--session'], effectiveOptions, ipcDir),
        AbortSignal.any([signal, AbortSignal.timeout(15_000)]),
      )
    } catch (error) {
      await discard()
      throw await classifyWorkerCreateFailure(
        error,
        this.image,
        this.docker,
        signal,
        WORKER_CREATE_PROBE_TIMEOUT_MS,
      )
    }
    let cli: ChildProcess
    try {
      cli = this.spawnSession(name)
    } catch (error) {
      await discard()
      throw error
    }
    return new WorkerSessionChannel({
      cli,
      name,
      signal,
      ipcDir: () => ipcDir,
      releaseHostDirs,
      host: this.host,
      activeContainers: this.activeContainers,
      removeContainer: containerName => this.removeContainer(containerName),
    }).session()
  }
}

type SessionWaiter = {
  resolve: (value: Record<string, unknown>) => void
  reject: (err: Error) => void
}
/** A created session container plus its teardown hooks. */
interface SessionChannelInput {
  cli: ChildProcess
  name: string
  signal: AbortSignal
  /** Read lazily: the host `/kovo-ipc` dir is cleared once the session releases its host dirs. */
  ipcDir(): string | undefined
  releaseHostDirs(): void
  host: WorkerHost
  activeContainers: Set<string>
  removeContainer(name: string): Promise<void>
}

/**
 * NDJSON request/response channel over an attached session container's stdio: serialized requests with
 * per-op timeouts, bounded stdout decoding, `/kovo-ipc` spill hydration, and idempotent teardown that
 * removes the container.
 */
class WorkerSessionChannel {
  private readonly s: SessionChannelInput
  private readonly sessionStderr = new BoundedDockerStderr()
  private readonly pending = new Map<string, SessionWaiter>()
  private closed = false
  private closing: Promise<void> | undefined
  private readonly decoder = new BoundedLineDecoder()
  private chain: Promise<unknown> = Promise.resolve()
  private readonly onAbort = () => {
    void this.close()
  }

  constructor(input: SessionChannelInput) {
    this.s = input
    const { cli, signal } = input
    cli.stderr?.on('data', (chunk: Buffer) => this.sessionStderr.push(chunk))
    cli.stdin?.on('error', () => {
      /* Ignore EPIPE or write-after-end during shutdown. */
    })
    cli.stdout?.on('data', (chunk: Buffer) => {
      let lines: string[]
      try {
        lines = this.decoder.push(chunk)
      } catch (err) {
        // Flood / oversized line: terminate the session rather than buffering unbounded output.
        this.failAll(err instanceof Error ? err : new Error(String(err)))
        void this.close()
        return
      }
      for (const line of lines) this.handleLine(line)
    })
    cli.once('close', code => {
      const prefix = 'Isolated worker session exited unexpectedly'
      this.onChildGone(new Error(formatWorkerFailure(prefix, this.sessionStderr, code)))
    })
    cli.once('error', error => this.onChildGone(error))
    signal.addEventListener('abort', this.onAbort, { once: true })
    if (signal.aborted) void this.close()
  }

  /** Child exit/error: settle every waiter, then remove the container and release its host dirs. */
  private onChildGone(err: Error): void {
    const { name, activeContainers, host } = this.s
    this.closed = true
    this.failAll(err)
    activeContainers.delete(name)
    host.liveContainers.delete(name)
    void this.s.removeContainer(name).finally(() => this.s.releaseHostDirs())
  }

  private failAll(err: Error): void {
    for (const [, waiter] of this.pending) waiter.reject(err)
    this.pending.clear()
  }

  private settleLine(reply: SessionReply, waiter: SessionWaiter): void {
    switch (reply.kind) {
      case 'result':
        this.pending.delete(reply.id)
        waiter.resolve(reply.payload)
        return
      case 'failure':
        this.pending.delete(reply.id)
        waiter.reject(new Error(reply.error))
        return
      case 'spill':
        this.settleSpill(reply, waiter)
        return
      default: {
        const unreachable: never = reply
        throw new Error(`unhandled session reply ${JSON.stringify(unreachable)}`)
      }
    }
  }

  /** Oversized body: read the /kovo-ipc spill from the host mount, validate size + sha256, then settle. */
  private settleSpill(
    reply: Extract<SessionReply, { kind: 'spill' }>,
    waiter: SessionWaiter,
  ): void {
    const ipcDir = this.s.ipcDir()
    void Promise.resolve()
      .then(() => readMountedIpcRef(ipcDir, reply.resultRef))
      .then(
        hydrated => {
          this.pending.delete(reply.id)
          const spilled = decodeSpilledReply(hydrated, reply.id)
          if (spilled.kind === 'result') return waiter.resolve(spilled.payload)
          if (spilled.kind === 'failure') return waiter.reject(new Error(spilled.error))
          // Audit 16 D1: a spill naming another request, or with no explicit `ok`, is a forged reply: end the session.
          const forged = `Worker result spill rejected (${spilled.reason}).`
          waiter.reject(new Error(forged))
          this.rejectFrame(forged)
        },
        error => {
          this.pending.delete(reply.id)
          waiter.reject(error instanceof Error ? error : new Error(String(error)))
          // A broken pointer indicates a tampered/truncated worker response: end the session.
          this.failAll(new Error('Worker result pointer could not be verified.'))
          void this.close()
        },
      )
  }

  private handleLine(line: string): void {
    const decoded = decodeSessionReplyLine(line)
    switch (decoded.kind) {
      case 'blank':
        return
      case 'malformed':
        // Audit 16 D2: a malformed frame ends the session at once (never skipped until the op timeout).
        return this.rejectFrame(`Worker session frame rejected (${decoded.reason}).`)
      case 'reply': {
        // A reply for no pending request (its waiter timed out) settles nothing.
        const waiter = this.pending.get(decoded.reply.id)
        if (waiter !== undefined) this.settleLine(decoded.reply, waiter)
        return
      }
      default: {
        const unreachable: never = decoded
        throw new Error(`unhandled session line ${JSON.stringify(unreachable)}`)
      }
    }
  }

  /** A tampered / malformed worker frame: fail every waiter and end the session. */
  private rejectFrame(message: string): void {
    this.failAll(new Error(message))
    void this.close()
  }

  close(): Promise<void> {
    if (this.closing) return this.closing
    this.closing = this.closeOnce()
    return this.closing
  }

  /** Best-effort in-band shutdown + kill of the attached child; fails every still-pending waiter. */
  private terminateChild(): void {
    const { cli } = this.s
    try {
      if (cli.stdin && !cli.stdin.writableEnded && !cli.stdin.destroyed)
        cli.stdin.end(JSON.stringify({ id: 'shutdown', op: 'shutdown' }) + '\n')
    } catch {
      /* ignore */
    }
    try {
      cli.kill()
    } catch {
      /* ignore */
    }
    this.failAll(new Error('Isolated worker session closed.'))
    cli.stdout?.removeAllListeners('data')
  }

  private async closeOnce(): Promise<void> {
    const { name, activeContainers, host } = this.s
    this.closed = true
    this.terminateChild()
    await this.s.removeContainer(name)
    this.s.releaseHostDirs()
    activeContainers.delete(name)
    host.liveContainers.delete(name)
  }

  private request(
    payload: Record<string, unknown>,
    opSignal: AbortSignal,
    timeoutMs = 70_000,
  ): Promise<Record<string, unknown>> {
    const cli = this.s.cli
    const run = () =>
      new Promise<Record<string, unknown>>((resolve, reject) => {
        if (this.closed || !cli.stdin || cli.stdin.writableEnded || cli.stdin.destroyed) {
          return reject(new Error('Worker session is closed.'))
        }
        if (opSignal.aborted)
          return reject(opSignal.reason instanceof Error ? opSignal.reason : new Error('Aborted'))
        const id = randomUUID()
        const timer = setTimeout(() => {
          this.pending.delete(id)
          opSignal.removeEventListener('abort', abortHandler)
          void this.close()
          reject(new SessionExecFaultError({ kind: 'rpc_timeout', timeoutMs }))
        }, timeoutMs)
        const abortHandler = () => {
          clearTimeout(timer)
          this.pending.delete(id)
          void this.close()
          reject(opSignal.reason instanceof Error ? opSignal.reason : new Error('Aborted'))
        }
        opSignal.addEventListener('abort', abortHandler, { once: true })
        this.pending.set(id, {
          resolve: value => {
            clearTimeout(timer)
            opSignal.removeEventListener('abort', abortHandler)
            resolve(value)
          },
          reject: err => {
            clearTimeout(timer)
            opSignal.removeEventListener('abort', abortHandler)
            reject(err)
          },
        })
        cli.stdin.write(JSON.stringify({ ...payload, id }) + '\n')
      })
    const next = this.chain.then(run, run)
    this.chain = next.catch(() => undefined)
    return next
  }

  /** The public `WorkerSession` surface over this channel. */
  session(): WorkerSession {
    const { signal } = this.s
    const onAbort = this.onAbort
    const close = () => this.close()
    const request = (payload: Record<string, unknown>, opSignal: AbortSignal, timeoutMs?: number) =>
      this.request(payload, opSignal, timeoutMs)
    return {
      async shellExec(rawReq, opSignal) {
        // Resolve the registered defaults host-side so the worker never runs on its own mirror defaults.
        const parsed = shellExecRequestSchema.parse(rawReq)
        const timeoutMs = parsed.timeoutMs ?? SHELL_EXEC_BUDGETS.defaultTimeoutMs
        const maxInlineBytes = parsed.maxInlineBytes ?? SHELL_EXEC_BUDGETS.defaultInlineBytes
        const res = await request(
          { op: 'shell_exec', ...parsed, timeoutMs, maxInlineBytes },
          opSignal,
          timeoutMs + (parsed.hostWait?.maxMs ?? 0) + SHELL_EXEC_RPC_GRACE_MS,
        )
        return shellExecResultSchema.parse(res.result)
      },
      // `RunScope.use` / `await using` reaping: `[Symbol.asyncDispose]` is the same idempotent teardown as
      // `close()` (the inner `close` is memoized), so a leased session is reaped LIFO with the rest of the run.
      async close() {
        signal.removeEventListener('abort', onAbort)
        await close()
      },
      async [Symbol.asyncDispose]() {
        signal.removeEventListener('abort', onAbort)
        await close()
      },
    }
  }
}
