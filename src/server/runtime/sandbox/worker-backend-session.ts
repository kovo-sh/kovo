/**
 * Worker sessions (Council 15 split of `worker-backend.ts`): long-lived `--session` containers acquired from the
 * run's warm pool or a cold create, driven over a bounded NDJSON stdio channel (`shell_exec` only).
 */
import type { ChildProcess } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { readArchivedIpcRef, readMountedIpcRef } from './worker-ipc.ts'
import type { WorkerSession } from './worker-backend.ts'
import { allocatePtcHostDir } from './mount-manifest.ts'
import {
  allocateSessionIpcDir,
  disposePtcHostDir,
  formatWorkerFailure,
} from './worker-backend-docker.ts'
import { WorkerBackendCore } from './worker-backend-exec.ts'
import {
  classifyWorkerCreateFailure,
  WORKER_CREATE_PROBE_TIMEOUT_MS,
} from './worker-sandbox-startup-error.ts'
import {
  SHELL_EXEC_BUDGETS,
  SHELL_EXEC_RPC_GRACE_MS,
} from '../../core/budgets/run-safety-budgets-shell.ts'
import type { WarmWorkerPoolCore } from './worker-backend-helpers.ts'
import {
  BoundedLineDecoder,
  maxDockerStderrBytes,
  normalizeReposDirKey,
  shellExecRequestSchema,
  shellExecResultSchema,
  type DockerRunner,
  type RunRepoSnapshotLease,
  type WarmPoolSlot,
  type WorkerHost,
  type WorkerSessionOptions,
} from './worker-backend-types.ts'

/**
 * Warm-recycle scratch contract: the bridge wipes every `/tmp` entry in-band on `shutdown{resetScratch}`
 * (never `/repos`, `/kovo-rpc` or `/kovo-ipc`) and `container stop` discards the tmpfs. It is never run
 * via `docker exec` (`EXEC: "0"` socket proxies answer 403). Bound on the in-band reply; a bridge that stays
 * silent past the bound fails closed (the container is discarded, never reused with unverified scratch).
 */
const IN_BAND_RESET_TIMEOUT_MS = 1_500

/**
 * Warm-recycle scratch reset over the already-attached NDJSON stdio. Resolves `false` (container is
 * discarded) when the bridge reports failure, exits without replying, or times out without replying.
 */
export function requestInBandScratchReset(
  cli: ChildProcess,
  pending: Map<
    string,
    { resolve: (value: Record<string, unknown>) => void; reject: (err: Error) => void }
  >,
): Promise<boolean> {
  return new Promise<boolean>(resolve => {
    const id = `shutdown-${randomUUID()}`
    const settle = (ok: boolean) => {
      clearTimeout(timer)
      pending.delete(id)
      resolve(ok)
    }
    const timer = setTimeout(() => settle(false), IN_BAND_RESET_TIMEOUT_MS)
    pending.set(id, { resolve: () => settle(true), reject: () => settle(false) })
    try {
      if (!cli.stdin || cli.stdin.writableEnded || cli.stdin.destroyed) return settle(false)
      cli.stdin.write(JSON.stringify({ id, op: 'shutdown', resetScratch: true }) + '\n')
    } catch {
      settle(false)
    }
  })
}

/** Interactive session layer over the container core; `LinuxWorkerBackend` adds the host reaping policy. */
export abstract class WorkerSessionBackend extends WorkerBackendCore {
  async openSession(
    assignmentId: string,
    signal: AbortSignal,
    options?: WorkerSessionOptions,
  ): Promise<WorkerSession> {
    signal.throwIfAborted()
    await this.host.ensureWorkerImageAvailable(this.image, this.docker, signal)
    await this.reclaimInactive()
    signal.throwIfAborted()
    const releaseVerify = options?.rpcMountDir
      ? await this.verifySemaphore.acquire(signal)
      : undefined
    // Warm work-pool lookup: strictly scoped to caller's explicit `warmPoolPolicy` or `runId`
    // (never mutable backend-global state) so concurrent runs never take custody of each other's containers.
    const requestedPolicy = options?.warmPoolPolicy?.trim()
    const effectiveRunKey = this.resolveRunKeyForOptions(options)
    let candidateSlot: WarmPoolSlot | undefined
    if (requestedPolicy) {
      const exactSlot = this.warmPools.get(requestedPolicy)
      if (
        exactSlot &&
        !exactSlot.retired &&
        Boolean(effectiveRunKey) &&
        exactSlot.runKey === effectiveRunKey
      ) {
        candidateSlot = exactSlot
      }
    } else if (effectiveRunKey) {
      const defaultPolicy = this.defaultWarmPolicy()
      for (const slot of this.warmPools.values()) {
        if (!slot.retired && slot.runKey === effectiveRunKey && slot.policy !== defaultPolicy) {
          candidateSlot = slot
          break
        }
      }
    }
    const activeSlot =
      candidateSlot &&
      !candidateSlot.retired &&
      Boolean(effectiveRunKey) &&
      candidateSlot.runKey === effectiveRunKey
        ? candidateSlot
        : undefined
    let heldSlot: WarmPoolSlot | undefined
    let releasedSlot = false
    const releaseSlot = () => {
      if (releasedSlot) return
      releasedSlot = true
      const slot = heldSlot
      heldSlot = undefined
      if (slot) this.releaseWarmSlot(slot)
    }
    if (activeSlot) {
      this.touchWarmSlot(activeSlot)
      this.acquireWarmSlot(activeSlot)
      heldSlot = activeSlot
    }
    const activePool = activeSlot?.pool
    const warmRepos = activeSlot?.preparedRepos
    const matchesWarmRepos = Boolean(
      activeSlot &&
      activePool &&
      !options?.rpcMountDir &&
      warmRepos &&
      effectiveRunKey &&
      activeSlot.runKey === effectiveRunKey &&
      warmRepos.runKey === effectiveRunKey &&
      options?.reposDir &&
      normalizeReposDirKey(options.reposDir) === warmRepos.sourceDir,
    )
    let heldWarmRepos: RunRepoSnapshotLease | undefined
    let releasedWarmRepos = false
    const releaseWarmRepos = () => {
      if (releasedWarmRepos) return
      releasedWarmRepos = true
      const lease = heldWarmRepos
      heldWarmRepos = undefined
      this.releaseRunRepoSnapshotLease(lease)
    }
    const takeOptions =
      matchesWarmRepos && warmRepos
        ? { ...options, reposDir: warmRepos.prepared.mountDir }
        : options
    if (matchesWarmRepos && warmRepos) {
      warmRepos.activeLeases += 1
      heldWarmRepos = warmRepos
    }
    let warm: string | null = null
    try {
      warm = activePool && !options?.rpcMountDir ? await activePool.take(signal, takeOptions) : null
    } catch (error) {
      releaseWarmRepos()
      releaseSlot()
      throw error
    }
    if (warm === null) {
      releaseWarmRepos()
      releaseSlot()
    }
    let pooled = warm !== null
    let name = warm ?? 'kovo-' + randomUUID()
    this.sessionsServed += 1
    if (pooled && activePool) this.pooled.set(name, activePool)
    else this.coldSessionCreates += 1
    this.activeContainers.add(name)
    this.host.trackLiveContainer(name)
    let repoAcquisition: { mountDir: string; release: () => void } | null = null
    let coldPtcHostDir: string | undefined
    let coldIpcDir: string | undefined
    let sessionPtcHostDir: string | undefined = pooled ? activePool?.ptcHostDirFor(name) : undefined
    const cleanupRepos = () => {
      const current = repoAcquisition
      repoAcquisition = null
      current?.release()
      disposePtcHostDir(this.host, coldPtcHostDir)
      disposePtcHostDir(this.host, coldIpcDir)
      coldPtcHostDir = undefined
      coldIpcDir = undefined
    }
    const createColdSessionContainer = async (targetName: string) => {
      repoAcquisition = this.acquireReposForCall(options, `sess-${randomUUID()}`)
      const effectiveOptions = repoAcquisition
        ? { ...options, reposDir: repoAcquisition.mountDir }
        : options
      coldPtcHostDir = !options?.rpcMountDir
        ? allocatePtcHostDir(this.host, `ptc-${randomUUID()}`)
        : undefined
      sessionPtcHostDir = coldPtcHostDir
      coldIpcDir = allocateSessionIpcDir(this.host, 'sess-ipc')
      await this.docker(
        this.containerCreateArgs(
          targetName,
          assignmentId,
          ['--session'],
          effectiveOptions,
          coldIpcDir,
          coldPtcHostDir,
        ),
        AbortSignal.any([signal, AbortSignal.timeout(15_000)]),
      )
    }
    if (!pooled) {
      try {
        await createColdSessionContainer(name)
      } catch (error) {
        await this.removeContainer(name)
        cleanupRepos()
        releaseWarmRepos()
        releaseSlot()
        releaseVerify?.()
        this.activeContainers.delete(name)
        this.host.liveContainers.delete(name)
        throw await classifyWorkerCreateFailure(
          error,
          this.image,
          this.docker,
          signal,
          WORKER_CREATE_PROBE_TIMEOUT_MS,
        )
      }
    }

    let cli: ChildProcess
    try {
      cli = this.spawnSession(name)
    } catch (error) {
      await this.removeContainer(name)
      cleanupRepos()
      releaseWarmRepos()
      releaseSlot()
      this.activeContainers.delete(name)
      this.host.liveContainers.delete(name)
      if (!pooled) {
        releaseVerify?.()
        throw error
      }
      pooled = false
      name = 'kovo-' + randomUUID()
      this.coldSessionCreates += 1
      this.activeContainers.add(name)
      this.host.trackLiveContainer(name)
      try {
        await createColdSessionContainer(name)
        cli = this.spawnSession(name)
      } catch (coldError) {
        await this.removeContainer(name)
        cleanupRepos()
        releaseVerify?.()
        this.activeContainers.delete(name)
        this.host.liveContainers.delete(name)
        throw coldError
      }
    }
    return new WorkerSessionChannel({
      cli,
      name,
      pooled,
      activePool,
      activeSlot,
      signal,
      coldIpcDir: () => coldIpcDir,
      ptcHostDir: () => sessionPtcHostDir,
      cleanupRepos,
      releaseWarmRepos,
      releaseSlot,
      releaseVerify,
      host: this.host,
      docker: this.docker,
      activeContainers: this.activeContainers,
      pooledContainers: this.pooled,
      removeContainer: containerName => this.removeContainer(containerName),
      isCurrentSlot: slot => this.warmPools.get(slot.policy) === slot,
    }).session()
  }
}

type SessionWaiter = {
  resolve: (value: Record<string, unknown>) => void
  reject: (err: Error) => void
}
const SESSION_OP_FAILED = 'Worker session operation failed.'

/** One decoded NDJSON reply line from the session container, keyed by the request id it settles. */
type SessionReply =
  | { readonly kind: 'result'; readonly id: string; readonly payload: Record<string, unknown> }
  /** Oversized body spilled to `/kovo-ipc`; the pointer is schema-validated by the IPC reader. */
  | { readonly kind: 'spill'; readonly id: string; readonly resultRef: unknown }
  | { readonly kind: 'failure'; readonly id: string; readonly error: string }

/**
 * Decode one parsed reply line (untrusted container output). `null` = not addressable (non-object or no request id), so
 * it settles no waiter. A spill pointer wins over inline fields; anything but `ok: true` is a failure.
 */
function decodeSessionReply(raw: unknown): SessionReply | null {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return null
  const msg = raw as Record<string, unknown>
  const id = msg.id
  if (typeof id !== 'string' || id === '') return null
  if (msg.resultRef) return { kind: 'spill', id, resultRef: msg.resultRef }
  if (msg.ok === true) return { kind: 'result', id, payload: msg }
  return {
    kind: 'failure',
    id,
    error: typeof msg.error === 'string' ? msg.error : SESSION_OP_FAILED,
  }
}

/** An acquired session container (warm pooled or cold) plus its teardown hooks. */
interface SessionChannelInput {
  cli: ChildProcess
  name: string
  pooled: boolean
  activePool: WarmWorkerPoolCore | undefined
  activeSlot: WarmPoolSlot | undefined
  signal: AbortSignal
  /** Read lazily: the cold-session dirs are cleared once the session releases its repos/dirs. */
  coldIpcDir(): string | undefined
  ptcHostDir(): string | undefined
  cleanupRepos(): void
  releaseWarmRepos(): void
  releaseSlot(): void
  releaseVerify: (() => void) | undefined
  host: WorkerHost
  docker: DockerRunner
  activeContainers: Set<string>
  pooledContainers: Map<string, WarmWorkerPoolCore>
  removeContainer(name: string): Promise<void>
  /** True while `slot` is still the backend's live slot for its policy (a retired slot never recycles). */
  isCurrentSlot(slot: WarmPoolSlot): boolean
}

/**
 * NDJSON request/response channel over an attached session container's stdio: serialized requests with
 * per-op timeouts, bounded stdout decoding, `/kovo-ipc` spill hydration, and idempotent teardown that either
 * recycles a pooled container (in-band scratch reset + stop) or removes it.
 */
class WorkerSessionChannel {
  private readonly s: SessionChannelInput
  private readonly sessionStderr: Buffer[] = []
  private sessionStderrBytes = 0
  private readonly pending = new Map<string, SessionWaiter>()
  private closed = false
  private closing: Promise<void> | undefined
  private exited = false
  private resolveExit: (() => void) | undefined
  private readonly exitPromise: Promise<void>
  // Set while a pooled container is being handed back: the child `close` handler must not
  // remove a container the pool is about to reuse.
  private preserveOnExit = false
  private readonly decoder = new BoundedLineDecoder()
  private chain: Promise<unknown> = Promise.resolve()
  private readonly onAbort = () => {
    void this.close()
  }

  constructor(input: SessionChannelInput) {
    this.s = input
    const { cli, signal } = input
    cli.stderr?.on('data', (chunk: Buffer) => {
      if (this.sessionStderrBytes >= maxDockerStderrBytes) return
      const remaining = maxDockerStderrBytes - this.sessionStderrBytes
      const slice = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk
      this.sessionStderr.push(slice)
      this.sessionStderrBytes += slice.length
    })
    cli.stdin?.on('error', () => {
      /* Ignore EPIPE or write-after-end during shutdown. */
    })
    this.exitPromise = new Promise<void>(resolve => {
      this.resolveExit = resolve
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
      const stderr = Buffer.concat(this.sessionStderr).toString('utf8')
      const message = formatWorkerFailure(stderr, code).replace(
        /^The isolated worker failed/,
        'Isolated worker session exited unexpectedly',
      )
      this.onChildGone(new Error(message))
      input.activeContainers.delete(input.name)
      if (!this.preserveOnExit) {
        input.host.liveContainers.delete(input.name)
        void input.removeContainer(input.name).finally(() => this.releaseAll())
      }
    })
    cli.once('error', error => {
      this.onChildGone(error)
      this.preserveOnExit = false
      input.activeContainers.delete(input.name)
      input.host.liveContainers.delete(input.name)
      void input.removeContainer(input.name).finally(() => this.releaseAll())
    })
    signal.addEventListener('abort', this.onAbort, { once: true })
    if (signal.aborted) void this.close()
  }

  /** Child exit/error: settle every waiter (the caller then removes the container and releases its leases). */
  private onChildGone(err: Error): void {
    this.closed = true
    this.exited = true
    this.resolveExit?.()
    this.failAll(err)
  }

  private releaseAll(): void {
    this.s.cleanupRepos()
    this.s.releaseWarmRepos()
    this.s.releaseSlot()
    this.s.releaseVerify?.()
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
    const { pooled, activePool, name } = this.s
    const ipcDir = pooled ? activePool?.ipcHostDirFor(name) : this.s.coldIpcDir()
    void (
      ipcDir
        ? Promise.resolve().then(() => readMountedIpcRef(ipcDir, reply.resultRef))
        : readArchivedIpcRef(name, reply.resultRef, AbortSignal.timeout(30_000), this.s.docker)
    ).then(
      hydrated => {
        this.pending.delete(reply.id)
        if (hydrated.ok === false)
          waiter.reject(
            new Error(typeof hydrated.error === 'string' ? hydrated.error : SESSION_OP_FAILED),
          )
        else waiter.resolve({ ...hydrated, id: reply.id, ok: true })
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
    const trimmed = line.trim()
    if (!trimmed) return
    try {
      const reply = decodeSessionReply(JSON.parse(trimmed))
      const waiter = reply ? this.pending.get(reply.id) : undefined
      if (!reply || !waiter) return
      this.settleLine(reply, waiter)
    } catch {
      // Ignore malformed noise
    }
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
    this.closed = true
    const { cli, name, activePool, activeSlot } = this.s
    const reusable =
      this.s.pooled &&
      activePool?.enabled === true &&
      activeSlot !== undefined &&
      !activeSlot.retired &&
      this.s.isCurrentSlot(activeSlot) &&
      this.pending.size === 0 &&
      !this.exited
    let recycled = false
    if (reusable) {
      // 1) In-band `shutdown{resetScratch}` over the attached stdio (zero `docker exec`); 2) stop the
      // container, which also discards the /tmp tmpfs; the pool verifies the state before reuse.
      this.preserveOnExit = true
      const reset = await requestInBandScratchReset(cli, this.pending)
      if (reset) {
        try {
          await this.s.docker(
            ['container', 'stop', '--time', '1', name],
            AbortSignal.timeout(10_000),
          )
        } catch {
          /* fall through: release() verifies the state and removes a live container */
        }
        let timer: NodeJS.Timeout | undefined
        await Promise.race([
          this.exitPromise,
          new Promise<void>(resolve => {
            timer = setTimeout(resolve, 2_000)
            timer.unref?.()
          }),
        ])
        if (timer) clearTimeout(timer)
        recycled = true
      }
    }
    this.terminateChild()
    if (recycled && activePool) {
      const kept = await activePool.release(name)
      if (kept) {
        this.s.pooledContainers.delete(name)
        this.s.activeContainers.delete(name)
        this.s.releaseWarmRepos()
        this.s.releaseSlot()
        // release() re-tracks the container as live: the pool (not this session) owns it now.
        return
      }
    }
    this.preserveOnExit = false
    await this.s.removeContainer(name)
    this.releaseAll()
    this.s.pooledContainers.delete(name)
    this.s.activeContainers.delete(name)
    this.s.host.liveContainers.delete(name)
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
          reject(new Error('Worker session operation timed out.'))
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
    const ptcHostDir = () => this.s.ptcHostDir()
    const surface: WorkerSession = {
      async shellExec(rawReq, opSignal) {
        // Resolve the registered defaults host-side so the worker never runs on its own mirror defaults.
        const parsed = shellExecRequestSchema.parse(rawReq)
        const timeoutMs = parsed.timeoutMs ?? SHELL_EXEC_BUDGETS.defaultTimeoutMs
        const maxInlineBytes = parsed.maxInlineBytes ?? SHELL_EXEC_BUDGETS.defaultInlineBytes
        const res = await request(
          { op: 'shell_exec', ...parsed, timeoutMs, maxInlineBytes },
          opSignal,
          timeoutMs + SHELL_EXEC_RPC_GRACE_MS,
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
    // Live getter: the pooled PTC host dir may be assigned after the surface is handed out.
    Object.defineProperty(surface, 'ptcHostDir', { get: ptcHostDir, enumerable: true })
    return surface
  }
}
