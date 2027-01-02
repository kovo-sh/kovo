/**
 * Worker backend core (Council 15 split of `worker-backend.ts`): per-backend container accounting, per-run
 * immutable `/repos` snapshot leases (bounded LRU of idle snapshots across concurrent runs), and the
 * one-shot `run` container. Host policy (env, reaping, image identity, create args) is
 * injected through `WorkerHost`; `LinuxWorkerBackend` in `worker-backend.ts` composes this core and is the public entry
 * point.
 */
import type { ChildProcess } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { existsSync, realpathSync } from 'node:fs'
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'
import { spawnEngineArgv } from '../lab/container-engine-runner.ts'
import { readMountedIpcRef } from './worker-ipc.ts'
import { removeDeadIpcDirs } from './owned-shm-dir.ts'
import { disposePtcHostDir } from './worker-backend-docker.ts'
import { removeContainerConfirmed, type WorkerRemoval } from './worker-backend-portability.ts'
import { SLOW_WORKER_START, WorkerCreate } from './worker-create-wait.ts'
import { typedErrorLinkOf } from './worker-sandbox-startup-error.ts'
import {
  jobSchema,
  normalizeReposDirKey,
  resultSchema,
  type DockerRunner,
  type ReposAcquisition,
  type RunRepoSnapshotLease,
  type WorkerHost,
  type WorkerJob,
  type WorkerResult,
  type WorkerSessionOptions,
} from './worker-backend-types.ts'

// kovo-cap: physical:RUN_SNAPSHOT_DISK_GUARD — idle per-run `/repos` snapshots retained per backend (staged disk).
const MAX_RETAINED_RUN_SNAPSHOTS = 16

export interface LinuxWorkerBackendInput {
  image?: string
  imageId?: string | null
  sourceHash?: string | null
  workspace?: { id: string; directory: string }
  runId?: string
  dockerRunner?: DockerRunner
  sessionSpawner?: (name: string) => ChildProcess
  staleCreatedMs?: number
  foreignOwnerTtlMs?: number
  ownerPidNs?: string | null
  cell?: string
  isPidAlive?: (pid: number) => boolean
  readPidStartTime?: (pid: number) => string | null
}

/**
 * A session fault after which the command must not run again. `rpc_timeout`: the worker took the command and never
 * answered, not even with its own in-band timeout (exit 124), so the command may have run, or still be running.
 */
export type SessionExecFault = { readonly kind: 'rpc_timeout'; readonly timeoutMs: number }

export class SessionExecFaultError extends Error {
  static {
    brandAcrossModuleCopies(this, 'SessionExecFaultError')
  }

  readonly fault: SessionExecFault
  constructor(fault: SessionExecFault) {
    super(`Worker session operation timed out after ${fault.timeoutMs}ms.`)
    this.name = 'SessionExecFaultError'
    this.fault = fault
  }
}

/** The no-replay session fault inside `err` (itself, an `AggregateError` member, or a `cause` link), else null. */
export function sessionExecFaultOf(err: unknown): SessionExecFault | null {
  const found = typedErrorLinkOf(
    err,
    (e): e is SessionExecFaultError => e instanceof SessionExecFaultError,
  )
  return found?.fault ?? null
}

/**
 * Default attach session: `container start --attach --interactive <name>` admitted by SANDBOX-RULE under the `worker`
 * role (validated worker endpoint, restricted CLI env) and spawned in a process group reaped when the session closes.
 * Throws synchronously (nothing launched) when the grammar or endpoint rejects it.
 */
function spawnAdmittedWorkerSession(name: string, env: NodeJS.ProcessEnv): ChildProcess {
  const teardown = new AsyncDisposableStack()
  const { child } = spawnEngineArgv(
    teardown,
    ['container', 'start', '--attach', '--interactive', name],
    'worker',
    env,
  )
  child.once('close', () => {
    teardown
      .disposeAsync()
      .catch((error: unknown) =>
        console.warn('[worker-docker] session process group reap failed:', error),
      )
  })
  return child
}

/** The options one container is created with: a staged snapshot replaces the requested source root. */
export function withStagedRepos(
  options: WorkerSessionOptions | undefined,
  repos: ReposAcquisition,
): WorkerSessionOptions | undefined {
  return repos.kind === 'staged' ? { ...options, reposDir: repos.mountDir } : options
}

/** Container lifecycle core owned by one `LinuxWorkerBackend`; sessions open over it (`openWorkerSession`). */
export class WorkerContainerCore {
  readonly host: WorkerHost
  /** Reap leftovers from earlier workers (the owning backend's host-policy sweep). */
  private readonly reclaimInactive: () => Promise<void>
  private firstOpenSweep: Promise<void> | undefined

  private readonly instanceId = randomUUID()
  readonly image: string
  private readonly customDockerRunner: boolean
  private readonly explicitImageId: string | null | undefined
  private readonly explicitSourceHash: string | null | undefined
  get workerImageId(): string | null {
    return this.explicitImageId !== undefined
      ? this.explicitImageId
      : this.customDockerRunner
        ? null
        : this.host.inspectWorkerImageIdentity(this.image).imageId
  }
  get workerSourceHash(): string | null {
    return this.explicitSourceHash !== undefined
      ? this.explicitSourceHash
      : this.customDockerRunner
        ? null
        : this.host.inspectWorkerImageIdentity(this.image).sourceHash
  }
  readonly owner?: string
  private readonly runId: string | undefined
  private readonly cell: string | undefined
  readonly docker: DockerRunner
  readonly spawnSession: (name: string) => ChildProcess
  private readonly runRepoSnapshots = new Map<string, RunRepoSnapshotLease>()
  readonly activeContainers = new Set<string>()
  /** Containers whose removal is unconfirmed, with the release of their host dirs: every sweep tries again. */
  private readonly retained = new Map<string, () => void>()
  private readonly removals = new Map<string, Promise<WorkerRemoval>>()

  constructor(
    input: LinuxWorkerBackendInput,
    host: WorkerHost,
    reclaimInactive: () => Promise<void>,
  ) {
    this.host = host
    this.reclaimInactive = reclaimInactive
    const { imageId, sourceHash, workspace, runId, dockerRunner, sessionSpawner, cell } = input
    this.image = host.resolveWorkerImage(input.image)
    this.customDockerRunner = dockerRunner !== undefined
    this.explicitImageId = imageId !== undefined ? imageId?.trim() || null : undefined
    this.explicitSourceHash = sourceHash !== undefined ? sourceHash?.trim() || null : undefined
    this.runId = runId
    this.docker = dockerRunner ?? host.dockerCliRunner
    this.spawnSession = sessionSpawner ?? (name => spawnAdmittedWorkerSession(name, host.env))
    const cellId = cell ?? host.env.KOVO_CELL_ID
    this.cell = cellId && cellId.trim() ? cellId.trim() : undefined
    if (workspace) {
      this.owner = createHash('sha256')
        .update(workspace.id)
        .update('\0')
        .update(realpathSync(workspace.directory))
        .digest('hex')
    }
  }

  private runSnapshotKey(runKey: string, sourceDir: string): string {
    return `${runKey}\0${sourceDir}`
  }

  private resolveRunKeyForOptions(options?: WorkerSessionOptions): string | undefined {
    const explicitRunId = options?.runId?.trim()
    if (explicitRunId) return explicitRunId
    // R4-H-8: when the caller omits `runId` (and this backend is not scoped to a single immutable `this.runId`),
    // return undefined so `acquireReposForCall` fails closed by staging a private single-call snapshot instead of
    // attaching to another run's lease.
    const backendRunId = this.runId?.trim()
    return backendRunId || undefined
  }

  private evictExcessIdleRunSnapshots(): void {
    if (this.runRepoSnapshots.size < MAX_RETAINED_RUN_SNAPSHOTS) return
    for (const candidate of [...this.runRepoSnapshots.values()]) {
      if (this.runRepoSnapshots.size < MAX_RETAINED_RUN_SNAPSHOTS) break
      if (candidate.activeLeases > 0) continue
      this.retireRunRepoSnapshot(candidate)
    }
  }

  private acquireRunRepoSnapshot(runKey: string, reposDir: string): RunRepoSnapshotLease {
    const sourceDir = normalizeReposDirKey(reposDir)
    const key = this.runSnapshotKey(runKey, sourceDir)
    const existing = this.runRepoSnapshots.get(key)
    if (existing && !existing.retired && existsSync(existing.prepared.mountDir)) {
      this.runRepoSnapshots.delete(key)
      this.runRepoSnapshots.set(key, existing)
      existing.activeLeases += 1
      return existing
    }
    if (existing) {
      this.retireRunRepoSnapshot(existing)
    }
    this.evictExcessIdleRunSnapshots()
    const prepared = this.host.prepareReposMount(reposDir, {
      sessionId: `runsnap-${this.instanceId.slice(0, 8)}-${randomUUID().slice(0, 8)}`,
    })
    const lease: RunRepoSnapshotLease = {
      key,
      runKey,
      sourceDir,
      prepared,
      activeLeases: 1,
      retired: false,
    }
    this.runRepoSnapshots.set(key, lease)
    return lease
  }

  private retireRunRepoSnapshot(lease: RunRepoSnapshotLease): void {
    if (this.runRepoSnapshots.get(lease.key) === lease) {
      this.runRepoSnapshots.delete(lease.key)
    }
    lease.retired = true
    if (lease.activeLeases === 0) {
      lease.prepared.cleanup()
    }
  }

  private releaseRunRepoSnapshotLease(lease: RunRepoSnapshotLease): void {
    lease.activeLeases = Math.max(0, lease.activeLeases - 1)
    if (lease.retired && lease.activeLeases === 0) {
      lease.prepared.cleanup()
    } else if (lease.activeLeases === 0) {
      this.evictExcessIdleRunSnapshots()
    }
  }

  acquireReposForCall(
    options: WorkerSessionOptions | undefined,
    fallbackSessionId: string,
  ): ReposAcquisition {
    if (options?.reposDir === undefined) return { kind: 'not_requested' }
    const runKey = this.resolveRunKeyForOptions(options)
    if (runKey) {
      const lease = this.acquireRunRepoSnapshot(runKey, options.reposDir)
      let released = false
      return {
        kind: 'staged',
        mountDir: lease.prepared.mountDir,
        release: () => {
          if (released) return
          released = true
          this.releaseRunRepoSnapshotLease(lease)
        },
      }
    }
    const prepared = this.host.prepareReposMount(options.reposDir, {
      sessionId: fallbackSessionId,
    })
    let released = false
    return {
      kind: 'staged',
      mountDir: prepared.mountDir,
      release: () => {
        if (released) return
        released = true
        prepared.cleanup()
      },
    }
  }

  /**
   * Retire every `/repos` snapshot owned by `runId` (removed once its last active lease releases). Run teardown owns
   * the call (`execution-run-lifecycle.ts` actor drain / `releaseRunHostState`).
   */
  async evictRunWarmPool(runId: string): Promise<void> {
    const normalized = runId.trim()
    if (!normalized) return
    for (const lease of [...this.runRepoSnapshots.values()]) {
      if (lease.runKey === normalized) this.retireRunRepoSnapshot(lease)
    }
  }

  /** Shutdown seam: retire the staged per-run `/repos` snapshots of every run. */
  async closeWarmPool(): Promise<void> {
    for (const lease of [...this.runRepoSnapshots.values()]) this.retireRunRepoSnapshot(lease)
  }

  /**
   * One background sweep per backend covers standalone CLI runs (no 30s scheduler) without delaying the open: the
   * containers of dead owners, then the `/kovo-ipc` host dirs a SIGKILLed owner left.
   */
  sweepOnFirstOpen(): void {
    this.firstOpenSweep ??= this.reclaimInactive()
      .then(removeDeadIpcDirs)
      .catch((error: unknown) => {
        console.warn('[worker-docker] first-open sweep failed:', error)
      })
  }

  /**
   * Remove a container, then release the host dirs mounted into it and drop it from both ledgers, only once it is
   * confirmed gone. A `retained` container may still write to its mounts, so all of them stay for a later sweep or the
   * exit reaper.
   */
  async teardownContainer(name: string, releaseHostDirs: () => void): Promise<void> {
    const removal = await this.removeContainer(name)
    switch (removal.kind) {
      case 'gone':
        this.activeContainers.delete(name)
        this.host.liveContainers.delete(name)
        this.retained.delete(name)
        releaseHostDirs()
        return
      case 'retained':
        if (this.retained.has(name)) return
        this.retained.set(name, releaseHostDirs)
        console.warn(
          `[worker-docker] container ${removal.name} not confirmed removed; left to the next sweep or the exit reaper:`,
          removal.error,
        )
        return
      default: {
        const unreachable: never = removal
        throw new Error(`unhandled worker removal ${JSON.stringify(unreachable)}`)
      }
    }
  }

  /** Try the unconfirmed removals again: an engine that did not answer then may do so now. */
  async removeRetained(): Promise<void> {
    await Promise.all(
      [...this.retained].map(([name, release]) => this.teardownContainer(name, release)),
    )
  }

  private removeContainer(name: string): Promise<WorkerRemoval> {
    const existing = this.removals.get(name)
    if (existing) return existing
    // A failed/aborted create may still materialize daemon-side: the confirmed removal retries once after a delay.
    const removal = removeContainerConfirmed(this.docker, name).finally(() => {
      this.removals.delete(name)
    })
    this.removals.set(name, removal)
    return removal
  }

  containerCreateArgs(
    name: string,
    assignmentId: string,
    extraArgs: string[] = [],
    options?: WorkerSessionOptions,
    ipcDir?: string,
  ) {
    // Every container is attributable even when the caller did not supply a run id:
    // `run` falls back to the workspace hash or this process's ad-hoc session.
    const processSessionId: string = this.host.processSessionId
    const runLabelValue =
      this.runId ??
      (this.owner
        ? `workspace-${this.owner.slice(0, 12)}`
        : `adhoc-${processSessionId.slice(0, 8)}`)
    return this.host.workerContainerCreateArgs({
      image: this.image,
      name,
      assignmentId,
      extraArgs,
      runLabel: runLabelValue,
      ...(this.owner ? { owner: this.owner } : {}),
      ...(this.cell ? { cell: this.cell } : {}),
      ownerPid: process.pid,
      poolInstanceId: this.instanceId,
      ...(options ? { options } : {}),
      ...(ipcDir ? { ipcDir } : {}),
    })
  }

  async run(
    rawJob: WorkerJob,
    signal: AbortSignal,
    options?: WorkerSessionOptions,
  ): Promise<WorkerResult> {
    signal.throwIfAborted()
    const job = jobSchema.parse(rawJob)
    const payload = JSON.stringify(job)
    if (Buffer.byteLength(payload) > 16 * 1024 * 1024)
      throw new Error('Worker inputs exceeded their limit.')
    await this.host.ensureWorkerImageAvailable(this.image, this.docker, signal)
    await this.reclaimInactive()
    signal.throwIfAborted()
    const name = 'kovo-' + randomUUID()
    const timeoutMs = (job.timeoutMs ?? 60_000) + 10_000
    // Spilled bodies are read from the host dir mounted at /kovo-ipc (never `docker exec`).
    const scratchSessionId = `run-${randomUUID()}`
    let ipcDir: string | undefined
    let repos: ReposAcquisition = { kind: 'not_requested' }
    const create = new WorkerCreate()
    this.activeContainers.add(name)
    this.host.trackLiveContainer(name)
    try {
      ipcDir = this.host.makeOneShotIpcDir(scratchSessionId)
      this.host.trackLiveStagedRepoDir(ipcDir)
      repos = this.acquireReposForCall(options, scratchSessionId)
      const effectiveOptions = withStagedRepos(options, repos)
      await create.run(
        this.docker,
        this.containerCreateArgs(name, job.assignmentId, [], effectiveOptions, ipcDir),
        signal,
        () => console.warn(`[worker-docker] ${SLOW_WORKER_START}`),
      )
      // The job's own limit: it starts with the job, not with a create that a busy engine takes its time for.
      const deadline = AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)])
      const result = await this.docker(
        ['container', 'start', '--attach', '--interactive', name],
        deadline,
        payload,
      )
      const parsed = JSON.parse(result) as Record<string, unknown>
      if (parsed.resultRef) {
        return resultSchema.parse(readMountedIpcRef(ipcDir, parsed.resultRef))
      }
      return resultSchema.parse(parsed)
    } finally {
      // The container goes first: it may still write to its mounts, and it stays in the live ledger until it is gone.
      await create.remove(() =>
        this.teardownContainer(name, () => {
          disposePtcHostDir(this.host, ipcDir)
          if (repos.kind === 'staged') repos.release()
        }),
      )
    }
  }
}
