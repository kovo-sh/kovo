/**
 * Linux Docker worker facade (Council 15 split; mechanism in `worker-backend-{types,docker,helpers,exec,session,mounts,owner}.ts`). Sole
 * host-policy root: owns `process.env` reads, the exit live-resource ledger, container-create args, the stale reaper; re-exports the API.
 */
import { randomUUID } from 'node:crypto'
import { addAbortListener } from 'node:events'
import { realpathSync, rmSync } from 'node:fs'
import { runtimeConfigEnv } from '../../core/config/index.ts'
import * as sandboxDocker from './worker-backend-docker.ts'
import { clamp, formatWorkerFailure } from './worker-backend-docker.ts'
import { assertDaemonMountMode } from './daemon-profile.ts'
import { IPC_DIR_PREFIX, ownedDirPrefix } from './owned-shm-dir.ts'
import { allocateMountDir, MOUNTS, normalizeRwDirPermissions, toMountArg, WORKER_UID } from './mount-manifest.ts'
import { WORKER_IMAGE_TAG } from './worker-image-tag.ts'
import {
  cachedDaemonCpuCount, cachedWorkerPortabilityPlan, capWorkerCpus, resolveWorkerDockerHost, workerDockerCliEnv, workerIdentityArgs,
} from './worker-backend-portability.ts'
import { runEngineArgvSyncAs, spawnEngineArgv } from '../lab/container-engine-runner.ts'
import { UNLOGGED } from '../lab/sandbox-rule-log-driver.ts'
import {
  prepareReposMount as stageReposMount, resolveReposMountArgs, resolveScratchMountArgs, type WorkerScratchMountOptions,
} from './worker-backend-mounts.ts'
import {
  currentPidNamespace, inspectWorkerImageIdentity, isOwnerPidAlive, isOwnerReapable, parseOwnerPid, readProcStartTicks,
} from './worker-backend-owner.ts'
import * as sandboxHelpers from './worker-backend-helpers.ts'
import { WorkerContainerCore, type LinuxWorkerBackendInput } from './worker-backend-exec.ts'
import { openWorkerSession } from './worker-backend-session.ts'
import {
  dockerArgvBatches, labContainerRmArgs, registerExitReaper, removeContainersSync, type ExitReaper,
} from './sandbox-exit-hooks.ts'
import { liveStagedScratchDirRegistry } from '../../core/scratch/live-staged-scratch-dirs.ts'
import {
  BoundedDockerStderr, DEFAULT_FOREIGN_OWNER_TTL_MS, DEFAULT_STALE_CREATED_MS,
  WORKER_OWNER_PID_LABEL, WORKER_OWNER_PID_NS_LABEL, WORKER_OWNER_START_TIME_LABEL,
  WORKER_POOL_INSTANCE_LABEL, assignmentNamespace, cellNamespace, createdAtNamespace, runNamespace, sessionNamespace, workerNamespace,
  type ContainerArgsInput, type DockerRunner, type DoodScratchConfig, type PreparedReposMount,
  type ShellExecRequest, type ShellExecResult,
  type StageReposLimits, type WorkerHost, type WorkerJob, type WorkerResult,
  type WorkerSessionOptions as BaseWorkerSessionOptions,
} from './worker-backend-types.ts'

export {
  BoundedLineDecoder, DEFAULT_FOREIGN_OWNER_TTL_MS, MAX_WORKER_LINE_BYTES, WORKER_OWNER_PID_LABEL,
  WORKER_OWNER_PID_NS_LABEL, WORKER_OWNER_START_TIME_LABEL, WORKER_POOL_INSTANCE_LABEL,
  shellExecRequestSchema, shellExecResultSchema, WorkerOutputStreamError,
} from './worker-backend-types.ts'
export type {
  DockerRunner, DoodScratchConfig, PreparedReposMount,
  ShellExecRequest, ShellExecResult, StageReposLimits, WorkerJob,
  WorkerResult,
} from './worker-backend-types.ts'
export type WorkerSessionOptions = BaseWorkerSessionOptions & WorkerScratchMountOptions
export { DEFAULT_MAX_STAGE_BYTES, RepoStagingQuotaExceededError } from './worker-backend-helpers.ts'
export { classifyOwnerLiveness, currentPidNamespace, isOwnerPidAlive, readProcStartTicks } from './worker-backend-owner.ts'
import type * as WorkerProtocol from '../../../../worker/protocol.ts' // compile-time host <-> worker wire parity only (erased at runtime)
/** JSON wire view: an optional key's explicit `undefined` never reaches the wire, so parity widens optional keys with
 * `| undefined` on both sides (zod infers `x?: T | undefined`), i.e. the relation is exactOptionalPropertyTypes-neutral. */
type WireView<T> = { [K in keyof T]: {} extends Pick<T, K> ? T[K] | undefined : T[K] }
type _WorkerProtocolParity = WorkerProtocol.AssertProtocolParity<[
  WorkerProtocol.ProtocolParity<WireView<WorkerJob>, WireView<WorkerProtocol.WorkerJob>>,
  WorkerProtocol.ProtocolParity<WireView<WorkerResult>, WireView<WorkerProtocol.WorkerResult>>,
  WorkerProtocol.ProtocolParity<WireView<ShellExecRequest>, WireView<WorkerProtocol.ShellExecRequest>>,
  WorkerProtocol.ProtocolParity<WireView<ShellExecResult>, WireView<WorkerProtocol.ShellExecResult>>,
]>

const processSessionId = randomUUID()
const liveContainers = new Set<string>()
// Shared with the storage orphan sweeper so live staged snapshots are never GC'd mid-run.
const liveStagedRepoDirs = liveStagedScratchDirRegistry()
/** Process-scoped label value carried by every worker container (test/diagnostic seam). */
export function workerProcessSessionId() {
  return processSessionId
}
function removeLiveStagedRepoDirs() {
  for (const dir of [...liveStagedRepoDirs]) {
    try { rmSync(dir, { recursive: true, force: true }) } catch { /* best-effort */ }
    liveStagedRepoDirs.delete(dir)
  }
}
/**
 * This process's worker containers in the shared exit pass (`sandbox-exit-hooks.ts`): created but never started or closed
 * (an aborted `create` -> `start`) as well as running ones, then the host dirs that were mounted into them.
 */
const workerExitReaper: ExitReaper = {
  reapSyncAll(deadlineAtMs) {
    removeContainersSync(liveContainers, (argv, timeoutMs = 5_000) => {
      const remainingMs = deadlineAtMs - Date.now()
      const out = remainingMs > 0
        ? runEngineArgvSyncAs(argv, 'worker', Math.min(timeoutMs, remainingMs), workerHost.env)
        : ''
      if (argv[1] === 'rm' && !out) console.warn('[worker-docker] exit reap unconfirmed; the next sweep removes leftovers.')
      return out
    })
    liveContainers.clear()
    removeLiveStagedRepoDirs()
  },
}
function trackLiveContainer(name: string) {
  liveContainers.add(name)
  registerExitReaper(workerExitReaper)
}
function trackLiveStagedRepoDir(dir: string) {
  liveStagedRepoDirs.add(dir)
  registerExitReaper(workerExitReaper)
}

/** The single host binding injected into the mechanism modules (live `process.env` + exit ledger + host policy). */
const workerHost: WorkerHost = {
  env: process.env,
  processSessionId,
  liveContainers,
  liveStagedRepoDirs,
  trackLiveContainer,
  trackLiveStagedRepoDir,
  dockerCliRunner: docker,
  workerContainerCreateArgs,
  inspectWorkerImageIdentity: imageRef => inspectWorkerImageIdentity(imageRef, dockerEnv()),
  dockerEnv: () => dockerEnv(),
  ensureWorkerImageAvailable: (image, dockerRunner, signal) => ensureWorkerImageAvailable(image, dockerRunner, signal),
  prepareReposMount: (reposDir, options) => prepareReposMount(reposDir, options),
  makeOneShotIpcDir: sessionId => makeOneShotIpcDir(sessionId),
  resolveWorkerImage: explicitImage => resolveWorkerImage(explicitImage),
}
const workerName = /^kovo-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/
/** Process session label stamped on every worker container. */
export const WORKER_SESSION_LABEL = sessionNamespace

export interface WorkerSession extends Partial<AsyncDisposable> {
  /** Native `/bin/bash -c` (`shell_exec`) over the stdio bridge (`EXEC=0` safe); the session's only operation. */
  shellExec(req: ShellExecRequest, signal: AbortSignal): Promise<ShellExecResult>
  close(): Promise<void> // `[Symbol.asyncDispose]` (when present) = idempotent `close()` for `RunScope.use` reaping.
}

/** Sandbox worker port. Every member a run drives is required, so a half-implemented backend never compiles. */
export interface WorkerBackend {
  /** Whether `openSession` opens an air-gapped session for script verification (`false`: a replay-only backend). */
  readonly supportsVerifyScript: boolean
  run(job: WorkerJob, signal: AbortSignal, options?: WorkerSessionOptions): Promise<WorkerResult>
  openSession(assignmentId: string, signal: AbortSignal, options?: WorkerSessionOptions): Promise<WorkerSession>
  /** Container image tag used by this backend (container-visible isolation input). */
  readonly workerImage?: string
  /** Immutable Docker image digest/ID (`sha256:...`), or `null` when unavailable. */
  readonly workerImageId?: string | null
  /** Build-time `kovo.worker.source_hash` LABEL from the worker image, or `null` when unavailable. */
  readonly workerSourceHash?: string | null
  /** Reap containers left behind by earlier workers (a no-op for a backend that creates none). */
  reclaimInactive(): Promise<void>
  /** Retire the staged `/repos` snapshots owned by `runId` on run disposal. */
  evictRunWarmPool(runId: string): Promise<void>
  /** Retire every staged `/repos` snapshot on teardown instead of leaving them on the host. */
  closeWarmPool(): Promise<void>
}

/** Validated endpoint: `DOCKER_HOST`, else the active Docker CLI context (Desktop/Colima/rootless), else the default socket. */
export function dockerHost(env: NodeJS.ProcessEnv = process.env): string { return resolveWorkerDockerHost(env) }
export function dockerEnv(env: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv { return workerDockerCliEnv(env, dockerHost(env)) }
export function resolveDoodScratchConfig(env: NodeJS.ProcessEnv = process.env): DoodScratchConfig | null {
  return sandboxDocker.resolveDoodScratchConfig(env)
}
export function prepareSessionScratchDir(sessionId: string, subdir?: string, env: NodeJS.ProcessEnv = process.env): string {
  return sandboxDocker.prepareSessionScratchDir(sessionId, subdir, env)
}
/** One `--mount` spec string (the value after `--mount`) from the single `toMountArg` producer. */
export function resolveDoodMountArg(
  containerPath: string,
  targetPath: string,
  options: { readonly?: boolean; env?: NodeJS.ProcessEnv } = {},
): string {
  const [, mountSpec] = toMountArg({ target: targetPath, readonly: options.readonly === true }, containerPath, options.env ?? process.env)
  if (mountSpec === undefined) throw new Error('toMountArg produced no --mount value.')
  return mountSpec
}
export function workerAutoPullEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  const raw = env.KOVO_WORKER_AUTO_PULL?.trim().toLowerCase()
  return raw === '1' || raw === 'true' || raw === 'yes' || raw === 'on'
}
export async function ensureWorkerImageAvailable(
  image: string,
  dockerRunner: DockerRunner,
  signal: AbortSignal,
  options: { env?: NodeJS.ProcessEnv; pullTimeoutMs?: number } = {},
): Promise<void> {
  const env = options.env ?? process.env
  if (!workerAutoPullEnabled(env)) return
  const pullOptions = { env, ...(options.pullTimeoutMs !== undefined ? { pullTimeoutMs: options.pullTimeoutMs } : {}) }
  return sandboxDocker.pullWorkerImageIfMissing(image, dockerRunner, signal, pullOptions)
}
/**
 * Resolve the supplementary host GID passed to `--group-add` so non-root container UID `10001`
 * can access group-scoped (`0o750`/`0o770`/`0o640`/`0o660`) IPC mounts without world bits.
 * Returns `null` when host runs as UID `10001` (owner-only `0o700`/`0o600`), root (`uid=0`),
 * or when no positive non-root GID is available (never emits `--group-add 0`).
 */
export function resolveWorkerSharedGid(env: NodeJS.ProcessEnv = process.env): number | null {
  return sandboxDocker.resolveWorkerSharedGid(env)
}

/** Per-container host tmpfs (or DooD scratch) dir mounted at `/kovo-ipc` (one-shot and `--session`). */
function makeOneShotIpcDir(sessionId?: string, env: NodeJS.ProcessEnv = process.env): string {
  const prefix = ownedDirPrefix(IPC_DIR_PREFIX)
  const ipcDir = allocateMountDir(env, { sessionId: sessionId ?? `ipc-${randomUUID()}`, subdir: 'ipc', prefix })
  try {
    normalizeRwDirPermissions(ipcDir, resolveWorkerSharedGid(env))
  } catch (error) {
    rmSync(ipcDir, { recursive: true, force: true })
    throw error
  }
  return ipcDir
}

/** Worker image resolution: explicit input, then `KOVO_WORKER_IMAGE`, then the pinned default tag. */
function resolveWorkerImage(explicitImage: string | undefined, env: NodeJS.ProcessEnv = process.env): string {
  return explicitImage ?? (env.KOVO_WORKER_IMAGE?.trim() || WORKER_IMAGE_TAG)
}

/** Every worker engine command: SANDBOX-RULE admitted (`worker` role) and spawned in a process group reaped on exit. */
async function docker(args: string[], signal: AbortSignal, input?: string): Promise<string> {
  signal.throwIfAborted()
  await using teardown = new AsyncDisposableStack()
  const { child: cli } = spawnEngineArgv(teardown, args, 'worker', workerHost.env)
  const { stdin, stdout, stderr } = cli
  if (!stdin || !stdout || !stderr) throw new Error('Docker CLI stdio pipes are unavailable.')
  return await new Promise<string>((resolve, reject) => {
    teardown.use(addAbortListener(signal, () => reject(signal.reason)))
    const chunks: Buffer[] = []
    let size = 0
    const failure = new BoundedDockerStderr()
    const limit = 16 * 1024 * 1024
    stdout.on('data', (chunk: Buffer) => {
      size += chunk.length
      if (size > limit) {
        cli.kill()
        reject(new Error('Worker output exceeded its limit.'))
      } else chunks.push(chunk)
    })
    stderr.on('data', (chunk: Buffer) => failure.push(chunk))
    stdin.on('error', () => { /* Early exit closes stdin. */ })
    stdin.end(input)
    cli.once('error', error => reject(signal.aborted ? signal.reason : error))
    cli.once('close', code => {
      if (code === 0) resolve(Buffer.concat(chunks).toString('utf8'))
      else {
        if (process.env.KOVO_WORKER_DEBUG === '1') {
          const head = failure.text().trim().split('\n').slice(0, 2).join(' | ')
          console.error('[worker-docker]', args.slice(0, 3).join(' '), 'exit', code, head)
        }
        reject(new Error(formatWorkerFailure('The isolated worker failed', failure, code)))
      }
    })
  })
}

/** The real CLI executor, exported so Docker-gated tests can wrap it (e.g. force a start failure). */
export const dockerCliRunner: DockerRunner = docker

export function stageReadableReposTree(
  resolvedRoot: string,
  targetDir?: string,
  options?: StageReposLimits & { env?: NodeJS.ProcessEnv; onTargetResolved?: (mountDir: string) => void },
): { mountDir: string; stagedBytes: number; stagedFiles: number } {
  return sandboxHelpers.stageReadableReposTree(workerHost, resolvedRoot, targetDir, options)
}

/** Prepare a read-only repository snapshot tracked in the worker host's exit ledger. */
export function prepareReposMount(
  reposDir: string,
  doodOptions?: StageReposLimits & { sessionId?: string; env?: NodeJS.ProcessEnv },
): PreparedReposMount {
  const env = doodOptions?.env ?? process.env
  return stageReposMount(workerHost, reposDir, { ...doodOptions, env }, stageReadableReposTree)
}

/**
 * The single container-create argument builder (`--session` and one-shot containers share it, so
 * security flags can never drift between the two paths).
 */
export function workerContainerCreateArgs(input: ContainerArgsInput & { options?: WorkerSessionOptions }): string[] {
  // Default 1536m RAM, 2.0 CPU, 256 PIDs (ceiling: 4096m / 4.0 / 384)
  const options = input.options
  const memoryMb = Math.round(clamp(options?.memoryMb, 1536, 512, 4096))
  const cpus = capWorkerCpus(clamp(options?.cpus, 2.0, 0.5, 4.0), cachedDaemonCpuCount(workerHost.env))
  const pidsLimit = Math.round(clamp(options?.pidsLimit, 256, 64, 384))
  const tmpfsMb = Math.round(clamp(options?.tmpfsMb, 128, 64, 512))
  const ownerPidNs = input.ownerPidNs !== undefined ? input.ownerPidNs : currentPidNamespace()
  const ownerStartTime = input.ownerStartTime !== undefined ? input.ownerStartTime : readProcStartTicks('self')
  const sessionId = input.sessionId ?? processSessionId
  const sharedGid = resolveWorkerSharedGid(input.env)
  const mountEnv = input.env ?? process.env
  assertDaemonMountMode(mountEnv)
  return [
    // No `--rm`: Docker's automatic removal races the explicit `rm --force` below and the
    // daemon answers "removal of container ... is already in progress", which previously
    // surfaced as a failed worker session. Explicit removal is the single mechanism.
    'container', 'create', '--name', input.name, '--interactive', '--pull', 'never',
    '--network', 'none', '--user', `${WORKER_UID}:${WORKER_UID}`,
    ...workerIdentityArgs(cachedWorkerPortabilityPlan(mountEnv), WORKER_UID, sharedGid),
    '--read-only', '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges',
    ...UNLOGGED, // the attached CLI is the one reader of a worker's output
    '--pids-limit', String(pidsLimit),
    '--cpus', String(cpus),
    '--memory', `${memoryMb}m`, '--memory-swap', `${memoryMb}m`,
    '--tmpfs', `/tmp:rw,nosuid,nodev,noexec,size=${tmpfsMb}m,mode=1777`,
    ...resolveReposMountArgs(options?.reposDir, mountEnv),
    ...(input.ipcDir
      ? [...toMountArg(MOUNTS.ipc, realpathSync(input.ipcDir), mountEnv), '--env', `KOVO_IPC_DIR=${MOUNTS.ipc.target}`]
      : []),
    ...resolveScratchMountArgs(options, input.env ?? runtimeConfigEnv(), sharedGid),
    '--label', `${assignmentNamespace}=` + input.assignmentId,
    '--label', `${runNamespace}=${input.runLabel}`,
    ...(input.owner ? ['--label', `${workerNamespace}=${input.owner}`] : []),
    ...(input.cell ? ['--label', `${cellNamespace}=${input.cell}`] : []),
    '--label', `${WORKER_OWNER_PID_LABEL}=${input.ownerPid ?? process.pid}`,
    ...(ownerPidNs ? ['--label', `${WORKER_OWNER_PID_NS_LABEL}=${ownerPidNs}`] : []),
    ...(ownerStartTime ? ['--label', `${WORKER_OWNER_START_TIME_LABEL}=${ownerStartTime}`] : []),
    ...(input.poolInstanceId ? ['--label', `${WORKER_POOL_INSTANCE_LABEL}=${input.poolInstanceId}`] : []),
    '--label', `${sessionNamespace}=${sessionId}`,
    '--label', `${createdAtNamespace}=` + Date.now(),
    input.image,
    ...(input.extraArgs ?? []),
  ]
}

/** One container row of a sweep listing. */
interface SweptContainer {
  readonly session: string | undefined
  readonly state: string | undefined
  /** `NaN` when neither the created-at label nor the engine's timestamp parses: never past any threshold. */
  readonly ageMs: number
  readonly owner: { readonly pid: number; readonly pidNs: string | null; readonly startTime: string | null } | null
}

export class LinuxWorkerBackend implements WorkerBackend {
  readonly supportsVerifyScript = true
  private readonly core: WorkerContainerCore
  private readonly staleCreatedMs: number
  private readonly foreignOwnerTtlMs: number
  private readonly ownerPidNs: string | null
  private readonly isPidAlive: (pid: number) => boolean
  private readonly readPidStartTime: (pid: number) => string | null
  private reclaiming: Promise<void> | undefined

  constructor(input: LinuxWorkerBackendInput = {}) {
    this.core = new WorkerContainerCore(input, workerHost, () => this.reclaimInactive())
    const { staleCreatedMs, foreignOwnerTtlMs, ownerPidNs, isPidAlive, readPidStartTime } = input
    this.staleCreatedMs = Math.max(0, staleCreatedMs ?? DEFAULT_STALE_CREATED_MS)
    this.foreignOwnerTtlMs = Math.max(0, foreignOwnerTtlMs ?? DEFAULT_FOREIGN_OWNER_TTL_MS)
    this.ownerPidNs = ownerPidNs !== undefined ? ownerPidNs : currentPidNamespace()
    this.isPidAlive = isPidAlive ?? isOwnerPidAlive
    this.readPidStartTime = readPidStartTime ?? readProcStartTicks
  }

  get workerImage(): string { return this.core.image }
  get workerImageId(): string | null { return this.core.workerImageId }
  get workerSourceHash(): string | null { return this.core.workerSourceHash }
  /** Containers this backend created and has not yet confirmed removed. */
  protected get activeContainers(): ReadonlySet<string> { return this.core.activeContainers }

  run(job: WorkerJob, signal: AbortSignal, options?: WorkerSessionOptions): Promise<WorkerResult> {
    return this.core.run(job, signal, options)
  }
  openSession(assignmentId: string, signal: AbortSignal, options?: WorkerSessionOptions): Promise<WorkerSession> {
    return openWorkerSession(this.core, assignmentId, signal, options)
  }
  evictRunWarmPool(runId: string): Promise<void> { return this.core.evictRunWarmPool(runId) }
  closeWarmPool(): Promise<void> { return this.core.closeWarmPool() }
  /** Retire all cached per-run repo snapshots. */
  close(): Promise<void> { return this.closeWarmPool() }

  /**
   * Reclaim leftovers from earlier workers: on the first `openSession`, on every one-shot `run`, and from Execution's
   * 30 s sweep. Ownerless backends (preflight probes, benchmark clients) must sweep too: they were the ones
   * accumulating unattributed `created` containers.
   *
   * Ownership safety (H-31), one verdict for both listings (`isOwnerReapable`): a container stamped with
   * `kovo.owner_pid` goes only when that owner is provably dead in our PID namespace, or lives in a foreign one and
   * `foreignOwnerTtlMs` has elapsed. Without that stamp, this backend's own workspace containers are leftovers, and
   * any other container is swept only past `staleCreatedMs`.
   */
  reclaimInactive() {
    return this.reclaiming ??= (async () => {
      try {
        await this.core.removeRetained()
        // This workspace's containers in any state, except this process's own.
        const { owner } = this.core
        if (owner) {
          await this.sweep([`label=${workerNamespace}=${owner}`], c =>
            c.session !== processSessionId && (c.owner === null || this.ownerReapable(c.owner, c.ageMs)))
        }
        // Any kovo container abandoned before use or after it stopped (a SIGKILLed test process, a crashed CLI).
        await this.sweep(['status=created', 'status=exited', 'status=dead'], c => {
          // Own-session orphan: an aborted `create` the daemon completed after the name left both ledgers.
          if (c.session === processSessionId) return c.state === 'created' && c.ageMs >= this.staleCreatedMs
          return c.owner === null ? c.ageMs >= this.staleCreatedMs : this.ownerReapable(c.owner, c.ageMs)
        })
      } finally {
        this.reclaiming = undefined
      }
    })()
  }

  private ownerReapable(owner: NonNullable<SweptContainer['owner']>, ageMs: number): boolean {
    return isOwnerReapable({ ...owner, ageMs }, {
      currentPidNs: this.ownerPidNs,
      isPidAlive: this.isPidAlive,
      readPidStartTime: this.readPidStartTime,
      foreignOwnerTtlMs: this.foreignOwnerTtlMs,
    })
  }

  /**
   * Remove every listed worker container `reapable` accepts, by immutable id. Strictly best-effort: a 404/409 from a
   * concurrent removal must never fail the worker operation that happened to trigger the sweep (that surfaced as a
   * false "Verification container failed" during inline replay verification).
   */
  private async sweep(filters: string[], reapable: (container: SweptContainer) => boolean): Promise<void> {
    const signal = AbortSignal.timeout(5_000)
    try {
      const rows = await this.core.docker([
        'container', 'ls', '--all', '--no-trunc', ...filters.flatMap(filter => ['--filter', filter]),
        '--format',
        [
          '{{.ID}}', '{{.Names}}', `{{.Label "${createdAtNamespace}"}}`, '{{.CreatedAt}}', `{{.Label "${WORKER_OWNER_PID_LABEL}"}}`,
          `{{.Label "${WORKER_POOL_INSTANCE_LABEL}"}}`, `{{.Label "${WORKER_OWNER_PID_NS_LABEL}"}}`,
          `{{.Label "${WORKER_OWNER_START_TIME_LABEL}"}}`, `{{.Label "${sessionNamespace}"}}`, '{{.State}}',
        ].join('\t'),
      ], signal)
      const now = Date.now()
      const stale = rows.trim().split('\n').flatMap(row => {
        const [id, name, createdLabel, createdAt, ownerPid, _pool, pidNs, startTime, session, state] = row.split('\t')
        if (!id || !name || !/^[a-f0-9]{64}$/.test(id) || !workerName.test(name)) return []
        // Never reap a container this process still tracks: its own session or one-shot run removes it.
        if (this.activeContainers.has(name) || liveContainers.has(name)) return []
        const stamped = Number(createdLabel)
        const ageMs = now - (Number.isFinite(stamped) && stamped > 0 ? stamped : Date.parse(createdAt ?? ''))
        const pid = parseOwnerPid(ownerPid)
        const owner = pid === null ? null : { pid, pidNs: pidNs ?? null, startTime: startTime ?? null }
        return reapable({ session, state, ageMs, owner }) ? [id] : []
      })
      for (const batch of dockerArgvBatches(stale)) {
        // `rm --force` alone waits Podman's 10 s stop grace; a failed stop (never started) never blocks the `rm`.
        await this.core.docker(['container', 'stop', '--time', '0', ...batch], signal).catch(() => undefined)
        await this.core.docker(labContainerRmArgs(...batch), signal)
      }
    } catch (error) {
      if (process.env.KOVO_WORKER_DEBUG === '1') {
        console.error('[worker-docker] sweep skipped:', error instanceof Error ? error.message.slice(0, 160) : String(error).slice(0, 160))
      }
    }
  }
}
