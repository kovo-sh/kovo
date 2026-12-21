import { isLocalLabAllowed, resolveSafetyConfig } from '../../core/config/index.ts'
import {
  ContainerSupervisor,
  getSharedContainerSupervisor,
} from '../sandbox/container-supervisor.ts'
import type {
  LabContainerStore,
  LabReclaimResult,
  LabRecoveryResult,
  PersistedLabContainerRef,
} from '../sandbox/container-supervisor.ts'
import {
  DEFAULT_UNPRIVILEGED_LAB_USER,
  validateLabRunId,
  waitForHealthCheck,
  writeLabProxyTarget,
} from '../../lab-proxy.ts'
import type { DockerRunner } from '../../lab-proxy.ts'
import { z } from 'zod'
import {
  LAB_BOOT_LOG_TAIL_LINES,
  LAB_PRIMARY_DEFAULT_MEMORY_BYTES,
} from '../../run-safety-budgets.ts'
import {
  LAB_EXIT_DIAGNOSTIC_BYTES,
  LAB_EXIT_INSPECT_TIMEOUT_MS,
  LAB_EXIT_LOG_BYTES,
  LAB_UNIVERSE_WARM_STANDBY_FORKS,
} from '../../core/budgets/run-safety-budgets-lab.ts'
import { createLabUniversePort } from './lab-universe-pool.ts'
import * as logSanitizer from './log-sanitizer.ts'
import type { LogSanitizerPort } from '../../core/ports/kovo-scan-runtime-logs.ts'
import { labDataVolumeName } from './lab-proxy-container-args.ts'
import { LAB_LABELS, assertSafeLabNamedVolumeMount } from './lab-proxy-spec.ts'
import type { LabConfig, LabServiceSpec } from './lab-proxy-spec.ts'
import { withLabExclusiveLease } from './lab-exclusive-lease.ts'
import { applyUnifiedDiffToDirectory } from './lab-runner-repo-sandbox.ts'
import type {
  LabRunnerOptions,
  LabTargetHandle,
  LaunchedLabService,
  LaunchLabServiceParams,
  LabUniversePort,
} from './lab-runner-types.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  type LabPatchRebuildOutcome,
  type LabPatchRebuildPlan,
  type LabVolumeCloneSwap,
  rebuildLabWithPatch,
} from './lab-seed-orchestrator.ts'

/** Compose socket-proxy service host (README topology: `DOCKER_HOST=tcp://docker-proxy:2375`). */
const COMPOSE_DOCKER_PROXY_HOST = 'docker-proxy'

/**
 * Typed refusal: the local lab needs Docker verbs (networks, volumes, image builds) that the
 * compose `docker-proxy` allowlist denies (`NETWORKS/VOLUMES/BUILD: "0"`), so it must run against
 * a host Docker daemon. Thrown up front instead of failing mid-boot on a proxy 403.
 */
export class LabRequiresHostDockerError extends Error {
  readonly code = 'LAB_REQUIRES_HOST_DOCKER'
  readonly dockerHost: string

  constructor(dockerHost: string) {
    super(
      `Local-lab app runner requires a host Docker daemon, but DOCKER_HOST (${dockerHost}) targets the compose ` +
        'docker-proxy, whose allowlist denies the network/volume/build verbs the lab needs (LAB_REQUIRES_HOST_DOCKER).',
    )
    this.name = 'LabRequiresHostDockerError'
    this.dockerHost = dockerHost
  }
}

/** True when `DOCKER_HOST` is a TCP/HTTP endpoint on the compose `docker-proxy` service host. */
export function dockerHostTargetsComposeProxy(dockerHost: string | null): boolean {
  const host = dockerHost?.trim().match(/^(?:tcp|https?):\/\/(?:[^@/?#]*@)?([^/:?#]+)/i)?.[1]
  return host?.toLowerCase() === COMPOSE_DOCKER_PROXY_HOST
}

function assertLocalLabEnvironment(environment: string): void {
  if (environment !== 'local-lab') {
    throw new Error(
      `Local-lab app runner is forbidden on "${environment}" projects. Requires project.environment === 'local-lab'.`,
    )
  }
}

function assertLocalLabOptIn(): void {
  if (!isLocalLabAllowed()) {
    throw new Error('Local-lab app runner requires KOVO_ALLOW_LOCAL_LAB=1.')
  }
}

/**
 * Local-lab opt-in for scanning operator-run loopback/private origins. Launches no lab containers, so
 * it stays valid under the compose `docker-proxy` topology (`kovo scan --local-lab --origin ...`).
 */
export function assertLocalLabAllowed(environment: string): void {
  assertLocalLabEnvironment(environment)
  assertLocalLabOptIn()
}

/**
 * Gate for paths that launch lab containers (networks, volumes, image builds). Refuses the compose
 * `docker-proxy` before (and regardless of) the KOVO_ALLOW_LOCAL_LAB opt-in: the proxy cannot serve the lab.
 */
export function assertLabRunnerAllowed(environment: string): void {
  assertLocalLabEnvironment(environment)
  const { dockerHost } = resolveSafetyConfig()
  if (dockerHost && dockerHostTargetsComposeProxy(dockerHost))
    throw new LabRequiresHostDockerError(dockerHost)
  assertLocalLabOptIn()
}

/**
 * Where a run's primary service writes its DB state, recorded at primary launch. `volume` = per-run named volume
 * (`baselineVolume` is the frozen pre-patch volume once a patch rebuild ran); `tmpfs` = ephemeral data dir (dies with
 * its container); `none` = the primary holds no DB state (sidecar DBs are never swapped by a patch rebuild).
 */
export type LabPrimaryData =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'volume'
      readonly volumeName: string
      readonly volumeNonce: string
      readonly dataDir: string
      readonly baselineVolume: string | null
      /** Non-root uid:gid the primary runs as: it owns the volume's data, so a clone copies it as the same user. */
      readonly user: string
    }
  | { readonly kind: 'tmpfs'; readonly dataDir: string }

export type LabPrimaryVolume = LabPrimaryData & { readonly kind: 'volume' }

/** Facade-owned primary data-volume operations (the launch profile lives in the facade). */
export interface LabPrimaryVolumePort {
  /** Re-points the run's primary at `data` (the next primary launch mounts its volume). */
  repoint(runId: string, data: LabPrimaryData): void
  /**
   * Creates a fresh labelled data volume holding a copy of `fromVolume`, made by an unprivileged `--network none`
   * helper on `imageName`; returns the primary data that mounts it. Removes its own volume on failure.
   */
  clone(
    runId: string,
    data: LabPrimaryVolume,
    fromVolume: string,
    imageName: string,
    signal: AbortSignal | undefined,
  ): Promise<LabPrimaryVolume>
}

interface LabPatchContext {
  readonly docker: DockerRunner
  readonly supervisor: ContainerSupervisor
  readonly volumes: LabPrimaryVolumePort
}

/** The runner-side swap steps every patch-rebuild plan shares. */
interface LabPatchSwap {
  readonly prevContainer: string
  readonly prevImage: string
  /** Launches + health-gates the patched primary; removes its own container on failure. */
  swapContainer(): Promise<void>
  /** Removes the previous container (idempotent). */
  retirePrevious(): Promise<void>
}

/** Wall-clock bound on restarting the previous container after a failed patch swap (caller signal may be aborted). */
const LAB_PATCH_RESUME_TIMEOUT_MS = 30_000
/** Wall-clock bound on best-effort removal of a superseded patch image / volume. */
const LAB_PATCH_ARTIFACT_RM_TIMEOUT_MS = 5_000

/** Patch-rebuild telemetry on the run's event stream (the active run keeps the boot `Store` as its container store). */
function patchRebuildEvent(
  storage: LabContainerStore | undefined,
  runId: string,
  kind: string,
  message: string,
  detail: Record<string, unknown>,
): void {
  if (storage && 'event' in storage && typeof storage.event === 'function')
    storage.event(runId, kind, message, detail)
}

/** Maps the primary's data backing onto the one {@link rebuildLabWithPatch} plan. */
function patchRebuildPlan(
  ctx: LabPatchContext,
  runId: string,
  data: LabPrimaryData,
  swap: LabPatchSwap,
  signal: AbortSignal | undefined,
): LabPatchRebuildPlan {
  switch (data.kind) {
    case 'volume':
      return { kind: 'volume_clone', swap: volumeCloneSwap(ctx, runId, data, swap, signal) }
    case 'tmpfs':
    case 'none':
      return { kind: 'container_swap', data: data.kind, rebuild: swap.swapContainer }
    default:
      return assertNever(data, 'Unhandled lab primary data')
  }
}

function volumeCloneSwap(
  ctx: LabPatchContext,
  runId: string,
  data: LabPrimaryVolume,
  swap: LabPatchSwap,
  signal: AbortSignal | undefined,
): LabVolumeCloneSwap {
  const activeRun = () => {
    const state = ctx.supervisor.getActiveRun(runId)
    if (!state) throw new Error(`No active local-lab target found for run ${runId}.`)
    return state
  }
  const baselineVolume = data.baselineVolume ?? data.volumeName
  let clone: LabPrimaryVolume | undefined
  return {
    liveVolume: data.volumeName,
    baselineVolume: data.baselineVolume,
    quiesce: async () => {
      await ctx.docker(['stop', swap.prevContainer], signal)
    },
    cloneVolume: async from => {
      clone = {
        ...(await ctx.volumes.clone(runId, data, from, swap.prevImage, signal)),
        baselineVolume,
      }
      activeRun().volumes.push(clone.volumeName)
      ctx.supervisor.persistState(runId)
      return clone.volumeName
    },
    rebuild: async volume => {
      if (clone?.volumeName !== volume)
        throw new Error(`Lab patch rebuild: volume ${volume} is not the fresh clone.`)
      ctx.volumes.repoint(runId, clone)
      try {
        await swap.swapContainer()
      } catch (err) {
        ctx.volumes.repoint(runId, data)
        throw err
      }
    },
    resume: async () => {
      await ctx.docker(
        ['start', swap.prevContainer],
        AbortSignal.timeout(LAB_PATCH_RESUME_TIMEOUT_MS),
      )
    },
    retirePrevious: swap.retirePrevious,
    removeVolume: async volume => {
      const { volumes: retained } = await ctx.supervisor.cleanupDockerArtifacts({
        runId,
        volumes: [volume],
      })
      // A volume Docker refused to drop stays tracked, so run teardown reaps it.
      const state = activeRun()
      if (retained.length === 0) state.volumes = state.volumes.filter(v => v !== volume)
      ctx.supervisor.persistState(runId)
    },
  }
}

/** Patch-rebuild telemetry: the seeded-state outcome of the swap on the run's event stream. */
function reportPatchRebuild(
  storage: LabContainerStore | undefined,
  runId: string,
  data: LabPrimaryData,
  outcome: LabPatchRebuildOutcome,
): void {
  switch (outcome.kind) {
    case 'volume_cloned':
      patchRebuildEvent(
        storage,
        runId,
        'lab.patch_rebuild.volume_cloned',
        'Patched primary boots on a clone of the pre-patch DB volume',
        {
          baselineVolume: outcome.baselineVolume,
          volume: outcome.volume,
          discardedVolume: outcome.discardedVolume,
        },
      )
      return
    case 'state_reset':
      patchRebuildEvent(
        storage,
        runId,
        'lab.patch_rebuild.state_reset',
        'Unseeded primary DB state is tmpfs-backed and resets on the patch swap',
        { dataDir: data.kind === 'tmpfs' ? data.dataDir : null },
      )
      return
    case 'stateless':
      return
    default:
      assertNever(outcome, 'Unhandled lab patch rebuild outcome')
  }
}

/** Shared LabRunner state, patch rebuild, and supervisor delegation; launch/start live in the facade. */
export abstract class LabRunnerBase {
  readonly supervisor: ContainerSupervisor
  protected readonly docker: DockerRunner
  protected readonly stateDir: string
  protected readonly env: NodeJS.ProcessEnv
  /** Run-scoped forkable DB universes; dropped before the run's containers stop (`lab-universe-pool.ts`). */
  readonly universePort: LabUniversePort = createLabUniversePort({
    standby: LAB_UNIVERSE_WARM_STANDBY_FORKS,
  })

  constructor(options: LabRunnerOptions = {}) {
    if (options.supervisor) {
      this.supervisor = options.supervisor
    } else if (
      options.docker ||
      options.stateDir ||
      options.env ||
      options.ownerPid !== undefined
    ) {
      this.supervisor = new ContainerSupervisor({
        docker: options.docker,
        stateDir: options.stateDir,
        env: options.env,
        ownerPid: options.ownerPid,
      })
    } else {
      this.supervisor = getSharedContainerSupervisor()
    }
    this.docker = options.docker ?? this.supervisor.docker
    this.env = options.env ?? this.supervisor.env
    this.stateDir = options.stateDir ?? this.supervisor.stateDir
  }

  getTarget(runId: string): LabTargetHandle | undefined {
    return this.supervisor.getActiveRun(runId)?.handle as LabTargetHandle | undefined
  }

  /** Scan run id -> the lab run (a CLI boot id) whose target it adopted; dropped when either run's lab stops. */
  private readonly adoptedLabTargets = new Map<string, string>()

  /** Bind the lab booted under `bootRunId` to `runId`'s target logs (`labLogRunIdFor`); never its lifecycle. */
  adoptLabTarget(runId: string, bootRunId: string): void {
    this.adoptedLabTargets.set(runId, bootRunId)
  }

  /** The lab run whose target backs `runId`'s logs: its own active lab, else the adopted one, else undefined. */
  protected labLogRunIdFor(runId: string): string | undefined {
    if (this.supervisor.getActiveRun(runId)) return runId
    const adopted = this.adoptedLabTargets.get(runId)
    return adopted !== undefined && this.supervisor.getActiveRun(adopted) ? adopted : undefined
  }

  listTargets(): LabTargetHandle[] {
    return this.supervisor.listActiveRuns().map(s => s.handle as LabTargetHandle)
  }

  protected abstract launchServiceContainer(
    params: LaunchLabServiceParams,
  ): Promise<LaunchedLabService>

  /** Where the run's primary writes DB state (recorded by the facade at primary launch). */
  protected abstract primaryDataOf(runId: string): LabPrimaryData

  /** Facade-owned primary data-volume operations a volume-backed patch rebuild needs. */
  protected abstract readonly primaryVolumes: LabPrimaryVolumePort

  /**
   * Apply `patchDiff` and swap the run's lab container under the per-run lab exclusivity lease, so no Verify-Fix
   * retest can replay mid-swap. Reentrant: a Gate-6 trial already holding the lease (apply → retest → rollback)
   * rebuilds without re-queueing, and Verify-Fix retests stay blocked until its rollback completes.
   *
   * Seeded state goes through the one {@link rebuildLabWithPatch} path: a seed-bound primary is `volume`-backed by
   * default, is quiesced, and the patched container boots on a fresh clone of the run's frozen pre-patch baseline
   * volume (seeded object ids survive; a previous trial's writes never leak into a rollback); a failed swap discards
   * the clone and restarts the previous container. An unseeded `tmpfs` primary resets with its container (reported as
   * `lab.patch_rebuild.state_reset`).
   */
  async rebuildWithPatch(
    runId: string,
    patchDiff: string,
    signal?: AbortSignal,
  ): Promise<LabTargetHandle> {
    assertLocalLabAllowed('local-lab')
    validateLabRunId(runId)
    return withLabExclusiveLease(
      runId,
      'patch_trial',
      async () => {
        const state = this.supervisor.getActiveRun(runId)
        if (!state) {
          throw new Error(`No active local-lab target found for run ${runId}.`)
        }

        applyUnifiedDiffToDirectory(state.handle.sanitizedRepoDir, patchDiff)

        const prevContainer = state.handle.containerName
        const prevImage = state.handle.imageName
        const prevContainerId = state.containerIds[state.containerNames.indexOf(prevContainer)]
        const prevBuiltImage = state.builtImages.includes(prevImage) ? prevImage : undefined
        const data = this.primaryDataOf(runId)

        let launched: LaunchedLabService | undefined
        /** Launch the patched primary + health-gate it; a failed health gate removes the new container. */
        const swapContainer = async (): Promise<void> => {
          const next = await this.launchServiceContainer({
            runId,
            networkName: state.handle.networkName,
            sanitizedRepoDir: state.handle.sanitizedRepoDir,
            service: state.primaryService,
            labConfig: state.labConfig,
            isPrimary: true,
            storage: state.storage,
            signal,
          })
          writeLabProxyTarget(state.proxyDir, next.containerName, state.handle.internalPort)
          try {
            await waitForHealthCheck(
              state.handle.origin,
              state.handle.healthPath,
              state.labConfig.healthTimeoutMs ?? 30_000,
              Date.now(),
              signal,
            )
          } catch (err) {
            writeLabProxyTarget(state.proxyDir, prevContainer, state.handle.internalPort)
            this.supervisor.markContainerOrphaned(state.storage, runId, next.containerName)
            await this.supervisor.removeContainerAndRow(state.storage, runId, next.containerName)
            await this.supervisor.cleanupDockerArtifacts({
              runId,
              volumes: next.volumes,
              images: next.builtImage ? [next.imageName] : [],
            })
            throw err
          }
          launched = next
        }

        let retired: Promise<unknown> | undefined
        const retirePrevious = async (): Promise<void> => {
          await (retired ??= this.supervisor.removeContainerAndRow(
            state.storage,
            runId,
            prevContainer,
          ))
        }
        const swap: LabPatchSwap = { prevContainer, prevImage, swapContainer, retirePrevious }
        const outcome = await rebuildLabWithPatch(
          patchRebuildPlan(
            { docker: this.docker, supervisor: this.supervisor, volumes: this.primaryVolumes },
            runId,
            data,
            swap,
            signal,
          ),
        )
        if (!launched) throw new Error(`Lab patch rebuild for run ${runId} launched no container.`)
        reportPatchRebuild(state.storage, runId, data, outcome)

        const prevIndex = state.containerNames.indexOf(prevContainer)
        state.containerNames = state.containerNames.filter(c => c !== prevContainer)
        state.containerNames.push(launched.containerName)
        if (prevIndex >= 0) state.containerIds.splice(prevIndex, 1)
        state.containerIds.push(launched.containerId)
        state.volumes.push(...launched.volumes)
        if (launched.builtImage) state.builtImages.push(launched.imageName)

        state.handle = {
          ...state.handle,
          targetId: `${runId}:${launched.containerName}`,
          containerName: launched.containerName,
          containerNames: [...state.containerNames],
          containerIp: launched.containerIp,
          imageName: launched.imageName,
          startedAt: Date.now(),
        }

        await retirePrevious()
        if (prevBuiltImage && prevBuiltImage !== launched.imageName) {
          state.builtImages = state.builtImages.filter(i => i !== prevBuiltImage)
          await this.docker(
            ['image', 'rm', '--force', prevBuiltImage],
            AbortSignal.timeout(LAB_PATCH_ARTIFACT_RM_TIMEOUT_MS),
          ).catch(() => undefined)
        }
        state.containerIds = state.containerIds.filter(id => id !== prevContainerId)
        this.supervisor.persistState(runId)

        return state.handle as LabTargetHandle
      },
      signal,
    )
  }

  reclaimPersisted(
    containers: ReadonlyArray<PersistedLabContainerRef>,
    storage?: LabContainerStore,
  ): Promise<LabReclaimResult> {
    return this.supervisor.reclaimPersisted(containers, storage)
  }

  recover(runId: string, storage?: LabContainerStore): Promise<LabRecoveryResult> {
    return this.supervisor.recover(runId, storage)
  }

  recoverAll(
    storage?: LabContainerStore,
    options?: {
      includeLiveOwners?: boolean
      persistedContainers?: ReadonlyArray<PersistedLabContainerRef>
    },
  ): Promise<LabRecoveryResult[]> {
    return this.supervisor.recoverAll(storage, options)
  }

  /** Clean idempotent startup hook for server boot: reaps orphaned containers before resuming runs. */
  recoverOnStartup(
    storage?: LabContainerStore,
    options?: {
      includeLiveOwners?: boolean
      persistedContainers?: ReadonlyArray<PersistedLabContainerRef>
    },
  ): Promise<LabRecoveryResult[]> {
    return this.supervisor.ensureStartupRecovery(storage, options)
  }

  reapSyncAll(): void {
    this.supervisor.reapSyncAll()
  }

  async stopLabTarget(runId: string): Promise<void> {
    try {
      await this.universePort.disposeRun(runId).finally(() => this.supervisor.stopRun(runId))
    } finally {
      for (const [adopter, booted] of this.adoptedLabTargets)
        if (adopter === runId || booted === runId) this.adoptedLabTargets.delete(adopter)
    }
  }

  async stopAll(): Promise<void> {
    try {
      await this.universePort.disposeAll().finally(() => this.supervisor.stopAll())
    } finally {
      this.adoptedLabTargets.clear()
    }
  }
}

/**
 * Creates one fresh labelled local volume per compose-declared stack-private mount (pushed onto `volumes` as soon as
 * it exists, so the caller's run-scoped cleanup removes it) and returns the `--mount` args. A mount onto the DB data
 * dir the lab already provisions (`overlayTargets`) IS lowered by that per-run overlay, so it is never double-mounted.
 *
 * A fresh volume's root inherits the image's ownership of `target` (or `root:root 0755` when the image lacks it), so
 * it is writable only by an image-declared user. Under the lab-substituted {@link DEFAULT_UNPRIVILEGED_LAB_USER} (the
 * image wants root) no image path can be owned by it: a writable mount is lowered to a tmpfs owned by that uid:gid
 * instead (bounded by the container's registered memory limit, since tmpfs pages are charged to the writer's cgroup).
 */
export async function provisionLabNamedVolumes(
  docker: DockerRunner,
  input: {
    readonly runId: string
    readonly service: LabServiceSpec
    /** Resolved non-root `uid:gid` the service container runs as. */
    readonly containerUser: string
    readonly overlayTargets: readonly string[]
    readonly volumes: string[]
    readonly signal: AbortSignal | undefined
  },
): Promise<string[]> {
  const { runId, service } = input
  const mountArgs: string[] = []
  const [uid, gid] = input.containerUser.split(':')
  for (const raw of service.namedVolumes ?? []) {
    const mount = assertSafeLabNamedVolumeMount(raw, service.name)
    if (input.overlayTargets.includes(mount.target)) continue
    if (!mount.readOnly && input.containerUser === DEFAULT_UNPRIVILEGED_LAB_USER) {
      mountArgs.push('--tmpfs', `${mount.target}:rw,nosuid,nodev,uid=${uid},gid=${gid},mode=0700`)
      continue
    }
    const volumeName = labDataVolumeName(runId, `${service.name}-${mount.name}`)
    await docker(
      [
        'volume',
        'create',
        '--label',
        `${LAB_LABELS.lab}=1`,
        '--label',
        `${LAB_LABELS.run}=${runId}`,
        '--label',
        `${LAB_LABELS.service}=${service.name}`,
        volumeName,
      ],
      input.signal,
    )
    input.volumes.push(volumeName)
    const readonly = mount.readOnly ? ',readonly' : ''
    mountArgs.push('--mount', `type=volume,source=${volumeName},target=${mount.target}${readonly}`)
  }
  return mountArgs
}

/**
 * Memory a lab service requests: the compose / service declaration, then `labConfig.memoryLimit`, else (primary only)
 * the registered all-in-one default {@link LAB_PRIMARY_DEFAULT_MEMORY_BYTES}; sidecars fall to the 512m launch default.
 */
export function labServiceMemoryRequest(
  service: Pick<LabServiceSpec, 'memoryLimit'>,
  labConfig: Pick<LabConfig, 'memoryLimit'>,
  isPrimary: boolean,
): string | undefined {
  const declared = service.memoryLimit ?? labConfig.memoryLimit
  return declared ?? (isPrimary ? `${LAB_PRIMARY_DEFAULT_MEMORY_BYTES / 1024 ** 2}m` : undefined)
}

const labContainerStateSchema = z.object({
  Status: z.string(),
  ExitCode: z.number(),
  OOMKilled: z.boolean(),
  Error: z.string().optional(),
  Health: z
    .object({
      Status: z.string(),
      Log: z
        .array(z.object({ ExitCode: z.number(), Output: z.string() }))
        .nullable()
        .optional(),
    })
    .nullable()
    .optional(),
})
type LabContainerState = z.infer<typeof labContainerStateSchema>

/**
 * Bounded, newline-aligned `docker logs --tail` excerpt of a failed lab container, redacted by the log-only sanitizer
 * (its env values are secrets; a sidecar's SQL literals are masked). `logs` merges stdout AND stderr; the live runner
 * bounds the read (`runEngineArgv` -> `runEngineArgvTail`). A failure is reported through the same sanitizer, never raw.
 */
async function labContainerExitLogs(
  docker: DockerRunner,
  containerName: string,
  lineSanitize: (sanitizer: LogSanitizerPort) => logSanitizer.LogLineSanitize,
): Promise<string> {
  let raw: string, env: readonly string[]
  try {
    const signal = AbortSignal.timeout(LAB_EXIT_INSPECT_TIMEOUT_MS)
    raw = await docker(['logs', '--tail', String(LAB_BOOT_LOG_TAIL_LINES), containerName], signal)
    env = await logSanitizer.labContainerEnvValues(docker, containerName, signal)
  } catch (logsErr) {
    const message = logsErr instanceof Error ? logsErr.message : String(logsErr)
    const failure = logSanitizer.createTargetLogSanitizer(logSanitizer.labEnvSecretSources([]))
    return `logs unavailable: ${failure.sanitizeServerChunk(message)}`
  }
  const sanitizer = logSanitizer.createTargetLogSanitizer(logSanitizer.labEnvSecretSources(env))
  const tail = logSanitizer.redactedLogTail(
    raw.trimEnd(),
    LAB_EXIT_LOG_BYTES,
    sanitizer,
    lineSanitize,
  )
  if (!tail.text) return 'logs: (empty)'
  const cut = tail.truncated
    ? `, truncated: last ${LAB_EXIT_LOG_BYTES} of ${tail.totalBytes} bytes`
    : ''
  return `logs(tail ${LAB_BOOT_LOG_TAIL_LINES}${cut}):\n${tail.text}`
}

/** The container's `State`, or the inspect failure (reported, never swallowed). */
async function inspectLabContainerState(
  docker: DockerRunner,
  containerName: string,
): Promise<{ kind: 'state'; state: LabContainerState } | { kind: 'unavailable'; detail: string }> {
  try {
    const raw = await docker(
      ['inspect', '--type', 'container', '--format', '{{json .State}}', containerName],
      AbortSignal.timeout(LAB_EXIT_INSPECT_TIMEOUT_MS),
    )
    return {
      kind: 'state',
      state: labContainerStateSchema.parse(JSON.parse(raw.trim()) as unknown),
    }
  } catch (inspectErr) {
    const message = inspectErr instanceof Error ? inspectErr.message : String(inspectErr)
    return { kind: 'unavailable', detail: `state unavailable: ${message}` }
  }
}

/** Status / exit code / OOM kill / engine error / last healthcheck output, byte-bounded with a truncation marker. */
function describeLabContainerState(state: LabContainerState): string {
  const parts = [
    `status=${state.Status}`,
    `exitCode=${state.ExitCode}`,
    `oomKilled=${state.OOMKilled}`,
  ]
  if (state.Error) parts.push(`error=${JSON.stringify(state.Error)}`)
  const lastProbe = state.Health?.Log?.at(-1)
  if (state.Health) parts.push(`health=${state.Health.Status}`)
  if (lastProbe)
    parts.push(
      `lastHealthcheck(exit=${lastProbe.ExitCode})=${JSON.stringify(lastProbe.Output.trim())}`,
    )
  const detail = parts.join(' ')
  const bytes = Buffer.from(detail, 'utf8')
  if (bytes.length <= LAB_EXIT_DIAGNOSTIC_BYTES) return detail
  return (
    `${bytes.subarray(0, LAB_EXIT_DIAGNOSTIC_BYTES).toString('utf8')}` +
    `… [truncated ${bytes.length - LAB_EXIT_DIAGNOSTIC_BYTES} bytes]`
  )
}

/**
 * Rewraps a lab container boot failure (an early exit or an HTTP discovery timeout of the primary) with the container's
 * `State` and a bounded `docker logs --tail` excerpt of its stdout + stderr, both read BEFORE the container is removed,
 * so a failure is never an opaque bridge-IP / probe error. An inspect or logs failure is reported, never swallowed.
 */
export async function withLabContainerExitDiagnostics(
  docker: DockerRunner,
  containerName: string,
  err: unknown,
): Promise<Error> {
  const message = err instanceof Error ? err.message : String(err)
  const inspected = await inspectLabContainerState(docker, containerName)
  const detail =
    inspected.kind === 'state' ? describeLabContainerState(inspected.state) : inspected.detail
  const logs = await labContainerExitLogs(docker, containerName, logSanitizer.serverLineSanitize)
  return new Error(`${message} (lab container ${containerName}: ${detail}; ${logs})`, {
    cause: err,
  })
}

/**
 * Appends every sidecar that is no longer running (crashed, OOM-killed, exited) — its state plus a bounded stdout +
 * stderr log tail — to a primary boot failure, so a dead DB / cache / worker is visible next to the primary's own
 * diagnostics. A running sidecar adds nothing; a sidecar whose state cannot be read is reported as such.
 */
export async function withLabSidecarExitDiagnostics(
  docker: DockerRunner,
  sidecarContainerNames: readonly string[],
  err: unknown,
): Promise<Error> {
  const message = err instanceof Error ? err.message : String(err)
  const notes: string[] = []
  for (const containerName of sidecarContainerNames) {
    const inspected = await inspectLabContainerState(docker, containerName)
    if (
      inspected.kind === 'state' &&
      inspected.state.Status === 'running' &&
      !inspected.state.OOMKilled
    )
      continue
    const detail =
      inspected.kind === 'state' ? describeLabContainerState(inspected.state) : inspected.detail
    notes.push(
      `(lab sidecar ${containerName}: ${detail}; ${await labContainerExitLogs(docker, containerName, logSanitizer.sqlLineSanitize)})`,
    )
  }
  if (notes.length === 0) return err instanceof Error ? err : new Error(message)
  return new Error(`${message} ${notes.join(' ')}`, { cause: err })
}
