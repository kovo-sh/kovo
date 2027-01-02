import { registerLabAdoptionSource } from '../../boundary/transport/canary-broker-egress-capture.ts'
import { resolveSafetyConfig } from '../../core/config/index.ts'
import {
  ContainerSupervisor,
  getSharedContainerSupervisor,
} from '../sandbox/container-supervisor.ts'
import type { LabLaunchProfile, LabPrimaryData } from './lab-launch-profile.ts'
import { profileIn } from './lab-machine.ts'
import type {
  LabContainerStore,
  LabRecoveryResult,
  PersistedLabContainerRef,
} from '../sandbox/container-supervisor.ts'
import {
  DEFAULT_UNPRIVILEGED_LAB_USER,
  listDockerSqliteFiles,
  validateLabRunId,
  waitForHealthCheck,
  writeLabProxyTarget,
} from '../../lab-proxy.ts'
import type { DockerRunner } from '../../lab-proxy.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import { LAB_PRIMARY_DEFAULT_MEMORY_BYTES } from '../../run-safety-budgets.ts'
import { labDataVolumeName } from './lab-proxy-container-args.ts'
import { LAB_LABELS, assertSafeLabNamedVolumeMount } from './lab-proxy-spec.ts'
import type { LabConfig, LabServiceSpec } from './lab-proxy-spec.ts'
import { recoverSqlLogArms } from './target-log-sql-arm.ts'
import { removeLeftLabCopies } from './lab-copy-ledger.ts'
import { withLabExclusiveLease } from './lab-exclusive-lease.ts'
import { applyUnifiedDiffToDirectory } from './lab-runner-repo-sandbox.ts'
import type {
  LabRunnerOptions,
  LabTargetHandle,
  LaunchedLabService,
  LaunchLabServiceParams,
} from './lab-runner-types.ts'
import type { LabRunId } from '../../../shared/brands.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { labRunIds, textOf } from '../../core/ids/lab-ids.ts'
import {
  type LabPatchRebuildOutcome,
  type LabPatchRebuildPlan,
  type LabVolumeCloneSwap,
  rebuildLabWithPatch,
} from './lab-seed-orchestrator.ts'

/**
 * Typed refusal: the local lab needs Docker verbs (networks, volumes, image builds) that a socket
 * proxy (compose `docker-proxy`: `NETWORKS/VOLUMES/BUILD: "0"`) denies, so it runs only against a local
 * `unix:///` daemon socket (the `lab` role of `container-engine-runner.ts` admits nothing else). Thrown up
 * front instead of failing mid-boot.
 */
export class LabRequiresHostDockerError extends Error {
  readonly code = 'LAB_REQUIRES_HOST_DOCKER'
  readonly dockerHost: string

  constructor(dockerHost: string) {
    super(
      `Local-lab app runner requires a host Docker daemon on a local unix:/// socket, but DOCKER_HOST is ` +
        `${dockerHost} (the lab needs network/volume/build verbs a socket proxy denies; LAB_REQUIRES_HOST_DOCKER).`,
    )
    this.name = 'LabRequiresHostDockerError'
    this.dockerHost = dockerHost
  }
}

/**
 * Gate for scanning a lab that already runs. Launches no lab containers, so it stays valid under the compose
 * `docker-proxy` topology (`kovo scan --origin ...`).
 */
export function assertLocalLabAllowed(environment: string): void {
  if (environment !== 'local-lab') {
    throw new Error(
      `Local-lab app runner is forbidden on "${environment}" projects. Requires project.environment === 'local-lab'.`,
    )
  }
}

/**
 * Gate for paths that launch lab containers (networks, volumes, image builds). Refuses every
 * non-`unix:///` DOCKER_HOST.
 */
export function assertLabRunnerAllowed(environment: string): void {
  assertLocalLabAllowed(environment)
  const { dockerHost } = resolveSafetyConfig()
  if (dockerHost !== null && !dockerHost.startsWith('unix:///'))
    throw new LabRequiresHostDockerError(dockerHost)
}

export type LabPrimaryVolume = LabPrimaryData & { readonly kind: 'volume' }

/** Facade-owned primary data-volume operations (the launch profile lives in the facade). */
export interface LabPrimaryVolumePort {
  /** Re-points the run's primary at `data` (the next primary launch mounts its volume). */
  readonly repoint: (runId: LabRunId, data: LabPrimaryData) => void
  /**
   * Creates a fresh labelled data volume holding a copy of `fromVolume`, made by an unprivileged `--network none`
   * helper on `imageName`; returns the primary data that mounts it. Removes its own volume on failure.
   */
  readonly clone: (
    runId: LabRunId,
    data: LabPrimaryVolume,
    fromVolume: string,
    imageName: string,
    signal: AbortSignal | undefined,
  ) => Promise<LabPrimaryVolume>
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
  /** Starts the previous container again and waits until it answers, or stops the lab. */
  resumePrevious(): Promise<void>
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
  runId: LabRunId,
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
  lab: LabRunId,
  data: LabPrimaryVolume,
  swap: LabPatchSwap,
  signal: AbortSignal | undefined,
): LabVolumeCloneSwap {
  const runId = textOf(lab)
  const activeRun = () => {
    const state = ctx.supervisor.getActiveRun(lab)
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
        ...(await ctx.volumes.clone(lab, data, from, swap.prevImage, signal)),
        baselineVolume,
      }
      activeRun().volumes.push(clone.volumeName)
      ctx.supervisor.persistState(runId)
      return clone.volumeName
    },
    rebuild: async volume => {
      if (clone?.volumeName !== volume)
        throw new Error(`Lab patch rebuild: volume ${volume} is not the fresh clone.`)
      ctx.volumes.repoint(lab, clone)
      try {
        await swap.swapContainer()
      } catch (err) {
        ctx.volumes.repoint(lab, data)
        throw err
      }
    },
    resume: swap.resumePrevious,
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
  protected readonly listSqliteFiles: DbPlantExecutor['listSqliteFiles']
  protected readonly stateDir: string
  protected readonly env: NodeJS.ProcessEnv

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
    this.listSqliteFiles = options.listSqliteFiles ?? listDockerSqliteFiles
    this.env = options.env ?? this.supervisor.env
    this.stateDir = options.stateDir ?? this.supervisor.stateDir
  }

  /** The lab the run booted itself (never an adopted one). */
  getTarget(runId: string): LabTargetHandle | undefined {
    return this.targetOf(this.ownLabOf(runId))
  }

  /** What the lab started under `lab` serves now. */
  protected targetOf(lab: LabRunId): LabTargetHandle | undefined {
    return this.supervisor.getActiveRun(lab)?.handle as LabTargetHandle | undefined
  }

  /** The lab a patch of the run is tried on: its own, else the one it adopted. */
  getBackingTarget(runId: string): LabTargetHandle | undefined {
    return this.targetOf(this.labOf(runId))
  }

  /** Stops the run's lab, a boot under way included, and lets go of all the run holds besides it. */
  abstract stopLabTarget(runId: string): Promise<void>

  /** Scan run id -> the lab run (a CLI boot id) whose target it adopted; dropped when either run's lab stops. */
  protected readonly adoptedLabTargets = new Map<string, LabRunId>()

  /**
   * How the callback checks and sensors ask which lab backs a scan: they read these adoptions, never a copy. They know a lab
   * by the text its callbacks are signed with.
   */
  protected readonly adoptionSource = registerLabAdoptionSource({
    labOf: runId => textOf(this.labOf(runId)),
    adoptersOf: signed => {
      const lab = labRunIds.of(signed)
      return this.adoptersOf(lab).filter(runId => this.labOf(runId) === lab)
    },
  })

  /** Bind the lab booted under `bootRunId` to `runId`: its logs, topology, sensors, forks and patch trials; never its stop. */
  adoptLabTarget(runId: string, bootRunId: string): void {
    this.adoptedLabTargets.set(runId, this.ownLabOf(bootRunId))
  }

  /** The lab that backs `runId`: its own active one, else the one it adopted, else its own id (nothing is stored there). */
  protected labOf(runId: string): LabRunId {
    const own = this.ownLabOf(runId)
    if (this.supervisor.getActiveRun(own)) return own
    const adopted = this.adoptedLabTargets.get(runId)
    return adopted !== undefined && this.supervisor.getActiveRun(adopted) ? adopted : own
  }

  /** The lab `runId` itself boots or stops: an adopter must never end the lab it adopted. */
  protected ownLabOf(runId: string): LabRunId {
    return labRunIds.of(runId)
  }

  /** What the lab, or its boot, was launched with (FS sentinels + `t=0` boot origins); reused by patch rebuilds. */
  protected profileOf(labRunId: LabRunId): LabLaunchProfile | undefined {
    return profileIn(this.supervisor.labs.read(textOf(labRunId)))
  }

  /** The runs that adopted `lab`: what they bind serves that lab's forks. */
  protected adoptersOf(lab: LabRunId): readonly string[] {
    return [...this.adoptedLabTargets].flatMap(([run, boot]) => (boot === lab ? [run] : []))
  }

  /** Either run's lab stopped, so neither is bound to the other. */
  protected forgetAdoptions(runId: string): void {
    const lab = this.ownLabOf(runId)
    for (const [adopter, booted] of this.adoptedLabTargets)
      if (adopter === runId || booted === lab) this.adoptedLabTargets.delete(adopter)
  }

  listTargets(): LabTargetHandle[] {
    return this.supervisor.listActiveRuns().map(s => s.handle as LabTargetHandle)
  }

  protected abstract launchServiceContainer(
    params: LaunchLabServiceParams,
  ): Promise<LaunchedLabService>

  /** Facade-owned primary data-volume operations a volume-backed patch rebuild needs. */
  protected abstract readonly primaryVolumes: LabPrimaryVolumePort

  /**
   * Apply `patchDiff` and swap the run's lab container under the per-run lab exclusivity lease, so no Verify-Fix
   * retest can replay mid-swap. Reentrant: a Gate-6 trial already holding the lease (apply → retest → rollback)
   * rebuilds without re-queueing, and Verify-Fix retests stay blocked until its rollback completes. The lease goes by the
   * id of the run that asks, as theirs does; what is rebuilt is the lab that backs it, adopted or its own.
   *
   * Seeded state goes through the one {@link rebuildLabWithPatch} path: a seed-bound primary is `volume`-backed by
   * default, is quiesced, and the patched container boots on a fresh clone of the run's frozen pre-patch baseline
   * volume (seeded object ids survive; a previous trial's writes never leak into a rollback); a failed swap discards
   * the clone and restarts the previous container. An unseeded `tmpfs` primary resets with its container (reported as
   * `lab.patch_rebuild.state_reset`).
   */
  async rebuildWithPatch(
    askingRunId: string,
    patchDiff: string,
    signal?: AbortSignal,
  ): Promise<LabTargetHandle> {
    assertLocalLabAllowed('local-lab')
    validateLabRunId(askingRunId)
    const lab = this.labOf(askingRunId)
    const runId = textOf(lab)
    return withLabExclusiveLease(
      askingRunId,
      'patch_trial',
      async () => {
        const state = this.supervisor.getActiveRun(lab)
        if (!state) {
          throw new Error(`No active local-lab target found for run ${runId}.`)
        }

        applyUnifiedDiffToDirectory(state.handle.sanitizedRepoDir, patchDiff)

        const prevContainer = state.handle.containerName
        const prevImage = state.handle.imageName
        const prevContainerId = state.containerIds[state.containerNames.indexOf(prevContainer)]
        const prevBuiltImage = state.builtImages.includes(prevImage) ? prevImage : undefined
        const data = state.profile.primaryData

        const untilHealthy = (abort: AbortSignal | undefined) =>
          waitForHealthCheck(
            state.handle.origin,
            state.handle.healthPath,
            state.labConfig.healthTimeoutMs ?? 30_000,
            { kind: 'target', startedAtMs: Date.now() },
            abort,
          )

        let launched: LaunchedLabService | undefined
        /** Launch the patched primary + health-gate it; a failed health gate removes the new container. */
        const swapContainer = async (): Promise<void> => {
          const next = await this.launchServiceContainer({
            runId: lab,
            profile: state.profile,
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
            await untilHealthy(signal)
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
          // From here on the patched app is what the lab serves, whatever fails next.
          next.recordLaunch()
          launched = next
          const prevIndex = state.containerNames.indexOf(prevContainer)
          state.containerNames = state.containerNames.filter(c => c !== prevContainer)
          state.containerNames.push(next.containerName)
          if (prevIndex >= 0) state.containerIds.splice(prevIndex, 1)
          state.containerIds.push(next.containerId)
          state.volumes.push(...next.volumes)
          if (next.builtImage) state.builtImages.push(next.imageName)

          state.handle = {
            ...state.handle,
            targetId: `${runId}:${next.containerName}`,
            containerName: next.containerName,
            containerNames: [...state.containerNames],
            containerIp: next.containerIp,
            imageName: next.imageName,
            startedAt: Date.now(),
          }
        }

        let retired: Promise<unknown> | undefined
        const retirePrevious = async (): Promise<void> => {
          await (retired ??= this.supervisor.removeContainerAndRow(
            state.storage,
            runId,
            prevContainer,
          ))
        }
        /** Start the previous app again. A lab whose app does not come back is stopped: it must not be listed as running. */
        const resumePrevious = async (): Promise<void> => {
          try {
            await this.docker(
              ['start', prevContainer],
              AbortSignal.timeout(LAB_PATCH_RESUME_TIMEOUT_MS),
            )
            await untilHealthy(undefined) // not the caller's signal, which may be why the patch failed
          } catch (err) {
            const [stopped] = await Promise.allSettled([this.stopLabTarget(runId)])
            throw stopped.status === 'rejected'
              ? new AggregateError(
                  [err, stopped.reason],
                  `${String(err)}; ${String(stopped.reason)}`,
                )
              : err
          }
        }
        const swap: LabPatchSwap = {
          prevContainer,
          prevImage,
          swapContainer,
          retirePrevious,
          resumePrevious,
        }
        const outcome = await rebuildLabWithPatch(
          patchRebuildPlan(
            { docker: this.docker, supervisor: this.supervisor, volumes: this.primaryVolumes },
            lab,
            data,
            swap,
            signal,
          ),
        )
        if (!launched) throw new Error(`Lab patch rebuild for run ${runId} launched no container.`)
        reportPatchRebuild(state.storage, runId, data, outcome)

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

  /**
   * Clean idempotent startup hook for server boot: reaps orphaned containers before resuming runs, then restores every
   * live DB server whose statement log a dead process left armed (`recoverSqlLogArms`). The private copies a dead process
   * left go beside that: their gate takes one request at a time, and the server does not wait for its turn.
   */
  async recoverOnStartup(
    storage?: LabContainerStore,
    options?: {
      includeLiveOwners?: boolean
      persistedContainers?: ReadonlyArray<PersistedLabContainerRef>
    },
  ): Promise<LabRecoveryResult[]> {
    void removeLeftLabCopies(this.stateDir)
    const reaped = this.supervisor.ensureStartupRecovery(storage, options)
    await Promise.allSettled([reaped]) // its failure is the caller's, after the DB servers got their settings back
    await recoverSqlLogArms(
      {
        run: (argv, signal) => this.docker([...argv], signal),
        listSqliteFiles: this.listSqliteFiles,
        readSession: { kind: 'startup_one_shot' },
      },
      this.stateDir,
    )
    return reaped
  }

  reapSyncAll(): void {
    this.supervisor.reapSyncAll()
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
