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
import { validateLabRunId, waitForHealthCheck, writeLabProxyTarget } from '../../lab-proxy.ts'
import type { DockerRunner } from '../../lab-proxy.ts'
import { withLabExclusiveLease } from './lab-exclusive-lease.ts'
import { applyUnifiedDiffToDirectory } from './lab-runner-repo-sandbox.ts'
import type {
  LabRunnerOptions,
  LabTargetHandle,
  LaunchedLabService,
  LaunchLabServiceParams,
} from './lab-runner-types.ts'
import { assertNever } from '../../../shared/run-status.ts'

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
 * (carried across patch swaps); `tmpfs` = ephemeral data dir (dies with its container); `none` = the primary holds no
 * DB state (sidecar DBs are never swapped by a patch rebuild).
 */
export type LabPrimaryData =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'volume'
      readonly volumeName: string
      readonly volumeNonce: string
      readonly dataDir: string
    }
  | { readonly kind: 'tmpfs'; readonly dataDir: string }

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

/** Shared LabRunner state, patch rebuild, and supervisor delegation; launch/start live in the facade. */
export abstract class LabRunnerBase {
  readonly supervisor: ContainerSupervisor
  protected readonly docker: DockerRunner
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
    this.env = options.env ?? this.supervisor.env
    this.stateDir = options.stateDir ?? this.supervisor.stateDir
  }

  getTarget(runId: string): LabTargetHandle | undefined {
    return this.supervisor.getActiveRun(runId)?.handle as LabTargetHandle | undefined
  }

  listTargets(): LabTargetHandle[] {
    return this.supervisor.listActiveRuns().map(s => s.handle as LabTargetHandle)
  }

  protected abstract launchServiceContainer(
    params: LaunchLabServiceParams,
  ): Promise<LaunchedLabService>

  /** Where the run's primary writes DB state (recorded by the facade at primary launch). */
  protected abstract primaryDataOf(runId: string): LabPrimaryData

  /**
   * Apply `patchDiff` and swap the run's lab container under the per-run lab exclusivity lease, so no Verify-Fix
   * retest can replay mid-swap. Reentrant: a Gate-6 trial already holding the lease (apply → retest → rollback)
   * rebuilds without re-queueing, and Verify-Fix retests stay blocked until its rollback completes.
   *
   * Seeded state: a `volume`-backed primary is quiesced (stopped, sole writer) and its named data volume is carried
   * into the patched container, so recorded object ids survive the swap byte-identical; a failed swap restarts the
   * previous container on the same volume. `tmpfs` data cannot outlive its container: the reset is reported
   * (`lab.patch_rebuild.state_reset`) so the seed owner re-applies the recipe with its `applyKey` (typed fallback).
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
        const prevContainerId = state.containerIds[state.containerNames.indexOf(prevContainer)]
        const prevBuiltImage = state.builtImages.includes(state.handle.imageName)
          ? state.handle.imageName
          : undefined
        const data = this.primaryDataOf(runId)
        switch (data.kind) {
          case 'volume':
            await this.docker(['stop', prevContainer], signal)
            break
          case 'tmpfs':
            patchRebuildEvent(
              state.storage,
              runId,
              'lab.patch_rebuild.state_reset',
              'Primary DB state is tmpfs-backed and resets on the patch swap',
              { dataDir: data.dataDir, fallback: 'recipe_reapply' },
            )
            break
          case 'none':
            break
          default:
            assertNever(data, 'Unhandled lab primary data')
        }
        // Rollback for a carried volume: the previous container resumes on the same (unswapped) volume.
        const resumePrevious = async (): Promise<void> => {
          if (data.kind === 'volume') await this.docker(['start', prevContainer])
        }

        let launched: LaunchedLabService
        try {
          launched = await this.launchServiceContainer({
            runId,
            networkName: state.handle.networkName,
            sanitizedRepoDir: state.handle.sanitizedRepoDir,
            service: state.primaryService,
            labConfig: state.labConfig,
            isPrimary: true,
            storage: state.storage,
            signal,
          })
        } catch (err) {
          await resumePrevious()
          throw err
        }

        writeLabProxyTarget(state.proxyDir, launched.containerName, state.handle.internalPort)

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
          this.supervisor.markContainerOrphaned(state.storage, runId, launched.containerName)
          await this.supervisor.removeContainerAndRow(state.storage, runId, launched.containerName)
          await this.supervisor.cleanupDockerArtifacts({
            volumes: launched.volumes,
            images: launched.builtImage ? [launched.imageName] : [],
          })
          await resumePrevious()
          throw err
        }
        if (data.kind === 'volume')
          patchRebuildEvent(
            state.storage,
            runId,
            'lab.patch_rebuild.volume_carried',
            'Primary DB volume carried across the patch swap',
            { volumeName: data.volumeName, dataDir: data.dataDir },
          )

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

        await this.supervisor.removeContainerAndRow(state.storage, runId, prevContainer)
        if (prevBuiltImage && prevBuiltImage !== launched.imageName) {
          state.builtImages = state.builtImages.filter(i => i !== prevBuiltImage)
          await this.docker(
            ['image', 'rm', '--force', prevBuiltImage],
            AbortSignal.timeout(5_000),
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

  stopLabTarget(runId: string): Promise<void> {
    return this.supervisor.stopRun(runId)
  }

  stopAll(): Promise<void> {
    return this.supervisor.stopAll()
  }
}
