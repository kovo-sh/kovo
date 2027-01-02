import { isErr, tryResultAsync } from './core/fx/result.ts'
import { createHash, randomBytes, randomUUID } from 'node:crypto'
import { existsSync, realpathSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { getSharedContainerSupervisor } from './runtime/sandbox/container-supervisor.ts'
import * as targetLogs from './runtime/lab/target-log-reader.ts'
import { resolveLiveLabLogContext } from './runtime/lab/target-log-discovery.ts'
import {
  LAB_LABELS,
  LAB_PATHS,
  LAB_PROXY_IMAGE_DEFAULT,
  LAB_PROXY_IMAGE_ENV,
  assertSafeLabImageReference,
  buildLabContainerRunArgs,
  buildLabProxyRunArgs,
  buildWritableDataOverlay,
  createLabProxyDir,
  createLoopbackSocketForwarder,
  defaultLabDatabasePort,
  deriveHealthPathFromHealthcheck,
  detectLabDatabaseKind,
  resolveLabContainerUser,
  resolveLabStackServices,
  rewriteSqliteDatabaseUrl,
  safeRemoveLabTempDir,
  validateLabRunId,
  waitForContainerPort,
  waitForLabProxySocket,
  writeLabProxyTarget,
} from './lab-proxy.ts'
import type { SupervisedTargetState } from './runtime/sandbox/container-supervisor-contract.ts'
import type { LabConfig, LabContainerRunArgsInput, LabWritableOverlay } from './lab-proxy.ts'
import { LAB_FORK_SOCKET_FILE, LAB_PROXY_SOCKET_WAIT_MS } from './runtime/lab/lab-proxy-relay.ts'
import { LAB_PROXY_SOCKET_FILE } from './runtime/lab/lab-proxy-spec.ts'
import {
  DEFAULT_LAB_BUILD_TIMEOUT_MS,
  DEFAULT_LAB_HEALTH_TIMEOUT_MS,
  labRunEvent,
  parseLabCompose,
  primaryDataBacking,
  proveLabRuntime,
  resolveLabBootEnv,
  resolveLabServiceResourceLimits,
} from './runtime/lab/lab-runner-boot.ts'
import { cachedWorkerPortabilityPlan } from './runtime/sandbox/worker-backend-portability.ts'
import { closeForwarderBounded } from './runtime/sandbox/container-supervisor-reaper.ts'
import {
  LabRunnerBase,
  assertLabRunnerAllowed,
  assertLocalLabAllowed,
  provisionLabNamedVolumes,
  labServiceMemoryRequest,
} from './runtime/lab/lab-runner-base.ts'
import {
  withLabContainerExitDiagnostics,
  withLabSidecarExitDiagnostics,
} from './runtime/lab/lab-container-exit-diagnostics.ts'
import { assertLabNamedVolumesUnshared } from './runtime/lab/lab-proxy-compose.ts'
import { resolveLabConfigBootSource } from './runtime/lab/lab-boot-plan.ts'
import { resolveLabServiceUser } from './runtime/lab/lab-service-launch.ts'
import type { LabPrimaryVolumePort } from './runtime/lab/lab-runner-base.ts'
import {
  applyUnifiedDiffToDirectory,
  safeResolveUnderRoot,
  stageSanitizedRepo,
} from './runtime/lab/lab-runner-repo-sandbox.ts'
import {
  createLabNetworkOnSubnetSlot,
  labServiceNetworkAliases,
} from './runtime/lab/lab-proxy-container-args.ts'
import { LabRunWireSensors } from './runtime/lab/lab-run-wire-sensors.ts'
import type { LabTapStatementLog } from './runtime/lab/lab-tap-statement-log.ts'
import { labForkRelayImage } from './runtime/lab/lab-fork-pg-route.ts'
import { ensureLabHelperImage } from './runtime/lab/lab-image-presence.ts'
import { bindLabProxyEgressSink } from './runtime/lab/lab-proxy-egress-sink.ts'
import { incompleteStanding } from './runtime/lab/account-standing.ts'
import {
  forgetLabProvisioning,
  provisionLabPersonasAndCustody,
} from './runtime/lab/lab-persona-provisioner.ts'
import { LabRunExtServices } from './runtime/lab/lab-run-ext-services.ts'
import type {
  LabExtPlaneCaptures,
  LabRunExtServicesBinding,
} from './runtime/lab/lab-run-ext-services.ts'
import {
  bootedLabForks,
  labForkTemplateOf,
  type BootedLabForks,
} from './runtime/lab/lab-fork-adapter-booted.ts'
import type { LabForkCoordinatorDeps, LabForkPort } from './runtime/lab/lab-fork-coordinator.ts'
import { hostForkIo } from './runtime/lab/lab-fork-cloned-server.ts'
import { HOST_FORK_SNAPSHOTS } from './runtime/lab/lab-fork-snapshot-host.ts'
import { discoverLabForkLiveDbs } from './runtime/lab/lab-fork-universe-discovery.ts'
import {
  AttachLabForks,
  discoverAttachLiveDbs,
  labSensorContainers,
  type LabRunAttachScope,
} from './runtime/lab/lab-fork-adapter-attach.ts'
import type { DbPlantExecutor } from './runtime/lab/db-plant.ts'
import { S0Ledger } from './runtime/lab/lab-s0-forkability.ts'
import {
  LAB_ATTACH_BOOT_FACTS_PROBE_TIMEOUT_MS,
  LAB_COLD_BOOT_DISCOVERY_MAX_MS,
} from './run-safety-budgets.ts'
import { noLabForkPort } from './runtime/lab/lab-no-lab-fork-port.ts'
import {
  closeLabEgress,
  newLabLaunchProfile,
  type LabLaunchProfile,
} from './runtime/lab/lab-launch-profile.ts'
import {
  type GiveBack,
  giveAllBack,
  isUndecided,
  LabFailure,
  On,
  type LabBoot,
  type LabStop,
} from './runtime/lab/lab-machine.ts'
import type { LabExtResolverMap } from './runtime/lab/lab-ext-resolver.ts'
import {
  LAB_HEALTH_PATH_DEFAULT,
  LAB_PORT_ENV_DEFAULT,
  buildLabFsSentinelMountArgs,
  labFsSentinelHostView,
} from './runtime/lab/oss-onboarder.ts'
import {
  cloneLabPrimaryVolume,
  reapLabLaunchContainers,
  resolveLabServiceImage,
  writeAheadLabContainer,
} from './runtime/lab/lab-runner-launch.ts'
import type {
  LabFsSentinelHostView,
  LabFsSentinelMount,
  LabTargetHandle,
  LaunchedLabService,
  LaunchLabServiceParams,
  SeededPersonaSummary,
  StartLabTargetParams,
} from './runtime/lab/lab-runner-types.ts'

// Re-export ContainerSupervisor and extracted proxy, network, compose, and overlay modules.
export {
  ContainerSupervisor,
  LAB_OWNER_PID_LABEL,
  bindLabSignalHooks,
  getSharedContainerSupervisor,
  labRunRecordPath,
  labStateDir,
  readLabRunRecord,
  removeLabRunRecord,
  writeLabRunRecord,
} from './runtime/sandbox/container-supervisor.ts'
export type {
  ContainerSupervisorOptions,
  LabContainerStatus,
  LabContainerStore,
  LabRecoveryResult,
  LabRunRecord,
  LabSignalHookOptions,
  LabSignalHookTarget,
  PersistedLabContainerRef,
} from './runtime/sandbox/container-supervisor.ts'
export {
  LAB_CONTAINER_USER_ENV,
  LAB_DB_VOLUMES_ENV,
  LAB_LABELS,
  LAB_PATHS,
  LAB_PROXY_IMAGE_DEFAULT,
  LAB_PROXY_IMAGE_ENV,
  LAB_PROXY_SCRIPT,
  buildLabContainerRunArgs,
  buildLabNetworkCreateArgs,
  buildLabProxyRunArgs,
  buildWritableDataOverlay,
  createLabProxyDir,
  createLoopbackSocketForwarder,
  defaultLabDatabasePort,
  deriveHealthPathFromHealthcheck,
  detectLabDatabaseKind,
  labDataVolumeName,
  normalizeImageRepository,
  parseAndSanitizeComposeYaml,
  resolveLabContainerUser,
  rewriteSqliteDatabaseUrl,
  safeRemoveLabTempDir,
  validateLabRunId,
  waitForLabProxySocket,
  writeLabProxyTarget,
} from './lab-proxy.ts'
export type {
  DockerRunner,
  LabConfig,
  LabContainerRunArgsInput,
  LabDatabaseKind,
  LabProxyRunArgsInput,
  LabServiceHealthcheck,
  LabServiceSpec,
  LabWritableOverlay,
  LabWritableOverlayInput,
} from './lab-proxy.ts'
// Re-export the extracted lab-runner base, repo-sandbox, and type sub-modules (runtime/lab/lab-runner-*.ts).
export {
  applyUnifiedDiffToDirectory,
  assertLabRunnerAllowed,
  assertLocalLabAllowed,
  safeResolveUnderRoot,
}
export type {
  LabRunnerOptions,
  LabTargetHandle,
  SeededPersonaSummary,
  StartLabTargetParams,
} from './runtime/lab/lab-runner-types.ts'

export {
  DEFAULT_LAB_CPUS,
  DEFAULT_LAB_MEMORY_LIMIT,
  DEFAULT_LAB_PIDS_LIMIT,
  MAX_LAB_CPUS,
  MAX_LAB_MEMORY_LIMIT_MB,
  MAX_LAB_PIDS_LIMIT,
  labBootTimeoutMs,
  resolveLabServiceResourceLimits,
} from './runtime/lab/lab-runner-boot.ts'

// ===========================================================================
// LabRunner lifecycle orchestrator (service launch + target start; shared state lives in LabRunnerBase)
// ===========================================================================

export class LabRunner extends LabRunnerBase {
  /** Sentinels of a lab launched elsewhere (CLI boot id, scan-child hand-off), by the run that uses them. */
  private readonly adoptedSentinels = new Map<string, LabFsSentinelMount>()

  /** Host view of the run's out-of-root FS sentinels (`ctx.prove.fileBoundary`); undefined when none was minted. */
  fsSentinelFor(runId: string): LabFsSentinelHostView | undefined {
    const mount = this.fsSentinelMountFor(runId)
    return mount ? labFsSentinelHostView(mount) : undefined
  }
  /** The run's minted / adopted sentinel mount (the live session binds it as `seam.v9FsSentinel`). */
  fsSentinelMountFor(runId: string): LabFsSentinelMount | undefined {
    const profile = this.profileOf(this.ownLabOf(runId))
    return profile ? profile.fsSentinelMount : this.adoptedSentinels.get(runId)
  }
  /**
   * OOB peer topology of the lab THIS runner booted for `runId`, or `runId` adopted (undefined: none): the run id it was
   * booted under (its container label), its host-loopback forwarder origins, the live ids of its app + worker sidecar
   * containers (read at call time: a restart swaps ids; the lab proxy, runner and browser containers are never among
   * them), and whether the lab egress sink relays callbacks to the broker.
   */
  oobPeerTopologyFor(
    runId: string,
  ):
    | {
        labRunId: string
        origins: readonly string[]
        targetContainerIds: () => readonly string[]
        egressRelay: 'bound' | 'absent'
      }
    | undefined {
    const labRunId = this.labOf(runId)
    const handle = this.getTarget(labRunId)
    if (!handle) return undefined
    return {
      labRunId,
      origins: [handle.origin, ...Object.values(handle.baseUrls)],
      targetContainerIds: () => this.supervisor.getActiveRun(labRunId)?.containerIds ?? [],
      egressRelay: this.profileOf(labRunId)?.egress.kind === 'bound' ? 'bound' : 'absent',
    }
  }
  /**
   * Bind the run's started lab external services (OIDC IdP / HTTP sink / SMTP mocks) and build its split-horizon
   * resolver map; the host closes on stop/stopAll. A refused canonical origin, the run `signal`, or a wedged attach engine
   * read past `probeTimeoutMs` closes the host before rethrowing.
   */
  async bindExternalServices(
    runId: string,
    binding: LabRunExtServicesBinding,
    scope: LabRunAttachScope,
    signal: AbortSignal,
    probeTimeoutMs: number = LAB_ATTACH_BOOT_FACTS_PROBE_TIMEOUT_MS,
  ): Promise<LabExtResolverMap> {
    // Physical sensors watch the run's own / adopted lab's live target containers, else the attached origin's holder.
    const labRunId = this.labOf(runId)
    const booted = this.supervisor.getActiveRun(labRunId)?.containerIds ?? []
    const engineSignal = AbortSignal.any([signal, AbortSignal.timeout(probeTimeoutMs)])
    const containers = await labSensorContainers(this.forkExec, scope, booted, engineSignal).catch(
      async (err: unknown) => {
        await binding.close() // fail closed: nothing left listening for a binding that never bound
        throw err
      },
    )
    const attachDbWireJournal = this.wireSensors.attachDbWireJournal.bind(
      this.wireSensors,
      labRunId,
    )
    const fsSentinelRoots = [this.fsSentinelMountFor(runId)?.hostDir ?? []].flat()
    return this.extServices.bind(runId, binding, {
      containers,
      docker: this.docker,
      fsSentinelRoots,
      attachDbWireJournal,
    })
  }
  /** Close the run's bound sensors + external services before its own stop; the final sensor report (`null`: none). */
  releaseExternalServices(runId: string): ReturnType<LabRunExtServices['release']> {
    return this.extServices.release(runId)
  }
  /** The run's split-horizon resolver map (`LiveRunSession.labExtResolverMap`); empty when none is bound. */
  extResolverFor(runId: string): LabExtResolverMap {
    return this.extServices.resolverFor(runId)
  }
  /**
   * Sanitized log reader (facts: `resolveLiveLabLogContext`) of the lab booted or adopted (`adoptLabTarget`) for `runId`,
   * else of a loopback `attachOrigin`'s compose project; any other origin is `null` (unbound). Caller disposes it.
   */
  targetLogReaderFor(
    runId: string,
    opts: targetLogs.TargetLogReaderOptions,
  ): targetLogs.TargetLogReaderPort | null {
    const lab = this.getTarget(this.labOf(runId))
    const target: targetLogs.TargetLogTarget | null = lab
      ? { kind: 'lab', serverContainer: lab.containerName, containers: lab.containerNames }
      : targetLogs.isAttachableOrigin(opts.attachOrigin)
        ? { kind: 'attach', origin: opts.attachOrigin }
        : null
    if (target === null) return null
    const facts: targetLogs.TargetLogReaderInput['facts'] = (exec, signal) =>
      resolveLiveLabLogContext(exec, target, signal)
    const engine = targetLogs.labTargetLogEngine(this.env)
    return targetLogs.createTargetLogReader({
      secrets: opts.secrets,
      facts,
      engine,
      stateDir: this.stateDir,
    })
  }
  /** Bind sentinels of a lab launched elsewhere (CLI boot id, scan-child hand-off) to `runId`; cleared on stop/stopAll. */
  adoptFsSentinel(runId: string, fsSentinelMount: LabFsSentinelMount): void {
    if (!this.adoptedSentinels.has(runId)) this.adoptedSentinels.set(runId, fsSentinelMount)
  }

  protected readonly primaryVolumes: LabPrimaryVolumePort = {
    repoint: (runId, data) => {
      const profile = this.profileOf(runId)
      if (!profile)
        throw new Error(`Lab run ${runId} has no launch profile to re-point its primary data.`)
      profile.primaryData = data
    },
    clone: (runId, data, fromVolume, imageName, signal) =>
      cloneLabPrimaryVolume(
        { docker: this.docker, supervisor: this.supervisor },
        { runId, data, fromVolume, imageName, signal },
      ),
  }

  /** Per-run lab external services + resolver maps (a booted lab's forks use its adopter's); closed on stop and stopAll. */
  private readonly extServices = new LabRunExtServices(labRunId => this.adoptersOf(labRunId))
  /** The run's read-only ext-host capture planes (SMTP / HTTP sink / physical sensors), else `unbound`. */
  extPlaneCapturesFor(runId: string): LabExtPlaneCaptures {
    return this.extServices.planeCapturesFor(runId)
  }

  /** The run's DB tap statement logs (one per SQL dialect a started tap fronts): the M2 statement-probe journals. */
  statementLogsFor(runId: string): readonly LabTapStatementLog[] {
    return this.wireSensors.statementLogsFor(this.labOf(runId))
  }
  /** The run's SQLite statements as the host eBPF sensor saw them prepared (`null`: none witnessed). */
  sqliteStatementLogFor(runId: string): ReturnType<LabRunExtServices['sqliteStatementLogFor']> {
    return this.extServices.sqliteStatementLogFor(runId)
  }

  /** Per-run fork universes (isolated primary + DB fork behind the run's proxy `fork.sock`); torn down on stop/stopAll. */
  private readonly forkExec: DbPlantExecutor = {
    run: (argv, signal) => this.docker([...argv], signal),
    listSqliteFiles: this.listSqliteFiles,
    readSession: { kind: 'startup_one_shot' },
  }
  /** Each boot's one frozen `S_0`, whichever of the two fork engines attests it. */
  private readonly s0 = new S0Ledger()
  private readonly forkDeps: LabForkCoordinatorDeps = {
    ...hostForkIo({ docker: this.docker, exec: this.forkExec, supervisor: this.supervisor }),
    s0: this.s0,
    snapshots: HOST_FORK_SNAPSHOTS({
      sinkholeIpFor: id => this.wireSensors.sinkholeIpFor(this.labOf(id)),
      extServices: this.extServices,
    }),
    relayImage: labForkRelayImage(this.env),
    fsSentinelFor: id => this.fsSentinelMountFor(id),
    watchForkSensors: (runId, container, signal) =>
      this.extServices.watchFork(runId, container, signal),
  }
  private readonly forks: BootedLabForks = bootedLabForks({
    ...this.forkDeps,
    discover: (runId, signal) =>
      discoverLabForkLiveDbs(this.forkExec, { kind: 'kovo_lab', runId }, signal),
    templateFor: id => {
      const runId = this.labOf(id)
      const active = this.supervisor.getActiveRun(runId)
      const healthTimeoutMs = active?.labConfig.healthTimeoutMs ?? LAB_COLD_BOOT_DISCOVERY_MAX_MS
      const profile = this.profileOf(runId)
      return labForkTemplateOf({
        profile,
        target: this.getTarget(runId),
        proxy: active,
        healthTimeoutMs,
      })
    },
    dbFronts: runId => dbNames => this.wireSensors.frontsOf(this.labOf(runId), dbNames),
    forkResolverFor: id => this.wireSensors.forkResolverFor(this.labOf(id)),
  })
  /** Attach-mode fork universes (`--local-lab --origin`): the template is read from the running stack itself. */
  private readonly attachForks = new AttachLabForks({
    ...this.forkDeps,
    env: this.env,
    healthTimeoutMs: LAB_COLD_BOOT_DISCOVERY_MAX_MS, // no labConfig in attach mode: the cold-boot physical ceiling
    discover: (scope, signal, peers) => discoverAttachLiveDbs(this.forkExec, scope, signal, peers),
  })
  /** The run's fork port: its booted / adopted lab's, else (no lab booted) the attached stack's or the installed lab's. */
  forkPortFor(runId: string, scope: LabRunAttachScope): LabForkPort {
    if (scope.kind === 'no_lab') return noLabForkPort()
    const lab = (): LabForkPort => this.forks.portFor(this.labOf(runId))
    if (scope.kind === 'lab') return lab()
    const port = (): LabForkPort =>
      this.getTarget(this.labOf(runId)) ? lab() : this.attachForks.scopedPortFor(runId, scope)
    return {
      forkability: s => port().forkability(s),
      fork: (s, need) => port().fork(s, need),
      prewarm: s => port().prewarm(s),
    }
  }
  /** The attached stack's host-attested external sidecars (`KOVO_LAB_SENSORS_FILE` `bridgePeers`) an attach fork bridges. */
  attestAttachBridgePeers(runId: string, ids: ReadonlySet<string>): void {
    this.attachForks.attestBridgePeers(runId, ids)
  }
  /** Those attested sidecars (none attested: empty): no DB discovery of the attached stack may anchor one. */
  attachBridgePeersOf(runId: string): ReadonlySet<string> {
    return this.attachForks.bridgePeersOf(runId)
  }
  /** Session close: tear down the run's attach-mode / booted-lab forks + frozen `S_0` (the run id may start again). */
  disposeAttachForks(runId: string): Promise<void> {
    return this.attachForks.disposeRun(runId)
  }
  disposeBootedForks(runId: string): Promise<void> {
    return this.forks.disposeRun(this.labOf(runId))
  }

  /** Per-run `kovo-net-sinkhole` + `kovo-db-tap` host streams; closed on stop, stopAll, and a failed boot. */
  private readonly wireSensors = new LabRunWireSensors(async (runId, names) => {
    await reapLabLaunchContainers(this.supervisor, undefined, runId, names)
  })
  /** One object for every stop: a second one during a stop asks for nothing new. */
  private readonly wholeLab: LabStop = {
    takeDown: (id, removeContainers) => this.takeDown(id, removeContainers),
  }
  async stopLabTarget(runId: string): Promise<void> {
    await this.supervisor.stopLab(runId, this.wholeLab)
  }

  /** Takes down all that goes with a lab: its copies first, then its containers, then what listened to them. */
  private takeDown(runId: string, removeContainers: GiveBack): readonly GiveBack[] {
    const lab = this.ownLabOf(runId)
    const profile = this.profileOf(lab)
    return [
      () => this.forks.disposeRun(lab),
      () => this.attachForks.disposeRun(runId),
      removeContainers,
      () => this.forgetAdoptions(runId),
      () => profile && closeLabEgress(profile),
      () => this.wireSensors.release(lab),
      () => this.adoptedSentinels.delete(runId),
      () => forgetLabProvisioning(runId),
      () => this.extServices.release(runId),
    ]
  }

  /** Stops every lab, then lets go of what runs without one still hold. */
  async stopAll(): Promise<void> {
    const runIds = new Set([...this.supervisor.labs.known(), ...this.adoptedSentinels.keys()])
    const stopped = await Promise.allSettled([...runIds].map(runId => this.stopLabTarget(runId)))
    this.adoptedLabTargets.clear()
    try {
      await this.forks.disposeAll().finally(() => this.attachForks.disposeAll())
    } finally {
      await this.wireSensors.releaseAll().finally(() => this.extServices.releaseAll())
    }
    for (const end of stopped) if (end.status === 'rejected') throw end.reason
  }

  protected async launchServiceContainer(
    params: LaunchLabServiceParams,
  ): Promise<LaunchedLabService> {
    const {
      runId,
      profile,
      networkName,
      sanitizedRepoDir,
      service,
      labConfig,
      isPrimary,
      storage,
      signal,
    } = params
    const shortId = createHash('sha256')
      .update(`${runId}:${service.name}:${randomUUID()}`)
      .digest('hex')
      .slice(0, 10)
    const safeSvc = service.name.replace(/[^a-z0-9_-]/g, '').slice(0, 20) || 'svc'
    const containerName = `kovo-lab-${safeSvc}-${shortId}`
    const { memoryLimit, cpus, pidsLimit } = resolveLabServiceResourceLimits(
      { ...service, memoryLimit: labServiceMemoryRequest(service, labConfig, isPrimary) },
      labConfig,
      this.env,
    )

    // Boot env resolves (or fails closed) before any image build, so a refused slot never leaves a built image.
    const mergedEnv = resolveLabBootEnv(
      { ...(isPrimary ? labConfig.env : undefined), ...(service.env ?? {}) },
      profile.bootOrigins,
    )
    const imageTag = assertSafeLabImageReference(
      `kovo-lab-img-${safeSvc}-${shortId}:local`,
      `lab build "${service.name}"`,
    )
    const buildTimeoutMs = labConfig.buildTimeoutMs ?? DEFAULT_LAB_BUILD_TIMEOUT_MS
    const resolved = await resolveLabServiceImage({
      docker: this.docker,
      runId,
      sanitizedRepoDir,
      service,
      labConfig,
      isPrimary,
      imageTag,
      buildTimeoutMs,
      signal,
    })
    const { builtImage, cmd, entrypoint: entrypointArg } = resolved
    let imageName = resolved.imageName
    const mountArgs: string[] = []
    const volumes: string[] = []
    // Everything after the image build sits under one cleanup: a refusal after it never strands the built image.
    let named = false
    const sensorContainers: string[] = []
    try {
      const containerUser = await resolveLabServiceUser({
        docker: this.docker,
        env: this.env,
        service,
        imageName,
        signal,
        storage,
        runId,
      })
      const dbKind = detectLabDatabaseKind({ image: resolved.declaredImage, env: mergedEnv })
      if (dbKind === 'sqlite' && mergedEnv.DATABASE_URL) {
        mergedEnv.DATABASE_URL = rewriteSqliteDatabaseUrl(mergedEnv.DATABASE_URL)
      }

      const extraInternalEnv: Record<string, string> = {}
      let overlay: LabWritableOverlay | null = null
      let primaryData = profile.primaryData
      // A patch swap of the primary mounts the volume rebuildWithPatch re-pointed it at (a fresh baseline clone).
      const carried =
        isPrimary && profile.primaryData.kind === 'volume' ? profile.primaryData : undefined
      if (dbKind) {
        const volumeNonce = carried?.volumeNonce ?? randomBytes(4).toString('hex')
        overlay = buildWritableDataOverlay({
          kind: dbKind,
          serviceName: service.name,
          runId,
          containerUser,
          backing: primaryDataBacking({
            carried: Boolean(carried),
            isPrimary,
            labConfig,
            env: this.env,
          }),
          nonce: volumeNonce,
        })
        mountArgs.push(...overlay.mountArgs)
        Object.assign(extraInternalEnv, overlay.env)
        if (isPrimary) {
          primaryData = overlay.volumeName
            ? {
                kind: 'volume',
                volumeName: overlay.volumeName,
                volumeNonce,
                dataDir: overlay.dataDir,
                baselineVolume: carried?.baselineVolume ?? null,
                user: containerUser,
              }
            : { kind: 'tmpfs', dataDir: overlay.dataDir }
        }
        // A carried volume stays owned by the run state: never re-created, never cleaned up by this launch.
        if (overlay.volumeName && overlay.volumeName !== carried?.volumeName) {
          await this.docker(
            [
              'volume',
              'create',
              '--label',
              `${LAB_LABELS.lab}=1`,
              '--label',
              `${LAB_LABELS.run}=${runId}`,
              '--label',
              `${LAB_LABELS.service}=${service.name}`,
              overlay.volumeName,
            ],
            signal,
          )
          volumes.push(overlay.volumeName)
        }
      }

      // Compose stack-private named volumes: fresh labelled per-run volumes (never host paths), reaped with `volumes`.
      const overlayTargets = overlay ? [overlay.dataDir] : []
      mountArgs.push(
        ...(await provisionLabNamedVolumes(this.docker, {
          runId,
          service,
          containerUser,
          overlayTargets,
          volumes,
          signal,
        })),
      )

      if (profile.fsSentinelMount)
        mountArgs.push(...buildLabFsSentinelMountArgs(profile.fsSentinelMount)) // on every service

      const dbDefaultPort = dbKind ? defaultLabDatabasePort(dbKind) : undefined
      const internalPort =
        service.internalPort ??
        dbDefaultPort ??
        (isPrimary ? (labConfig.internalPort ?? 8080) : 8080)

      imageName = assertSafeLabImageReference(imageName, `lab service "${service.name}"`)

      const wire = this.wireSensors.launchPlanFor(runId, { kind: dbKind, isPrimary })
      const runInput: LabContainerRunArgsInput = {
        containerName,
        networkName,
        runId,
        serviceName: service.name,
        imageName,
        cmd,
        internalPort,
        mountArgs,
        env: mergedEnv,
        extraEnv: extraInternalEnv,
        memoryLimit,
        cpus,
        pidsLimit,
        user: containerUser,
        readOnly: overlay ? overlay.readOnlyRootfs : true,
        writableTmpfs: overlay?.tmpfsArgs ?? [],
        networkAliases: service.networkAliases,
        extraLabels: this.supervisor.ownerExtraLabels(),
        resolver: wire.resolver,
        networkIdentity: wire.networkIdentity,
        ...(entrypointArg ? { entrypoint: entrypointArg } : {}),
        ...(service.workingDir !== undefined ? { workingDir: service.workingDir } : {}),
        ...(service.hostname !== undefined ? { hostname: service.hostname } : {}),
        ...(service.init !== undefined ? { init: service.init } : {}),
      }
      const runArgs = buildLabContainerRunArgs(runInput)

      writeAheadLabContainer(this.supervisor, runId, containerName)
      named = true
      await this.docker(runArgs, signal)
      this.supervisor.recordContainerRow(storage, runId, containerName, imageName, 'running')
      const containerId = (
        await this.docker(['inspect', '-f', '{{.ID}}', containerName], signal)
      ).trim()
      const rawIp = (
        await this.docker(
          [
            'inspect',
            '-f',
            '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}',
            containerName,
          ],
          signal,
        )
      ).trim()
      if (!rawIp || !/^\d+\.\d+\.\d+\.\d+$/.test(rawIp)) {
        throw new Error(`Failed to resolve internal bridge IP for lab container ${containerName}.`)
      }
      if (!/^[a-f0-9]{12,64}$/.test(containerId)) {
        throw new Error(`Failed to resolve container id for lab container ${containerName}.`)
      }
      if (wire.tap.kind === 'tapped')
        await this.wireSensors.startTap(this.docker, {
          runId,
          plan: wire.tap,
          service: service.name,
          aliases: labServiceNetworkAliases(service.name, service.networkAliases),
          port: internalPort,
          upstreamContainer: containerName,
          ownerLabels: this.supervisor.ownerExtraLabels(),
          signal,
          onContainerNamed: name => {
            writeAheadLabContainer(this.supervisor, runId, name)
            sensorContainers.push(name)
          },
        })
      const recordLaunch = (): void => {
        if (isPrimary) profile.primaryData = primaryData
        if (isPrimary)
          profile.primaryLaunch = {
            kind: 'launched',
            runArgs: runInput,
            container: { name: containerName, id: containerId },
          }
      }
      return {
        containerName,
        containerId,
        containerIp: rawIp,
        imageName,
        builtImage,
        volumes,
        dbKind,
        recordLaunch,
      }
    } catch (err) {
      // A boot failure after `docker run` folds the container State in BEFORE the container is reaped.
      const failure =
        named && !signal?.aborted
          ? await withLabContainerExitDiagnostics(this.docker, containerName, err)
          : err
      if (named)
        await reapLabLaunchContainers(this.supervisor, storage, runId, [
          containerName,
          ...sensorContainers,
        ])
      await this.supervisor.cleanupDockerArtifacts({
        runId,
        volumes,
        images: builtImage ? [imageName] : [],
      })
      throw failure
    }
  }

  /**
   * Starts the run's lab. While the old lab is being stopped the start waits for that; a second start is refused. A
   * running lab is replaced once the new settings have been checked.
   */
  async startLabTarget(params: StartLabTargetParams): Promise<LabTargetHandle> {
    const { runId } = params
    assertLabRunnerAllowed(params.environment)
    validateLabRunId(runId)
    params.signal?.throwIfAborted()
    if (!existsSync(params.repoDir) || !statSync(params.repoDir).isDirectory()) {
      throw new Error(`Lab repository directory does not exist: ${params.repoDir}`)
    }
    const containerUser = resolveLabContainerUser(this.env)

    const cancelled = new Error(`Lab run ${runId} boot was cancelled by a stop request.`)
    // What the boot gives back, in the order it does so (not the order of taking): each thing taken adds its step.
    // Empty until any previous stack for this runId is stopped (never reap a live run's resources).
    const undo: GiveBack[] = []
    const profile = newLabLaunchProfile({
      fsSentinelMount: params.fsSentinelMount,
      bootOrigins: new Map(),
    })
    let failure = LabFailure.NotBooted({ error: cancelled }) // the answer to a start that was stopped before it began
    const boot: LabBoot = {
      profile,
      run: async stop => {
        const cancel = new AbortController()
        const onStop = (): void => cancel.abort(cancelled)
        stop.addEventListener('abort', onStop, { once: true })
        const signal = params.signal
          ? AbortSignal.any([params.signal, cancel.signal])
          : cancel.signal
        const end = await tryResultAsync(
          async () => {
            const stack = await this.bringUp({ ...params, signal }, containerUser, profile, undo)
            // Last synchronous gate before the run goes live. From here on only the lab's own stop ends it.
            signal.throwIfAborted()
            stop.removeEventListener('abort', onStop)
            this.supervisor.registerActiveRun(runId, stack)
          },
          error => LabFailure.NotBooted({ error }),
        )
        if (isErr(end)) failure = end.error
        return end
      },
      giveBack: () => undo,
    }
    const { labs } = this.supervisor
    const claimed = labs.send(runId, On.Start({ boot }))
    if (isErr(claimed)) throw new Error(`Lab run ${runId} ${claimed.error}`)
    const end = await labs.until(runId, s => !isUndecided(s, boot))
    if (end.kind === 'Running' && end.stack.profile === profile) return end.stack.handle
    throw end.kind === 'Failed' ? end.failure.error : failure.error
  }

  /** The steps of one boot. Each thing it takes adds to `undo` how to give it back. */
  private async bringUp(
    params: StartLabTargetParams & { readonly signal: AbortSignal },
    containerUser: string,
    profile: LabLaunchProfile,
    undo: GiveBack[],
  ): Promise<SupervisedTargetState> {
    const { signal } = params
    const lab = this.ownLabOf(params.runId)
    const labConfig: LabConfig = params.labConfig ?? {}
    const reapNames: string[] = []
    const containerNames: string[] = []
    const containerIds: string[] = []
    const builtImages: string[] = []
    const volumes: string[] = []
    const forgetRun = (): void => forgetLabProvisioning(params.runId)
    const sweep = (): Promise<void> => this.supervisor.sweepFailedBoot(params.runId)
    // Strict pre-launch validation BEFORE touching Docker or creating any networks/containers!
    resolveLabConfigBootSource(labConfig) // a row with no declared boot source fails closed (never guessed)
    const safeComposeEnv = this.env !== process.env ? this.env : {}
    const composeDocument = await parseLabCompose(params, labConfig, safeComposeEnv)
    const { primaryService, sidecarServices } = resolveLabStackServices({
      labConfig,
      composeDocument,
      env: safeComposeEnv,
    })
    assertLabNamedVolumesUnshared([primaryService, ...sidecarServices])
    if (this.supervisor.hasActiveRun(lab)) {
      const gone = await giveAllBack(
        this.takeDown(params.runId, () => this.supervisor.removeReplaced(params.runId)),
      )
      if (isErr(gone)) throw gone.error.error
    }
    signal.throwIfAborted() // a stop that took the old lab gives nothing of this boot back: take nothing
    await this.attachForks.disposeRun(params.runId) // the booted lab replaces an attached target, proxy dir included
    undo.push(
      () => closeLabEgress(profile),
      () => this.wireSensors.release(lab),
      () => reapLabLaunchContainers(this.supervisor, params.storage, params.runId, reapNames),
      sweep,
      forgetRun,
    )
    // The implicit single-service stack pre-fills `:8080`; only real configuration counts as explicit.
    const implicitStack = !composeDocument && !labConfig.services?.length
    const explicitPort = implicitStack
      ? labConfig.internalPort
      : (primaryService.internalPort ?? labConfig.internalPort)
    const explicitHealthPath = implicitStack
      ? labConfig.healthPath
      : (primaryService.healthPath ??
        deriveHealthPathFromHealthcheck(primaryService.healthcheck) ??
        labConfig.healthPath)
    let internalPort = explicitPort ?? LAB_PORT_ENV_DEFAULT
    let healthPath = explicitHealthPath ?? LAB_HEALTH_PATH_DEFAULT
    const runSlug =
      params.runId
        .replace(/[^a-z0-9]/gi, '')
        .slice(0, 8)
        .toLowerCase() || 'run'
    const shortRand = createHash('sha256')
      .update(`${params.runId}:${randomUUID()}`)
      .digest('hex')
      .slice(0, 8)
    const networkName = `kovo-lab-${runSlug}-${shortRand}`
    // A scratch folder is named in the run's record before it is made, so a killed start leaves none that recovery cannot find.
    const claimDir =
      (kind: 'left_dir' | 'proxy_dir') =>
      (path: string): void => {
        const artifact = { kind, path, scope: 'base' } as const
        undo.splice(undo.indexOf(forgetRun), 0, () =>
          this.supervisor.releaseArtifact(
            params.runId,
            artifact,
            safeRemoveLabTempDir(path).ok ? 'removed' : 'retained',
          ),
        )
        this.supervisor.claimArtifact(params.runId, artifact)
      }
    const staged = stageSanitizedRepo(
      realpathSync(params.repoDir),
      LAB_PATHS.repoPrefix,
      claimDir('left_dir'),
    )
    const sanitizedRepoDir = staged.dir
    labRunEvent(
      params.storage,
      params.runId,
      'lab.sandbox_staged',
      'Repo staged on disk-backed CoW scratch',
      staged.detail,
    )
    const proxyDir = createLabProxyDir(params.runId, claimDir('proxy_dir'), containerUser)
    const proxyContainerName = `kovo-lab-proxy-${shortRand}`
    // Pre-bound forwarder (dials the proxy socket per connection): the primary origin is known before any launch.
    const proxy = await createLoopbackSocketForwarder(join(proxyDir, LAB_PROXY_SOCKET_FILE), signal)
    undo.unshift(() => closeForwarderBounded(proxy.server))
    const origin = `http://127.0.0.1:${proxy.port}`
    const baseUrls: Record<string, string> = Object.assign(Object.create(null), {
      [primaryService.name]: origin,
      primary: origin,
    })
    for (const name of Object.keys(baseUrls)) profile.bootOrigins.set(name, origin)

    this.s0.forget(params.runId) // another boot is another target, even on a reused port
    // Named ahead: an aborted `network create` may still have created it. No volume or image exists before the network.
    // A cleanup residual (and any carried-forward resources) stays in the write-ahead record; the end of the boot disowns it.
    undo.splice(undo.indexOf(sweep) + 1, 0, () =>
      this.supervisor.cleanupDockerArtifacts({
        runId: params.runId,
        volumes,
        images: builtImages,
        networkName,
      }),
    )
    const subnetSlot = await createLabNetworkOnSubnetSlot({
      docker: this.docker,
      runId: params.runId,
      networkName,
      serviceCount: 1 + sidecarServices.length,
      extraLabelArgs: [],
      signal: params.signal,
    })
    labRunEvent(
      params.storage,
      params.runId,
      'lab.network.subnet_allocated',
      `Lab bridge on ${subnetSlot.subnet}`,
      { ...subnetSlot },
    )
    const rawProxyImage = this.env[LAB_PROXY_IMAGE_ENV]
    const proxyImage = assertSafeLabImageReference(
      rawProxyImage !== undefined && rawProxyImage !== '' ? rawProxyImage : LAB_PROXY_IMAGE_DEFAULT,
      'lab proxy',
    )
    await ensureLabHelperImage(this.docker, proxyImage, this.env, params.signal)
    // The sinkhole claims its pinned bridge address before any service container, which then names it with `--dns`.
    await this.wireSensors.arm(this.docker, {
      runId: lab,
      networkName,
      subnet: subnetSlot.subnet,
      sensorDir: proxyDir,
      image: proxyImage,
      user: containerUser,
      portability: cachedWorkerPortabilityPlan(this.env),
      ownerLabels: this.supervisor.ownerExtraLabels(),
      signal: params.signal,
      onContainerNamed: name => writeAheadLabContainer(this.supervisor, params.runId, name),
      emit: (kind, message, detail) =>
        labRunEvent(params.storage, params.runId, kind, message, detail),
    })

    for (const sidecar of sidecarServices) {
      const launched = await this.launchServiceContainer({
        runId: lab,
        profile,
        networkName,
        sanitizedRepoDir,
        service: sidecar,
        labConfig,
        isPrimary: false,
        storage: params.storage,
        signal: params.signal,
      })
      launched.recordLaunch()
      containerNames.push(launched.containerName)
      reapNames.push(launched.containerName)
      containerIds.push(launched.containerId)
      volumes.push(...launched.volumes)
      if (launched.builtImage) builtImages.push(launched.imageName)
      const sidecarKind = launched.dbKind // as launched: the port wait and the launch never disagree
      const sidecarPort = sidecar.internalPort ?? defaultLabDatabasePort(sidecarKind ?? 'sqlite')
      if (sidecarPort) {
        if (!sidecarKind) baseUrls[sidecar.name] = `http://${sidecar.name}:${sidecarPort}`
        // A sidecar that stops (crash, OOM kill) rejects with its state + stdout/stderr tail before teardown.
        await waitForContainerPort(this.docker, launched.containerName, sidecarPort, {
          kind: sidecarKind,
          timeoutMs: 8_000,
          signal: params.signal,
        })
      }
    }

    const primaryLaunched = await this.launchServiceContainer({
      runId: lab,
      profile,
      networkName,
      sanitizedRepoDir,
      service: primaryService,
      labConfig,
      isPrimary: true,
      storage: params.storage,
      signal: params.signal,
    })
    primaryLaunched.recordLaunch()
    containerNames.push(primaryLaunched.containerName)
    reapNames.push(primaryLaunched.containerName)
    containerIds.push(primaryLaunched.containerId)
    volumes.push(...primaryLaunched.volumes)
    if (primaryLaunched.builtImage) builtImages.push(primaryLaunched.imageName)

    writeLabProxyTarget(proxyDir, primaryLaunched.containerName, internalPort)
    writeAheadLabContainer(this.supervisor, params.runId, proxyContainerName)
    reapNames.unshift(proxyContainerName) // named ahead: a failed `docker run` may still have created it
    await this.docker(
      buildLabProxyRunArgs({
        containerName: proxyContainerName,
        networkName,
        runId: params.runId,
        proxyDir,
        image: proxyImage,
        user: containerUser,
        portability: cachedWorkerPortabilityPlan(this.env),
        ingress: {
          kind: 'live_and_forks',
          targetHost: primaryLaunched.containerName,
          targetPort: internalPort,
        },
        ownerLabels: this.supervisor.ownerExtraLabels(),
      }),
      params.signal,
      'relay',
    )
    this.supervisor.recordContainerRow(
      params.storage,
      params.runId,
      proxyContainerName,
      proxyImage,
      'running',
    )
    try {
      await waitForLabProxySocket(
        proxyDir,
        [LAB_PROXY_SOCKET_FILE, LAB_FORK_SOCKET_FILE],
        LAB_PROXY_SOCKET_WAIT_MS,
        params.signal,
      )
    } catch (err) {
      const status = await this.docker(
        ['inspect', '-f', '{{.State.Status}} exit={{.State.ExitCode}}', proxyContainerName],
        AbortSignal.timeout(5_000),
      ).catch((e: unknown) => `inspect failed: ${e instanceof Error ? e.message : String(e)}`)
      throw new Error(
        `${err instanceof Error ? err.message : String(err)} (proxy container: ${status.trim()}).`,
      )
    }
    const egress = await bindLabProxyEgressSink({
      runId: params.runId,
      proxyContainer: proxyContainerName,
      proxyDir,
      env: this.env,
      docker: this.docker,
      emit: (kind, message, detail) =>
        labRunEvent(params.storage, params.runId, kind, message, detail),
    })
    if (egress.kind === 'bound') profile.egress = egress

    const endpoint = await proveLabRuntime(this.docker, params, {
      proxyDir,
      primary: primaryLaunched,
      origin,
      portCandidate: internalPort,
      explicitPort,
      explicitHealthPath,
      healthTimeoutMs: labConfig.healthTimeoutMs ?? DEFAULT_LAB_HEALTH_TIMEOUT_MS,
    }).catch(async (err: unknown) => {
      // The primary's own diagnostics ride on `err`; any crashed / OOM-killed sidecar is appended beside them.
      const sidecarNames = containerNames.filter(name => name !== primaryLaunched.containerName)
      throw params.signal?.aborted
        ? err
        : await withLabSidecarExitDiagnostics(this.docker, sidecarNames, err)
    })
    internalPort = endpoint.port
    healthPath = endpoint.healthPath

    // Personas come only from a verified `kovo seed apply` generation admitted by the scan (never seeded at boot).
    const seededPersonas: SeededPersonaSummary[] = []
    provisionLabPersonasAndCustody({
      runId: params.runId,
      seeded: seededPersonas,
      seededStanding: incompleteStanding('no_set_up_record'), // the boot makes no account
      operatorAccounts: 0,
      ...(params.fsSentinelMount ? { fsSentinel: params.fsSentinelMount } : {}),
      emit: (kind, message, detail) =>
        labRunEvent(params.storage, params.runId, kind, message, detail),
    })

    const handle: LabTargetHandle = {
      targetId: `${params.runId}:${primaryLaunched.containerName}`,
      runId: params.runId,
      networkName,
      containerName: primaryLaunched.containerName,
      containerNames: [...containerNames],
      containerIp: primaryLaunched.containerIp,
      imageName: primaryLaunched.imageName,
      origin,
      baseUrls,
      hostPort: proxy.port,
      internalPort,
      healthPath,
      sanitizedRepoDir,
      seededPersonas,
      startedAt: Date.now(),
      stop: () => this.stopLabTarget(params.runId),
    }

    return {
      profile,
      handle,
      labConfig,
      primaryService,
      builtImages,
      containerNames,
      containerIds,
      volumes,
      forwarder: proxy.server,
      proxyContainerName,
      proxyDir,
      ...(params.storage ? { storage: params.storage } : {}),
    }
  }
}

let sharedLabRunner: LabRunner | undefined

/** The shared LabRunner when one exists (never constructs one: non-lab runs stay side-effect free). */
export function peekSharedLabRunner(): LabRunner | undefined {
  return sharedLabRunner
}

/** Process-wide shared LabRunner backed by `getSharedContainerSupervisor()` (M-20). */
export function getSharedLabRunner(): LabRunner {
  if (!sharedLabRunner) {
    sharedLabRunner = new LabRunner({ supervisor: getSharedContainerSupervisor() })
  }
  return sharedLabRunner
}
