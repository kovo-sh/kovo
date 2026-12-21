import { createHash, randomBytes, randomUUID } from 'node:crypto'
import { existsSync, realpathSync, statSync } from 'node:fs'
import type { Server as TcpServer } from 'node:net'
import { join } from 'node:path'
import {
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
import type {
  ContainerSupervisorOptions, LabContainerStatus, LabContainerStore, LabReclaimResult, LabRecoveryResult, LabRunRecord,
  LabSignalHookOptions, LabSignalHookTarget, PersistedLabContainerRef,
} from './runtime/sandbox/container-supervisor.ts'
import * as targetLogs from './runtime/lab/target-log-reader.ts'
import { resolveLiveLabLogContext } from './runtime/lab/target-log-discovery.ts'
import {
  LAB_DB_VOLUMES_ENV,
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
  labDataVolumeName,
  labProxySocketMode,
  resolveLabContainerUser,
  resolveLabStackServices,
  rewriteSqliteDatabaseUrl,
  safeRemoveLabTempDir,
  validateLabRunId,
  waitForContainerPort,
  waitForLabProxySocket,
  writeLabProxyTarget,
} from './lab-proxy.ts'
import type { DockerRunner, LabConfig, LabServiceSpec, LabWritableOverlay } from './lab-proxy.ts'
import { LAB_PROXY_SOCKET_FILE } from './runtime/lab/lab-proxy-spec.ts'
import {
  LAB_SERVICE_MEMORY_DEFAULT_CEILING_BYTES, MAX_LAB_CONTAINER_MEMORY_BYTES, MAX_LAB_CONTAINER_NANO_CPUS,
  MAX_LAB_CONTAINER_PIDS,
} from './run-safety-budgets.ts'
import { labRunEvent, parseLabCompose, proveLabRuntime, resolveLabBootEnv } from './runtime/lab/lab-runner-boot.ts'
import { closeForwarderBounded, trackForwarderSockets } from './runtime/sandbox/container-supervisor-reaper.ts'
import {
  LabRunnerBase, assertLabRunnerAllowed, assertLocalLabAllowed, provisionLabNamedVolumes, withLabContainerExitDiagnostics,
  labServiceMemoryRequest, withLabSidecarExitDiagnostics,
} from './runtime/lab/lab-runner-base.ts'
import { assertLabNamedVolumesUnshared, parseDockerMemoryLimitMb } from './runtime/lab/lab-proxy-compose.ts'
import { resolveLabConfigBootSource } from './runtime/lab/lab-boot-plan.ts'
import { resolveLabServiceUser } from './runtime/lab/lab-service-launch.ts'
import type { LabPrimaryData, LabPrimaryVolumePort } from './runtime/lab/lab-runner-base.ts'
import { applyUnifiedDiffToDirectory, safeResolveUnderRoot, stageSanitizedRepo } from './runtime/lab/lab-runner-repo-sandbox.ts'
import { createLabNetworkOnSubnetSlot, labServiceNetworkAliases } from './runtime/lab/lab-proxy-container-args.ts'
import { LabRunWireSensors } from './runtime/lab/lab-run-wire-sensors.ts'
import { bindLabProxyEgressSink } from './runtime/lab/lab-proxy-egress-sink.ts'
import type { LabProxyEgressSink } from './runtime/lab/lab-proxy-egress-sink.ts'
import { forgetLabProvisioning, provisionLabPersonasAndCustody } from './runtime/lab/lab-persona-provisioner.ts'
import { LabRunExtServices } from './runtime/lab/lab-run-ext-services.ts'
import type { LabRunExtServicesBinding } from './runtime/lab/lab-run-ext-services.ts'
import type { LabExtResolverMap } from './runtime/lab/lab-ext-resolver.ts'
import {
  LAB_HEALTH_PATH_CANDIDATES,
  LAB_PORT_ENV_DEFAULT,
  buildLabFsSentinelMountArgs,
  labFsSentinelHostView,
} from './runtime/lab/oss-onboarder.ts'
import { reapLabLaunchContainers, resolveLabServiceImage, writeAheadLabContainer } from './runtime/lab/lab-runner-launch.ts'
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
}
export type {
  ContainerSupervisorOptions, LabContainerStatus, LabContainerStore, LabReclaimResult, LabRecoveryResult, LabRunRecord,
  LabSignalHookOptions, LabSignalHookTarget, PersistedLabContainerRef,
}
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
  labProxySocketMode,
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
export { applyUnifiedDiffToDirectory, assertLabRunnerAllowed, assertLocalLabAllowed, safeResolveUnderRoot }
export type {
  LabRunnerOptions,
  LabTargetHandle,
  SeededPersonaSummary,
  StartLabTargetParams,
} from './runtime/lab/lab-runner-types.ts'

/** Default (sidecar) and bounded resource limits for local-lab target containers; the primary default is larger. */
export const DEFAULT_LAB_MEMORY_LIMIT = '512m'
export const MAX_LAB_MEMORY_LIMIT_MB = LAB_SERVICE_MEMORY_DEFAULT_CEILING_BYTES / 1024 ** 2
export const DEFAULT_LAB_CPUS = '1.0'
export const MAX_LAB_CPUS = MAX_LAB_CONTAINER_NANO_CPUS / 1_000_000_000
export const DEFAULT_LAB_PIDS_LIMIT = 128
export const MAX_LAB_PIDS_LIMIT = 512
/** Per-image build deadline when `labConfig.buildTimeoutMs` is unset (each Dockerfile build is bounded separately). */
const DEFAULT_LAB_BUILD_TIMEOUT_MS = 120_000
const DEFAULT_LAB_HEALTH_TIMEOUT_MS = 30_000
/** Whole-boot slack beyond builds + health: image pulls, proxy socket wait, container starts. */
const LAB_BOOT_OVERHEAD_MS = 120_000
/** Wall-clock bound on the `cp -a` helper that clones a primary's baseline data volume for a patch swap. */
const LAB_VOLUME_CLONE_TIMEOUT_MS = 120_000
/** Read-only mount point of the baseline volume inside the clone helper. */
const LAB_VOLUME_CLONE_SOURCE = '/kovo-baseline'

/**
 * Whole-boot deadline for `startLabTarget`, derived from the operator's lab budgets so the outer boot signal never
 * aborts a build the per-build `buildTimeoutMs` still allows (every declared service may build its own image).
 */
export function labBootTimeoutMs(labConfig: Pick<LabConfig, 'buildTimeoutMs' | 'healthTimeoutMs' | 'services'>): number {
  const builds = Math.max(1, labConfig.services?.length ?? 0)
  return builds * (labConfig.buildTimeoutMs ?? DEFAULT_LAB_BUILD_TIMEOUT_MS)
    + (labConfig.healthTimeoutMs ?? DEFAULT_LAB_HEALTH_TIMEOUT_MS) + LAB_BOOT_OVERHEAD_MS
}

/** Resolve bounded memory, CPU, and PIDs limits for a local-lab service container. */
export function resolveLabServiceResourceLimits(
  service: Pick<LabServiceSpec, 'memoryLimit' | 'cpus' | 'pidsLimit'>,
  labConfig: Pick<LabConfig, 'memoryLimit' | 'cpus' | 'pidsLimit'>,
  env: NodeJS.ProcessEnv = process.env,
): { memoryLimit: string; cpus: string; pidsLimit: number } {
  const maxMemMbRaw = parseDockerMemoryLimitMb(env.KOVO_LAB_MAX_MEMORY_LIMIT)
  const maxMemMb = maxMemMbRaw ? Math.max(128, Math.min(MAX_LAB_CONTAINER_MEMORY_BYTES / 1024 ** 2, maxMemMbRaw)) : MAX_LAB_MEMORY_LIMIT_MB
  const rawMemory = (service.memoryLimit ?? labConfig.memoryLimit ?? '').trim()
  const parsedMemMb = parseDockerMemoryLimitMb(rawMemory)
  const memoryLimit = parsedMemMb !== null
    ? `${Math.max(64, Math.min(maxMemMb, parsedMemMb))}m`
    : DEFAULT_LAB_MEMORY_LIMIT

  const rawCpus = Number((service.cpus ?? labConfig.cpus ?? '').trim())
  const cpus = Number.isFinite(rawCpus) && rawCpus > 0
    ? Math.max(0.25, Math.min(MAX_LAB_CPUS, rawCpus)).toFixed(2).replace(/\.00$/, '.0')
    : DEFAULT_LAB_CPUS

  // Operator ceiling for real multi-service OSS stacks (JVM / worker pools), mirroring KOVO_LAB_MAX_MEMORY_LIMIT.
  const maxPidsRaw = Number(env.KOVO_LAB_MAX_PIDS_LIMIT)
  const maxPids = Number.isInteger(maxPidsRaw) && maxPidsRaw > 0
    ? Math.max(32, Math.min(MAX_LAB_CONTAINER_PIDS, maxPidsRaw))
    : MAX_LAB_PIDS_LIMIT
  const rawPids = service.pidsLimit ?? labConfig.pidsLimit
  const pidsLimit = typeof rawPids === 'number' && Number.isFinite(rawPids) && rawPids > 0
    ? Math.max(32, Math.min(maxPids, Math.floor(rawPids)))
    : DEFAULT_LAB_PIDS_LIMIT

  return { memoryLimit, cpus, pidsLimit }
}

/**
 * DB backing of a lab service's writable data overlay. A seed-bound lab (`labConfig.seedRecipe`) puts its primary DB on
 * a named volume by default, so seeded object ids survive every `rebuildWithPatch` baseline clone; a patch swap keeps
 * the carried volume; `KOVO_LAB_DB_VOLUMES=1` opts an unseeded lab in; everything else stays on tmpfs.
 */
function primaryDataBacking(input: {
  carried: boolean
  isPrimary: boolean
  labConfig: Pick<LabConfig, 'seedRecipe'>
  env: NodeJS.ProcessEnv
}): 'volume' | 'tmpfs' {
  if (input.carried) return 'volume'
  if (input.isPrimary && input.labConfig.seedRecipe !== undefined) return 'volume'
  return input.env[LAB_DB_VOLUMES_ENV] === '1' ? 'volume' : 'tmpfs'
}

// ===========================================================================
// LabRunner lifecycle orchestrator (service launch + target start; shared state lives in LabRunnerBase)
// ===========================================================================

export class LabRunner extends LabRunnerBase {
  /** Per-run launch profile (FS sentinels + `t=0` boot origins on every service); reused by patch rebuilds. */
  private readonly launchProfiles = new Map<
    string,
    { fsSentinelMount?: LabFsSentinelMount; bootOrigins: ReadonlyMap<string, string>; primaryData: LabPrimaryData }
  >()

  /** Host view of the run's out-of-root FS sentinels (`ctx.prove.fileBoundary`); undefined when none was minted. */
  fsSentinelFor(runId: string): LabFsSentinelHostView | undefined {
    const mount = this.fsSentinelMountFor(runId)
    return mount ? labFsSentinelHostView(mount) : undefined
  }
  /** The run's minted / adopted sentinel mount (the live session binds it as `seam.v9FsSentinel`). */
  fsSentinelMountFor(runId: string): LabFsSentinelMount | undefined {
    return this.launchProfiles.get(runId)?.fsSentinelMount
  }
  /**
   * OOB peer topology of a lab THIS runner booted for `runId` (undefined: none): its host-loopback forwarder origins,
   * the live ids of its app + worker sidecar containers (read at call time: a restart swaps ids; the lab proxy, runner
   * and browser containers are never among them), and whether the lab egress sink relays callbacks to the broker.
   */
  oobPeerTopologyFor(runId: string):
    | { origins: readonly string[]; targetContainerIds: () => readonly string[]; egressRelay: 'bound' | 'absent' }
    | undefined {
    const handle = this.getTarget(runId)
    if (!handle) return undefined
    return {
      origins: [handle.origin, ...Object.values(handle.baseUrls)],
      targetContainerIds: () => this.supervisor.getActiveRun(runId)?.containerIds ?? [],
      egressRelay: this.egressSinks.has(runId) ? 'bound' : 'absent',
    }
  }
  /**
   * Bind the run's started lab external services (OIDC IdP / HTTP sink / SMTP mocks) and build its split-horizon
   * resolver map; the host closes on stop/stopAll. A refused canonical origin closes the host before rethrowing.
   */
  bindExternalServices(runId: string, binding: LabRunExtServicesBinding): Promise<LabExtResolverMap> {
    // Physical sensors watch the run's own or adopted lab's live target containers (none: the sensor is unmapped).
    const labRunId = this.labLogRunIdFor(runId) ?? runId
    const containers = this.supervisor.getActiveRun(labRunId)?.containerIds ?? []
    return this.extServices.bind(runId, binding, { containers, docker: this.docker })
  }
  /** The run's split-horizon resolver map (`LiveRunSession.labExtResolverMap`); empty when none is bound. */
  extResolverFor(runId: string): LabExtResolverMap {
    return this.extServices.resolverFor(runId)
  }
  /**
   * Sanitized log reader (facts: `resolveLiveLabLogContext`) of the lab booted or adopted (`adoptLabTarget`) for `runId`,
   * else of a loopback `attachOrigin`'s compose project; any other origin is `null` (unbound). Caller disposes it.
   */
  targetLogReaderFor(runId: string, opts: targetLogs.TargetLogReaderOptions): targetLogs.TargetLogReaderPort | null {
    const labRunId = this.labLogRunIdFor(runId)
    const lab = labRunId === undefined ? undefined : this.getTarget(labRunId)
    const target: targetLogs.TargetLogTarget | null = lab
      ? { kind: 'lab', serverContainer: lab.containerName, containers: lab.containerNames }
      : targetLogs.isAttachableOrigin(opts.attachOrigin) ? { kind: 'attach', origin: opts.attachOrigin } : null
    if (target === null) return null
    const facts: targetLogs.TargetLogReaderInput['facts'] = (exec, signal) => resolveLiveLabLogContext(exec, target, signal)
    return targetLogs.createTargetLogReader({ secrets: opts.secrets, facts, engine: targetLogs.labTargetLogEngine(this.env) })
  }
  /** Bind sentinels of a lab launched elsewhere (CLI boot id, scan-child hand-off) to `runId`; cleared on stop/stopAll. */
  adoptFsSentinel(runId: string, fsSentinelMount: LabFsSentinelMount): void {
    if (!this.launchProfiles.has(runId)) {
      this.launchProfiles.set(runId, { fsSentinelMount, bootOrigins: new Map(), primaryData: { kind: 'none' } })
    }
  }

  protected primaryDataOf(runId: string): LabPrimaryData {
    return this.launchProfiles.get(runId)?.primaryData ?? { kind: 'none' }
  }

  protected readonly primaryVolumes: LabPrimaryVolumePort = {
    repoint: (runId, data) => {
      const profile = this.launchProfiles.get(runId)
      if (!profile) throw new Error(`Lab run ${runId} has no launch profile to re-point its primary data.`)
      profile.primaryData = data
    },
    clone: async (runId, data, fromVolume, imageName, signal) => {
      const service = this.supervisor.getActiveRun(runId)?.primaryService.name
      if (!service) throw new Error(`No active local-lab target found for run ${runId}.`)
      const volumeNonce = randomBytes(4).toString('hex')
      const volumeName = labDataVolumeName(runId, service, volumeNonce)
      const labels = [`${LAB_LABELS.lab}=1`, `${LAB_LABELS.run}=${runId}`, `${LAB_LABELS.service}=${service}`]
        .flatMap(label => ['--label', label])
      await this.docker(['volume', 'create', ...labels, volumeName], signal)
      // Mounting the fresh volume at the primary's data dir seeds the image's ownership; `cp -a` as the lab user.
      const cloneSignal = AbortSignal.any([AbortSignal.timeout(LAB_VOLUME_CLONE_TIMEOUT_MS), ...(signal ? [signal] : [])])
      try {
        await this.docker([
          'run', '--rm', '--pull=never', '--network', 'none',
          '--user', data.user, '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
          '--read-only', ...labels, '--entrypoint', 'cp',
          '--mount', `type=volume,source=${fromVolume},target=${LAB_VOLUME_CLONE_SOURCE},readonly`,
          '--mount', `type=volume,source=${volumeName},target=${data.dataDir}`,
          '--', assertSafeLabImageReference(imageName, `lab volume clone "${service}"`),
          '-a', `${LAB_VOLUME_CLONE_SOURCE}/.`, `${data.dataDir}/`,
        ], cloneSignal)
      } catch (err) {
        await this.supervisor.cleanupDockerArtifacts({ runId, volumes: [volumeName] })
        throw err
      }
      return { ...data, volumeName, volumeNonce }
    },
  }

  /** Per-run lab external services + resolver maps; closed on stop and stopAll. */
  private readonly extServices = new LabRunExtServices()

  /** Per-run `kovo-net-sinkhole` + `kovo-db-tap` host streams; closed on stop, stopAll, and a failed boot. */
  private readonly wireSensors = new LabRunWireSensors((runId, names) => reapLabLaunchContainers(this.supervisor, undefined, runId, names))
  /** Per-run attested egress sinks (proxy-dir `egress.sock`); closed on stop, stopAll, and a failed boot. */
  private readonly egressSinks = new Map<string, LabProxyEgressSink>()

  /** Per-run in-flight `startLabTarget` boot: its cancel handle and a never-rejecting settle signal. */
  private readonly inflightBoots = new Map<string, { cancel: AbortController; settled: Promise<void> }>()

  /**
   * Stop the run's lab. A boot still in flight is cancelled and awaited first: it aborts before registering the run
   * active and its own failure path tears down everything it launched, so the stop resolves only once that teardown
   * (and the run record removal) has finished — never while the boot is still launching containers.
   */
  override async stopLabTarget(runId: string): Promise<void> {
    const boot = this.inflightBoots.get(runId)
    if (boot) {
      boot.cancel.abort(new Error(`Lab run ${runId} boot was cancelled by a stop request.`))
      await boot.settled
    }
    await this.stopActiveStack(runId)
  }

  private async stopActiveStack(runId: string): Promise<void> {
    try {
      await super.stopLabTarget(runId)
    } finally {
      try {
        await closeRunEgressSink(this.egressSinks, runId)
        await this.wireSensors.release(runId)
        this.launchProfiles.delete(runId)
        forgetLabProvisioning(runId)
      } finally {
        await this.extServices.release(runId)
      }
    }
  }

  override async stopAll(): Promise<void> {
    const boots = [...this.inflightBoots]
    for (const [runId, boot] of boots) boot.cancel.abort(new Error(`Lab run ${runId} boot was cancelled by stopAll.`))
    await Promise.all(boots.map(([, boot]) => boot.settled))
    const runIds = [...this.launchProfiles.keys()]
    try {
      await super.stopAll()
    } finally {
      try {
        await Promise.all([...this.egressSinks.keys()].map(runId => closeRunEgressSink(this.egressSinks, runId)))
        await this.wireSensors.releaseAll()
        for (const runId of runIds) {
          this.launchProfiles.delete(runId)
          forgetLabProvisioning(runId)
        }
      } finally {
        await this.extServices.releaseAll()
      }
    }
  }

  protected async launchServiceContainer(params: LaunchLabServiceParams): Promise<LaunchedLabService> {
    const { runId, networkName, sanitizedRepoDir, service, labConfig, isPrimary, storage, signal } = params
    const profile = this.launchProfiles.get(runId)
    const shortId = createHash('sha256').update(`${runId}:${service.name}:${randomUUID()}`).digest('hex').slice(0, 10)
    const safeSvc = service.name.replace(/[^a-z0-9_-]/g, '').slice(0, 20) || 'svc'
    const containerName = `kovo-lab-${safeSvc}-${shortId}`
    const { memoryLimit, cpus, pidsLimit } = resolveLabServiceResourceLimits(
      { ...service, memoryLimit: labServiceMemoryRequest(service, labConfig, isPrimary) }, labConfig, this.env,
    )

    // Boot env resolves (or fails closed) before any image build, so a refused slot never leaves a built image.
    const mergedEnv = resolveLabBootEnv(
      { ...(isPrimary ? labConfig.env : undefined), ...(service.env ?? {}) },
      profile?.bootOrigins ?? new Map(),
    )
    const imageTag = assertSafeLabImageReference(`kovo-lab-img-${safeSvc}-${shortId}:local`, `lab build "${service.name}"`)
    const buildTimeoutMs = labConfig.buildTimeoutMs ?? DEFAULT_LAB_BUILD_TIMEOUT_MS
    const resolved = await resolveLabServiceImage({
      docker: this.docker, runId, sanitizedRepoDir, service, labConfig, isPrimary, imageTag, buildTimeoutMs, signal,
    })
    const { builtImage, cmd, entrypoint: entrypointArg } = resolved
    let imageName = resolved.imageName
    const mountArgs: string[] = []
    const volumes: string[] = []
    // Everything after the image build sits under one cleanup: a refusal after it never strands the built image.
    let named = false
    const sensorContainers: string[] = []
    try {
      const containerUser = await resolveLabServiceUser({ docker: this.docker, env: this.env, service, imageName, signal, storage, runId })
      const dbKind = detectLabDatabaseKind({ image: resolved.declaredImage, env: mergedEnv })
      if (dbKind === 'sqlite' && mergedEnv.DATABASE_URL) {
        mergedEnv.DATABASE_URL = rewriteSqliteDatabaseUrl(mergedEnv.DATABASE_URL)
      }

      const extraInternalEnv: Record<string, string> = {}
      let overlay: LabWritableOverlay | null = null
      // A patch swap of the primary mounts the volume rebuildWithPatch re-pointed it at (a fresh baseline clone).
      const carried = isPrimary && profile?.primaryData.kind === 'volume' ? profile.primaryData : undefined
      if (dbKind) {
        const volumeNonce = carried?.volumeNonce ?? randomBytes(4).toString('hex')
        overlay = buildWritableDataOverlay({
          kind: dbKind,
          serviceName: service.name,
          runId,
          containerUser,
          backing: primaryDataBacking({ carried: Boolean(carried), isPrimary, labConfig, env: this.env }),
          nonce: volumeNonce,
        })
        mountArgs.push(...overlay.mountArgs)
        Object.assign(extraInternalEnv, overlay.env)
        if (isPrimary && profile) {
          profile.primaryData = overlay.volumeName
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
          await this.docker([
            'volume', 'create',
            '--label', `${LAB_LABELS.lab}=1`,
            '--label', `${LAB_LABELS.run}=${runId}`,
            '--label', `${LAB_LABELS.service}=${service.name}`,
            overlay.volumeName,
          ], signal)
          volumes.push(overlay.volumeName)
        }
      }

      // Compose stack-private named volumes: fresh labelled per-run volumes (never host paths), reaped with `volumes`.
      const overlayTargets = overlay ? [overlay.dataDir] : []
      mountArgs.push(...await provisionLabNamedVolumes(this.docker, { runId, service, containerUser, overlayTargets, volumes, signal }))

      if (profile?.fsSentinelMount) mountArgs.push(...buildLabFsSentinelMountArgs(profile.fsSentinelMount)) // on every service

      const dbDefaultPort = dbKind ? defaultLabDatabasePort(dbKind) : undefined
      const internalPort = service.internalPort
        ?? dbDefaultPort
        ?? (isPrimary ? (labConfig.internalPort ?? 8080) : 8080)

      imageName = assertSafeLabImageReference(imageName, `lab service "${service.name}"`)

      const wire = this.wireSensors.launchPlanFor(runId, { kind: dbKind, isPrimary })
      const runArgs = buildLabContainerRunArgs({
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
      })

      writeAheadLabContainer(this.supervisor, runId, containerName)
      named = true
      await this.docker(runArgs, signal)
      this.supervisor.recordContainerRow(storage, runId, containerName, imageName, 'running')
      const containerId = (await this.docker(['inspect', '-f', '{{.Id}}', containerName], signal)).trim()
      const rawIp = (await this.docker(
        ['inspect', '-f', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}', containerName],
        signal,
      )).trim()
      if (!rawIp || !/^\d+\.\d+\.\d+\.\d+$/.test(rawIp)) {
        throw new Error(`Failed to resolve internal bridge IP for lab container ${containerName}.`)
      }
      if (!/^[a-f0-9]{12,64}$/.test(containerId)) {
        throw new Error(`Failed to resolve container id for lab container ${containerName}.`)
      }
      if (wire.tap.kind === 'tapped') await this.wireSensors.startTap(this.docker, {
        runId, plan: wire.tap, service: service.name, aliases: labServiceNetworkAliases(service.name, service.networkAliases),
        port: internalPort, upstreamContainer: containerName, ownerLabels: this.supervisor.ownerExtraLabels(), signal,
        onContainerNamed: name => { writeAheadLabContainer(this.supervisor, runId, name); sensorContainers.push(name) },
      })
      return { containerName, containerId, containerIp: rawIp, imageName, builtImage, volumes }
    } catch (err) {
      // A boot failure after `docker run` folds the container State in BEFORE the container is reaped.
      const failure = named && !signal?.aborted ? await withLabContainerExitDiagnostics(this.docker, containerName, err) : err
      if (named) await reapLabLaunchContainers(this.supervisor, storage, runId, [containerName, ...sensorContainers])
      await this.supervisor.cleanupDockerArtifacts({ runId, volumes, images: builtImage ? [imageName] : [] })
      throw failure
    }
  }

  async startLabTarget(input: StartLabTargetParams): Promise<LabTargetHandle> {
    const bootCancel = new AbortController()
    const signal = input.signal ? AbortSignal.any([input.signal, bootCancel.signal]) : bootCancel.signal
    const params: StartLabTargetParams = { ...input, signal }
    assertLabRunnerAllowed(params.environment)
    validateLabRunId(params.runId)
    params.signal?.throwIfAborted()

    if (!existsSync(params.repoDir) || !statSync(params.repoDir).isDirectory()) {
      throw new Error(`Lab repository directory does not exist: ${params.repoDir}`)
    }

    // Per-run single-flight claimed before any await (an active run is relaunched below); `finally` releases it.
    if (this.supervisor.isBooting(params.runId)) {
      throw new Error(`Lab run ${params.runId} is already booting; a concurrent startLabTarget is refused.`)
    }
    this.supervisor.markBooting(params.runId)
    const bootSettled = Promise.withResolvers<void>()
    this.inflightBoots.set(params.runId, { cancel: bootCancel, settled: bootSettled.promise })
    const labConfig: LabConfig = params.labConfig ?? {}
    const containerUser = resolveLabContainerUser(this.env)
    // Run-scoped cleanup only once any previous stack for this runId is stopped (never reap a live run's resources).
    let stackStarted = false
    let sanitizedRepoDir: string | undefined
    let proxyDir: string | undefined
    let networkCreated = false
    let proxyStarted = false
    let networkName = ''
    let proxyContainerName = ''
    const containerNames: string[] = []
    const containerIds: string[] = []
    const builtImages: string[] = []
    const volumes: string[] = []
    let forwarder: TcpServer | undefined

    try {
      // Strict pre-launch validation BEFORE touching Docker or creating any networks/containers!
      resolveLabConfigBootSource(labConfig) // a row with no declared boot source fails closed (never guessed)
      const safeComposeEnv = this.env !== process.env ? this.env : {}
      const composeDocument = await parseLabCompose(params, labConfig, safeComposeEnv)
      const { primaryService, sidecarServices } = resolveLabStackServices({ labConfig, composeDocument, env: safeComposeEnv })
      assertLabNamedVolumesUnshared([primaryService, ...sidecarServices])
      if (this.supervisor.hasActiveRun(params.runId)) {
        await this.stopActiveStack(params.runId)
      }
      stackStarted = true
      // The implicit single-service stack pre-fills `:8080` + `/health`; only real configuration counts as explicit.
      const implicitStack = !composeDocument && !labConfig.services?.length
      const explicitPort = implicitStack ? labConfig.internalPort : primaryService.internalPort ?? labConfig.internalPort
      const explicitHealthPath = implicitStack
        ? labConfig.healthPath
        : primaryService.healthPath ?? deriveHealthPathFromHealthcheck(primaryService.healthcheck) ?? labConfig.healthPath
      let internalPort = explicitPort ?? LAB_PORT_ENV_DEFAULT
      let healthPath = explicitHealthPath ?? LAB_HEALTH_PATH_CANDIDATES[0]
      const runSlug = params.runId.replace(/[^a-z0-9]/gi, '').slice(0, 8).toLowerCase() || 'run'
      const shortRand = createHash('sha256').update(`${params.runId}:${randomUUID()}`).digest('hex').slice(0, 8)
      networkName = `kovo-lab-${runSlug}-${shortRand}`
      const staged = stageSanitizedRepo(realpathSync(params.repoDir), LAB_PATHS.repoPrefix)
      sanitizedRepoDir = staged.dir
      labRunEvent(params.storage, params.runId, 'lab.sandbox_staged', 'Repo staged on disk-backed CoW scratch', staged.detail)
      proxyDir = createLabProxyDir(params.runId, containerUser)
      proxyContainerName = `kovo-lab-proxy-${shortRand}`
      const socketMode = labProxySocketMode(containerUser)
      // Pre-bound forwarder (dials the proxy socket per connection): the primary origin is known before any launch.
      const proxy = await createLoopbackSocketForwarder(join(proxyDir, LAB_PROXY_SOCKET_FILE))
      forwarder = proxy.server
      trackForwarderSockets(proxy.server)
      const origin = `http://127.0.0.1:${proxy.port}`
      const baseUrls: Record<string, string> = { [primaryService.name]: origin, primary: origin }

      this.launchProfiles.set(params.runId, {
        ...(params.fsSentinelMount ? { fsSentinelMount: params.fsSentinelMount } : {}),
        bootOrigins: new Map(Object.entries(baseUrls)),
        primaryData: { kind: 'none' },
      })
      const subnetSlot = await createLabNetworkOnSubnetSlot({
        docker: this.docker, runId: params.runId, networkName, serviceCount: 1 + sidecarServices.length, signal: params.signal,
      })
      networkCreated = true
      labRunEvent(params.storage, params.runId, 'lab.network.subnet_allocated', `Lab bridge on ${subnetSlot.subnet}`, { ...subnetSlot })
      const rawProxyImage = this.env[LAB_PROXY_IMAGE_ENV]
      const proxyImage = assertSafeLabImageReference(
        rawProxyImage !== undefined && rawProxyImage !== '' ? rawProxyImage : LAB_PROXY_IMAGE_DEFAULT,
        'lab proxy',
      )
      // The sinkhole claims its pinned bridge address before any service container, which then names it with `--dns`.
      await this.wireSensors.arm(this.docker, {
        runId: params.runId, networkName, subnet: subnetSlot.subnet, sensorDir: proxyDir, image: proxyImage, user: containerUser,
        ownerLabels: this.supervisor.ownerExtraLabels(), signal: params.signal,
        onContainerNamed: name => writeAheadLabContainer(this.supervisor, params.runId, name),
        emit: (kind, message, detail) => labRunEvent(params.storage, params.runId, kind, message, detail),
      })

      for (const sidecar of sidecarServices) {
        const launched = await this.launchServiceContainer({
          runId: params.runId,
          networkName,
          sanitizedRepoDir,
          service: sidecar,
          labConfig,
          isPrimary: false,
          storage: params.storage,
          signal: params.signal,
        })
        containerNames.push(launched.containerName)
        containerIds.push(launched.containerId)
        volumes.push(...launched.volumes)
        if (launched.builtImage) builtImages.push(launched.imageName)
        const sidecarKind = detectLabDatabaseKind({ image: sidecar.image, env: sidecar.env })
        const sidecarPort = sidecar.internalPort ?? defaultLabDatabasePort(sidecarKind ?? 'sqlite')
        if (sidecarPort) {
          if (!sidecarKind) baseUrls[sidecar.name] = `http://${sidecar.name}:${sidecarPort}`
          await waitForContainerPort(this.docker, launched.containerName, sidecarPort, {
            kind: sidecarKind,
            timeoutMs: 8_000,
            signal: params.signal,
          }).catch(async (err: unknown) => {
            // A sidecar that never listens (crash, OOM kill) surfaces its state + stdout/stderr tail before teardown.
            throw params.signal?.aborted ? err : await withLabContainerExitDiagnostics(this.docker, launched.containerName, err)
          })
        }
      }

      const primaryLaunched = await this.launchServiceContainer({
        runId: params.runId,
        networkName,
        sanitizedRepoDir,
        service: primaryService,
        labConfig,
        isPrimary: true,
        storage: params.storage,
        signal: params.signal,
      })
      containerNames.push(primaryLaunched.containerName)
      containerIds.push(primaryLaunched.containerId)
      volumes.push(...primaryLaunched.volumes)
      if (primaryLaunched.builtImage) builtImages.push(primaryLaunched.imageName)

      writeLabProxyTarget(proxyDir, primaryLaunched.containerName, internalPort)
      writeAheadLabContainer(this.supervisor, params.runId, proxyContainerName)
      proxyStarted = true // named ahead: a failed `docker run` may still have created it
      await this.docker(buildLabProxyRunArgs({
        containerName: proxyContainerName,
        networkName,
        runId: params.runId,
        proxyDir,
        image: proxyImage,
        user: containerUser,
        targetHost: primaryLaunched.containerName,
        targetPort: internalPort,
        socketMode,
        ownerLabels: this.supervisor.ownerExtraLabels(),
      }), params.signal, 'relay')
      this.supervisor.recordContainerRow(params.storage, params.runId, proxyContainerName, proxyImage, 'running')
      try {
        await waitForLabProxySocket(proxyDir, 15_000, params.signal)
      } catch (err) {
        const status = await this.docker(
          ['inspect', '-f', '{{.State.Status}} exit={{.State.ExitCode}}', proxyContainerName],
          AbortSignal.timeout(5_000),
        ).catch(() => 'unavailable')
        throw new Error(`${err instanceof Error ? err.message : String(err)} (proxy container: ${status.trim()}).`)
      }
      const egress = await bindLabProxyEgressSink({
        runId: params.runId, networkName, proxyDir, env: this.env, docker: this.docker,
        emit: (kind, message, detail) => labRunEvent(params.storage, params.runId, kind, message, detail),
      })
      if (egress.kind === 'bound') this.egressSinks.set(params.runId, egress.sink)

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
        throw params.signal?.aborted ? err : await withLabSidecarExitDiagnostics(this.docker, sidecarNames, err)
      })
      internalPort = endpoint.port
      healthPath = endpoint.healthPath

      // Personas come only from a verified `kovo seed apply` generation admitted by the scan (never seeded at boot).
      const seededPersonas: SeededPersonaSummary[] = []
      provisionLabPersonasAndCustody({
        runId: params.runId,
        seeded: seededPersonas,
        ...(params.fsSentinelMount ? { fsSentinel: params.fsSentinelMount } : {}),
        emit: (kind, message, detail) => labRunEvent(params.storage, params.runId, kind, message, detail),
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

      // Last synchronous gate before the run goes live: a stop issued mid-boot fails it into the teardown below.
      signal.throwIfAborted()
      this.supervisor.registerActiveRun(params.runId, {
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
      })

      return handle
    } catch (err) {
      if (!stackStarted) throw err
      if (forwarder) await closeForwarderBounded(forwarder)
      await closeRunEgressSink(this.egressSinks, params.runId)
      await this.wireSensors.release(params.runId)
      const reaped = [...(proxyStarted ? [proxyContainerName] : []), ...containerNames]
      await reapLabLaunchContainers(this.supervisor, params.storage, params.runId, reaped)
      await this.supervisor.sweepOrphanContainersForRun(params.runId)
      // A cleanup residual (and any carried-forward resources) stays in the write-ahead record; `clearBooting` disowns it.
      await this.supervisor.cleanupDockerArtifacts({
        runId: params.runId,
        volumes,
        images: builtImages,
        networkName: networkCreated ? networkName : undefined,
      })
      safeRemoveLabTempDir(sanitizedRepoDir, [LAB_PATHS.repoPrefix])
      safeRemoveLabTempDir(proxyDir, [LAB_PATHS.proxyPrefix])
      this.launchProfiles.delete(params.runId)
      forgetLabProvisioning(params.runId)
      throw err
    } finally {
      this.inflightBoots.delete(params.runId)
      if (bootCancel.signal.aborted) {
        // A cancelled boot owes the stop its launch-profile drop, even when it aborted before the stack started.
        this.launchProfiles.delete(params.runId)
        forgetLabProvisioning(params.runId)
      }
      this.supervisor.clearBooting(params.runId)
      bootSettled.resolve()
    }
  }
}

/** Drop and close the run's egress sink (idempotent; a run without one is a no-op). */
async function closeRunEgressSink(sinks: Map<string, LabProxyEgressSink>, runId: string): Promise<void> {
  const sink = sinks.get(runId)
  sinks.delete(runId)
  await sink?.close()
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
