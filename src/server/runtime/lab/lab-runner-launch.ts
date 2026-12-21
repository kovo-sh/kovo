/**
 * `LabRunner` service-launch helpers (c58 cutover): the image a lab service runs, and the boot write-ahead ledger.
 *
 * - No raw repo bind mount ever reaches a lab container. A service that runs a kovo-resolved process (a command or an
 *   entrypoint) on a declared base image gets the sanitized repo copy baked into a run-scoped overlay image
 *   (`COPY . /app`) through the same air-gapped `planLabImageBuild` path as a target Dockerfile: `--network none`,
 *   anonymous engine config, sanitized-context check, public base-image registries, ONBUILD veto, and the
 *   `dev.kovo.run` label (teardown and recovery reap it). A patch
 *   swap re-runs this on the patched copy, so the swapped container starts from a fresh overlay. A service that runs
 *   its image's own process (no command, no entrypoint), or a pre-built application image (its own `image`, not the
 *   labConfig runtime image, no lab `startCommand`), starts from the declared image with no repo at all.
 * - Boot launches name each container in the run's write-ahead record BEFORE `docker run` (`writeAheadLabContainer`
 *   over the supervisor's boot claim); a failed boot un-names a container only once its removal is confirmed, so a
 *   clean failure leaves an empty record (dropped by `clearBooting`) while a retained container stays named for
 *   `recoverAll()`.
 */
import { randomBytes } from 'node:crypto'
import { closeSync, existsSync, openSync, rmSync, writeSync } from 'node:fs'
import { join } from 'node:path'
import type { ContainerSupervisor, LabContainerStore } from '../sandbox/container-supervisor.ts'
import { readLabRunRecord, writeLabRunRecord } from '../sandbox/container-supervisor.ts'
import { defaultResolveHost } from '../../boundary/egress/gateway-address.ts'
import { planLabImageBuild } from './lab-build-executor.ts'
import { labDataVolumeName } from './lab-proxy-container-args.ts'
import { LAB_LABELS, LabBootError, assertSafeLabImageReference } from './lab-proxy-spec.ts'
import type { LabPrimaryVolume } from './lab-runner-base.ts'
import type { DockerRunner, LabConfig, LabServiceSpec } from './lab-proxy-spec.ts'
import { safeResolveUnderRoot } from './lab-runner-repo-sandbox.ts'

/** Exclusive `0600` create (`wx`: never follows or reuses an existing path) for secret-bearing lab files. */
function writeOwnerOnlyFile(path: string, body: string): void {
  const fd = openSync(path, 'wx', 0o600)
  try {
    writeSync(fd, body)
  } finally {
    closeSync(fd)
  }
}

/**
 * Append a container name to the run's write-ahead record over the supervisor's boot claim (`markBooting` wrote the
 * owned record). A run that is not booting under this owner refuses the launch instead of writing unowned state.
 */
function writeAheadBootingLabContainer(
  supervisor: Pick<ContainerSupervisor, 'stateDir' | 'ownerPid' | 'isBooting'>,
  runId: string,
  containerName: string,
): void {
  if (!supervisor.isBooting(runId)) throw new Error(`run ${runId} holds no boot claim`)
  const record = readLabRunRecord(supervisor.stateDir, runId)
  if (record === null || record.pid !== supervisor.ownerPid) {
    throw new Error(
      `run ${runId} write-ahead record is missing or not owned by pid ${supervisor.ownerPid}`,
    )
  }
  if (record.containerNames.includes(containerName)) return
  writeLabRunRecord(supervisor.stateDir, {
    ...record,
    containerNames: [...record.containerNames, containerName],
  })
}

/** In-image path of the baked repo copy (the image `WORKDIR`); resolved start commands address it. */
const LAB_OVERLAY_APP_DIR = '/app'
const LAB_FALLBACK_BASE_IMAGE = 'node:24-bookworm-slim'

export interface LabServiceImageInput {
  readonly docker: DockerRunner
  readonly runId: string
  /** Sanitized, disk-backed repo copy (`stageSanitizedRepo`); the only build context a lab image ever reads. */
  readonly sanitizedRepoDir: string
  readonly service: LabServiceSpec
  readonly labConfig: LabConfig
  readonly isPrimary: boolean
  /** Engine-safe image tag every image this service builds is pushed to (`kovo-lab-img-<svc>-<id>:local`). */
  readonly imageTag: string
  /** Per-build deadline (operator `labConfig.buildTimeoutMs`, else the runner default). */
  readonly buildTimeoutMs: number
  readonly signal: AbortSignal | undefined
}

export interface LabServiceImage {
  /** Image `docker run` starts (a built tag, or the declared image when nothing was built). */
  readonly imageName: string
  /** Image the operator declared (database detection keys on it), or the built tag for a target Dockerfile. */
  readonly declaredImage: string
  readonly builtImage: boolean
  readonly cmd: string[]
  readonly entrypoint: string | undefined
}

function commandArgv(raw: LabServiceSpec['command']): string[] {
  if (Array.isArray(raw)) return [...raw]
  return typeof raw === 'string' && raw.trim() ? ['sh', '-c', raw.trim()] : []
}

async function runLabImageBuild(input: LabServiceImageInput, dockerfile: string): Promise<void> {
  const buildSignal = AbortSignal.any([
    AbortSignal.timeout(input.buildTimeoutMs),
    ...(input.signal ? [input.signal] : []),
  ])
  const argv = await planLabImageBuild({
    build: {
      dockerfile,
      imageName: input.imageTag,
      contextDir: input.sanitizedRepoDir,
      runId: input.runId,
    },
    resolveHost: defaultResolveHost,
    docker: input.docker,
    signal: buildSignal,
  })
  await input.docker(argv, buildSignal)
}

/**
 * Bake the sanitized repo into `FROM <base>` under {@link LAB_OVERLAY_APP_DIR}. The generated Dockerfile and its
 * empty Dockerfile-scoped ignore file (which supersedes the target's own `.dockerignore`, so the image holds exactly
 * the sanitized tree) are exclusive `0600` creates removed as soon as the build returns.
 */
async function buildLabRepoOverlay(input: LabServiceImageInput, base: string): Promise<void> {
  const dockerfile = join(
    input.sanitizedRepoDir,
    `kovo-lab-overlay-${randomBytes(6).toString('hex')}.Dockerfile`,
  )
  const ignoreFile = `${dockerfile}.dockerignore`
  try {
    writeOwnerOnlyFile(ignoreFile, '')
    writeOwnerOnlyFile(
      dockerfile,
      `FROM ${base}\nCOPY . ${LAB_OVERLAY_APP_DIR}\nWORKDIR ${LAB_OVERLAY_APP_DIR}\n`,
    )
    await runLabImageBuild(input, dockerfile)
  } finally {
    rmSync(dockerfile, { force: true })
    rmSync(ignoreFile, { force: true })
  }
}

function targetDockerfile(input: LabServiceImageInput): string | undefined {
  const { service, labConfig, isPrimary } = input
  if (service.dockerfile) return service.dockerfile
  if (!isPrimary) return undefined
  if (labConfig.dockerfile) return labConfig.dockerfile
  const declaresProcess =
    service.image || service.command || service.startCommand || labConfig.startCommand
  if (declaresProcess || labConfig.image) return undefined
  return existsSync(join(input.sanitizedRepoDir, 'Dockerfile')) ? 'Dockerfile' : undefined
}

/**
 * A service declaring its own pre-built application `image` (not the labConfig repo runtime image, and no lab
 * `startCommand`) runs that image as shipped: its CMD (or the compose `command:` verbatim), WORKDIR and filesystem. No
 * repo overlay is baked over it, so nothing shadows the image's own `/app` or working directory.
 */
function isPrebuiltApplicationImage(input: LabServiceImageInput): boolean {
  const { service, labConfig, isPrimary } = input
  const repoCommand =
    service.startCommand !== undefined ||
    (isPrimary && labConfig.startCommand !== undefined && service.command === undefined)
  return Boolean(service.image) && service.image !== labConfig.image && !repoCommand
}

/** Resolve (and build, when needed) the image one lab service runs; every build is air-gapped and run-labelled. */
export async function resolveLabServiceImage(
  input: LabServiceImageInput,
): Promise<LabServiceImage> {
  const { service, labConfig, isPrimary, sanitizedRepoDir } = input
  const rawEntrypoint = service.entrypoint
  const entrypointArgv = Array.isArray(rawEntrypoint)
    ? rawEntrypoint
    : typeof rawEntrypoint === 'string' && rawEntrypoint.trim()
      ? [rawEntrypoint.trim()]
      : []
  const withEntrypointTail = (cmd: string[]) => [...entrypointArgv.slice(1), ...cmd]
  const entrypoint = entrypointArgv[0]
  const cmd = commandArgv(
    service.command ?? service.startCommand ?? (isPrimary ? labConfig.startCommand : undefined),
  )

  const dockerfileRel = targetDockerfile(input)
  if (dockerfileRel) {
    const dockerfileFull = safeResolveUnderRoot(sanitizedRepoDir, dockerfileRel)
    if (!existsSync(dockerfileFull)) throw new Error(`Lab Dockerfile not found: ${dockerfileRel}`)
    await runLabImageBuild(input, dockerfileFull)
    const tag = input.imageTag
    return {
      imageName: tag,
      declaredImage: tag,
      builtImage: true,
      cmd: withEntrypointTail(cmd),
      entrypoint,
    }
  }

  // Never inferred from repo file names: a service with neither its own image nor a declared process fails closed.
  if (!service.image && cmd.length === 0 && entrypoint === undefined) {
    throw new LabBootError(
      'LAB_START_COMMAND_REQUIRED',
      `lab service "${service.name}" declares no image, command, entrypoint, or Dockerfile; set its command ` +
        '(or labConfig.startCommand for the primary): the lab never infers one from repo file names.',
    )
  }
  const base = assertSafeLabImageReference(
    service.image || labConfig.image || LAB_FALLBACK_BASE_IMAGE,
    `lab service "${service.name}"`,
  )
  if (isPrebuiltApplicationImage(input) || (cmd.length === 0 && entrypoint === undefined)) {
    return {
      imageName: base,
      declaredImage: base,
      builtImage: false,
      cmd: withEntrypointTail(cmd),
      entrypoint,
    }
  }
  await buildLabRepoOverlay(input, base)
  return {
    imageName: input.imageTag,
    declaredImage: base,
    builtImage: true,
    cmd: withEntrypointTail(cmd),
    entrypoint,
  }
}

/**
 * Name a booting run's container in its write-ahead record before `docker run`. A patch swap of an active run holds
 * no boot claim: `persistState` rewrites its record once the swap lands, and the `dev.kovo.run` label covers the gap.
 */
export function writeAheadLabContainer(
  supervisor: ContainerSupervisor,
  runId: string,
  containerName: string,
): void {
  if (supervisor.isBooting(runId)) writeAheadBootingLabContainer(supervisor, runId, containerName)
}

/**
 * Remove lab containers (concurrently), then un-name from this owner's write-ahead record every one Docker no longer
 * holds (one record rewrite, so concurrent removals never race on it); a retained container stays named for recovery.
 */
export async function reapLabLaunchContainers(
  supervisor: ContainerSupervisor,
  storage: LabContainerStore | undefined,
  runId: string,
  containerNames: readonly string[],
): Promise<void> {
  const outcomes = await Promise.all(
    containerNames.map(async name => {
      supervisor.markContainerOrphaned(storage, runId, name)
      return { name, outcome: await supervisor.removeContainerOutcome(storage, runId, name) }
    }),
  )
  const gone = new Set(
    outcomes.filter(({ outcome }) => outcome !== 'retained').map(({ name }) => name),
  )
  const record = readLabRunRecord(supervisor.stateDir, runId)
  if (record === null || record.pid !== supervisor.ownerPid) return
  if (!record.containerNames.some(name => gone.has(name))) return
  writeLabRunRecord(supervisor.stateDir, {
    ...record,
    containerNames: record.containerNames.filter(name => !gone.has(name)),
    updatedAt: Date.now(),
  })
}

/** Wall-clock bound on the `cp -a` helper that clones a primary's baseline data volume for a patch swap. */
const LAB_VOLUME_CLONE_TIMEOUT_MS = 120_000
/** Read-only mount point of the baseline volume inside the clone helper. */
const LAB_VOLUME_CLONE_SOURCE = '/kovo-baseline'

/**
 * Create a fresh labelled data volume holding a copy of `fromVolume` (an unprivileged `--network none` `cp -a` helper
 * on `imageName`, run as the primary's own user) and return the primary data that mounts it. Removes its own volume
 * on failure.
 */
export async function cloneLabPrimaryVolume(
  deps: { readonly docker: DockerRunner; readonly supervisor: ContainerSupervisor },
  input: {
    readonly runId: string
    readonly data: LabPrimaryVolume
    readonly fromVolume: string
    readonly imageName: string
    readonly signal: AbortSignal | undefined
  },
): Promise<LabPrimaryVolume> {
  const { runId, data, fromVolume, imageName, signal } = input
  const service = deps.supervisor.getActiveRun(runId)?.primaryService.name
  if (!service) throw new Error(`No active local-lab target found for run ${runId}.`)
  const volumeNonce = randomBytes(4).toString('hex')
  const volumeName = labDataVolumeName(runId, service, volumeNonce)
  const labels = [
    `${LAB_LABELS.lab}=1`,
    `${LAB_LABELS.run}=${runId}`,
    `${LAB_LABELS.service}=${service}`,
  ].flatMap(label => ['--label', label])
  await deps.docker(['volume', 'create', ...labels, volumeName], signal)
  // Mounting the fresh volume at the primary's data dir seeds the image's ownership; `cp -a` as the lab user.
  const cloneSignal = AbortSignal.any([
    AbortSignal.timeout(LAB_VOLUME_CLONE_TIMEOUT_MS),
    ...(signal ? [signal] : []),
  ])
  try {
    await deps.docker(
      [
        'run',
        '--rm',
        '--pull=never',
        '--network',
        'none',
        '--user',
        data.user,
        '--cap-drop',
        'ALL',
        '--security-opt',
        'no-new-privileges',
        '--read-only',
        ...labels,
        '--entrypoint',
        'cp',
        '--mount',
        `type=volume,source=${fromVolume},target=${LAB_VOLUME_CLONE_SOURCE},readonly`,
        '--mount',
        `type=volume,source=${volumeName},target=${data.dataDir}`,
        '--',
        assertSafeLabImageReference(imageName, `lab volume clone "${service}"`),
        '-a',
        `${LAB_VOLUME_CLONE_SOURCE}/.`,
        `${data.dataDir}/`,
      ],
      cloneSignal,
    )
  } catch (err) {
    await deps.supervisor.cleanupDockerArtifacts({ runId, volumes: [volumeName] })
    throw err
  }
  return { ...data, volumeName, volumeNonce }
}
