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
 * - Boot launches name each container in the supervisor's run ledger BEFORE `docker run` (`writeAheadLabContainer`,
 *   under the run's boot claim); a failed boot un-names a container only once its removal is confirmed, so a
 *   clean failure leaves an empty record (dropped when that boot ends) while a retained container stays named for
 *   `recoverAll()`.
 */
import { textOf } from '../../core/ids/lab-ids.ts'
import { randomBytes } from 'node:crypto'
import { closeSync, existsSync, openSync, rmSync, writeSync } from 'node:fs'
import { join } from 'node:path'
import { unwrapOrThrow } from '../../core/fx/result.ts'
import type { ContainerSupervisor, LabContainerStore } from '../sandbox/container-supervisor.ts'
import { defaultResolveHost } from '../../boundary/egress/gateway-address.ts'
import { planLabImageBuild } from './lab-build-executor.ts'
import { labDataVolumeName } from './lab-proxy-container-args.ts'
import { LAB_LABELS, LabBootError, assertSafeLabImageReference } from './lab-proxy-spec.ts'
import type { LabPrimaryVolume } from './lab-runner-base.ts'
import type { LabRunId } from '../../../shared/brands.ts'
import type { DockerRunner, LabConfig, LabServiceSpec } from './lab-proxy-spec.ts'
import { safeResolveUnderRoot } from './lab-runner-repo-sandbox.ts'
import {
  copyIntoLabVolumeClone,
  createLabVolumeClone,
  labVolumeCloneLabels,
  volumeCloneError,
} from './lab-fork-volume-clone.ts'

/** Exclusive `0600` create (`wx`: never follows or reuses an existing path) for secret-bearing lab files. */
function writeOwnerOnlyFile(path: string, body: string): void {
  const fd = openSync(path, 'wx', 0o600)
  try {
    writeSync(fd, body)
  } finally {
    closeSync(fd)
  }
}

/** In-image path of the baked repo copy (the image `WORKDIR`); resolved start commands address it. */
const LAB_OVERLAY_APP_DIR = '/app'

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
  const declaredImage = service.image || labConfig.image
  if (!declaredImage) {
    throw new LabBootError(
      'LAB_IMAGE_REQUIRED',
      `lab service "${service.name}" declares a command but no image to run it in; set its image (or labConfig.image).`,
    )
  }
  const base = assertSafeLabImageReference(declaredImage, `lab service "${service.name}"`)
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
 * Claim a booting run's container in its write-ahead ledger before `docker run`. A patch swap of an active run holds
 * no boot claim: `persistState` rewrites its record once the swap lands, and the `dev.kovo.run` label covers the gap.
 */
export function writeAheadLabContainer(
  supervisor: ContainerSupervisor,
  runId: string,
  containerName: string,
): void {
  if (!supervisor.isBooting(runId)) return
  supervisor.claimArtifact(runId, { kind: 'container', name: containerName, scope: 'base' })
}

/**
 * Remove lab containers (concurrently), releasing from the run ledger every one Docker no longer holds; a retained
 * container stays claimed for the exit reaper and recovery.
 * Resolves the retained names (a caller keeps what depends on them for recovery too).
 */
export async function reapLabLaunchContainers(
  supervisor: ContainerSupervisor,
  storage: LabContainerStore | undefined,
  runId: string,
  containerNames: readonly string[],
): Promise<readonly string[]> {
  const outcomes = await Promise.all(
    containerNames.map(async name => {
      supervisor.markContainerOrphaned(storage, runId, name)
      return { name, outcome: await supervisor.removeContainerOutcome(storage, runId, name) }
    }),
  )
  for (const { name, outcome } of outcomes)
    supervisor.releaseArtifact(runId, { kind: 'container', name, scope: 'base' }, outcome)
  return outcomes.flatMap(({ name, outcome }) => (outcome === 'retained' ? [name] : []))
}

/**
 * Create a fresh labelled data volume holding a copy of `fromVolume` (an unprivileged `--network none` `cp -a` helper
 * on `imageName`, run as the primary's own user) and return the primary data that mounts it. The volume is claimed in
 * the run ledger before it is created: a patch swap's moves into the live state, a fork's is released by its teardown.
 * Removes its own volume on failure.
 */
export async function cloneLabPrimaryVolume(
  deps: { readonly docker: DockerRunner; readonly supervisor: ContainerSupervisor },
  input: {
    readonly runId: LabRunId
    readonly data: LabPrimaryVolume
    readonly fromVolume: string
    readonly imageName: string
    readonly signal: AbortSignal | undefined
  },
): Promise<LabPrimaryVolume> {
  const { data, fromVolume, imageName, signal } = input
  const runId = textOf(input.runId)
  const service = deps.supervisor.getActiveRun(input.runId)?.primaryService.name
  if (!service) throw new Error(`No active local-lab target found for run ${runId}.`)
  const volumeNonce = randomBytes(4).toString('hex')
  const volumeName = labDataVolumeName(runId, service, volumeNonce)
  const labels = labVolumeCloneLabels(runId, {
    [LAB_LABELS.service]: service,
    ...deps.supervisor.ownerExtraLabels(),
  })
  const into = { ...data, volumeName, volumeNonce }
  const claim = { kind: 'volume', name: volumeName, scope: 'clone' } as const
  deps.supervisor.claimArtifact(runId, claim)
  try {
    const made = await createLabVolumeClone(deps.docker, { volumeName, labels }, signal)
    unwrapOrThrow(made, volumeCloneError)
    const context = `lab volume clone "${service}"`
    const copy = { into, fromVolume, imageName, labels, context }
    unwrapOrThrow(await copyIntoLabVolumeClone(deps.docker, copy, signal), volumeCloneError)
  } catch (err) {
    const { status } = await deps.supervisor.cleanupDockerArtifacts({
      runId,
      volumes: [volumeName],
    })
    deps.supervisor.releaseArtifact(runId, claim, status === 'complete' ? 'removed' : 'retained')
    throw err
  }
  return into
}
