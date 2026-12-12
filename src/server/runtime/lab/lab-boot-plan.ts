/**
 * Closed `LabBootPlan` (c58 M1): the single structure a lab boot executes.
 *
 * - `readLabBootSpec` enforces `LAB_BOOT_SPEC_MAX_BYTES` on the raw bytes BEFORE any JSON / Zod parse.
 * - `planComposeLabBoot` lowers a Compose document totally and fail-closed (`lab-proxy-compose.ts`, `planned`
 *   context): profile selection, topological `depends_on` order, structural primary choice, registered
 *   `MAX_LAB_CONTAINER_*` resource clamps (with `resource_clamped` telemetry), and lab-owned named volumes.
 * - `planLabImageAcquisition` separates image lifecycles: ephemeral builds carry `dev.kovo.run` (reaped with the
 *   run), cache builds carry only `dev.kovo.cache=1` (GC'd under `LAB_CACHE_MAX_BYTES`, never run-reaped), and a
 *   `$0` `--locked` replay reuses the `{ platform -> imageId }` pin with no build at all.
 * - `resolveLabConfigBootSource` refuses legacy persisted rows that would need a guessed start command
 *   (`LAB_START_COMMAND_REQUIRED`).
 */
import { createHash } from 'node:crypto'
import { isAbsolute, join, posix } from 'node:path'
import { labBootSpecSchema } from '../../../shared/agent-contract/lab-boot.ts'
import type { LabBootSpec } from '../../../shared/agent-contract/lab-boot.ts'
import { parseComposeDocument, parseYamlSubset } from '../../compose-parse.ts'
import { isPlainMapping } from '../../core/compose/compose-parse-yaml.ts'
import {
  LAB_BOOT_SPEC_MAX_BYTES,
  MAX_LAB_CONTAINER_MEMORY_BYTES,
  MAX_LAB_CONTAINER_NANO_CPUS,
  MAX_LAB_CONTAINER_PIDS,
} from '../../run-safety-budgets.ts'
import { LAB_CACHE_LABEL } from '../sandbox/container-supervisor-contract.ts'
import {
  choosePrimaryServiceWithBasis,
  lowerComposeServiceSource,
  lowerComposeVolumeDeclarations,
} from './lab-proxy-compose.ts'
import { labDataVolumeName } from './lab-proxy-container-args.ts'
import { validateLabRunId } from './lab-proxy-relay.ts'
import { LAB_LABELS, LabBootError, parseLabByteSize } from './lab-proxy-spec.ts'
import type {
  LabConfig,
  LabLoweringEvent,
  LabServiceMount,
  LabServiceSpec,
} from './lab-proxy-spec.ts'

const NANO_CPUS_PER_CPU = 1_000_000_000
const IMAGE_ID = /^sha256:[0-9a-f]{64}$/
const PLATFORM = /^[a-z0-9]+\/[a-z0-9_]+(?:\/[a-z0-9]+)?$/

// ---------------------------------------------------------------------------
// Spec intake
// ---------------------------------------------------------------------------

export interface ReadLabBootSpec {
  spec: LabBootSpec
  /** sha256 of the exact bytes read; pinned by the `LabBootLock` so a spec edit is detected on replay. */
  specSha256: string
}

/** Byte-bounded spec intake: oversize input is rejected unparsed; malformed JSON / schema fails with a typed code. */
export function readLabBootSpec(raw: string | Uint8Array): ReadLabBootSpec {
  const bytes = typeof raw === 'string' ? Buffer.from(raw, 'utf8') : Buffer.from(raw)
  if (bytes.byteLength > LAB_BOOT_SPEC_MAX_BYTES) {
    throw new LabBootError(
      'LAB_BOOT_SPEC_TOO_LARGE',
      `lab boot spec is ${bytes.byteLength} bytes; LAB_BOOT_SPEC_MAX_BYTES is ${LAB_BOOT_SPEC_MAX_BYTES} (rejected unparsed).`,
    )
  }
  let json: unknown
  try {
    json = JSON.parse(bytes.toString('utf8'))
  } catch (err) {
    throw new LabBootError(
      'LAB_BOOT_SPEC_INVALID',
      `lab boot spec is not JSON: ${(err as Error).message}`,
    )
  }
  const parsed = labBootSpecSchema.safeParse(json)
  if (!parsed.success) {
    throw new LabBootError(
      'LAB_BOOT_SPEC_INVALID',
      `lab boot spec failed validation: ${parsed.error.message}`,
    )
  }
  return { spec: parsed.data, specSha256: createHash('sha256').update(bytes).digest('hex') }
}

// ---------------------------------------------------------------------------
// Resource clamps (registered physical ceilings, with telemetry)
// ---------------------------------------------------------------------------

function clamp(
  telemetry: LabLoweringEvent[],
  service: string,
  field: Extract<LabLoweringEvent, { kind: 'resource_clamped' }>['field'],
  requested: number,
  ceiling: number,
): number {
  if (requested > 0 && requested <= ceiling) return requested
  telemetry.push({ kind: 'resource_clamped', service, field, requested, applied: ceiling })
  return ceiling
}

/**
 * Clamp a service's requested memory / CPU / pids to `MAX_LAB_CONTAINER_*`. Unlimited requests (`pids: -1`) clamp to
 * the ceiling; malformed values fail closed (`LAB_RESOURCE_INVALID`) instead of falling back to a default.
 */
function clampLabServiceResources(
  service: LabServiceSpec,
  telemetry: LabLoweringEvent[],
): LabServiceSpec {
  const out: LabServiceSpec = { ...service }
  if (service.memoryLimit !== undefined) {
    const bytes = parseLabByteSize(service.memoryLimit)
    if (bytes === null || bytes <= 0) {
      throw new LabBootError(
        'LAB_RESOURCE_INVALID',
        `service "${service.name}" memory "${service.memoryLimit}"`,
      )
    }
    const applied = clamp(
      telemetry,
      service.name,
      'memory_bytes',
      bytes,
      MAX_LAB_CONTAINER_MEMORY_BYTES,
    )
    out.memoryLimit = `${Math.ceil(applied / 1024)}k`
  }
  if (service.cpus !== undefined) {
    const nano = Math.round(Number(service.cpus) * NANO_CPUS_PER_CPU)
    if (!Number.isSafeInteger(nano) || nano <= 0) {
      throw new LabBootError(
        'LAB_RESOURCE_INVALID',
        `service "${service.name}" cpus "${service.cpus}"`,
      )
    }
    out.cpus = String(
      clamp(telemetry, service.name, 'nano_cpus', nano, MAX_LAB_CONTAINER_NANO_CPUS) /
        NANO_CPUS_PER_CPU,
    )
  }
  if (service.pidsLimit !== undefined) {
    if (!Number.isInteger(service.pidsLimit)) {
      throw new LabBootError(
        'LAB_RESOURCE_INVALID',
        `service "${service.name}" pids "${service.pidsLimit}"`,
      )
    }
    out.pidsLimit = clamp(
      telemetry,
      service.name,
      'pids',
      service.pidsLimit,
      MAX_LAB_CONTAINER_PIDS,
    )
  }
  return out
}

// ---------------------------------------------------------------------------
// Compose plan
// ---------------------------------------------------------------------------

export interface ComposeLabBootPlanInput {
  composeYaml: string
  /** Repo-relative POSIX path of the compose file inside `repoRoot`. */
  composeFile: string
  /** Absolute root of the sanitized lab repo copy (bind / build / env_file jail root). */
  repoRoot: string
  /** Explicit interpolation env (never host `process.env`). */
  env: Record<string, string | undefined>
  activeProfiles: readonly string[]
  labConfig: Pick<LabConfig, 'internalPort'>
}

export interface LabBootPlan {
  kind: 'compose'
  /** Services in topological `depends_on` order (dependencies first; declaration order breaks ties). */
  services: LabServiceSpec[]
  primaryService: LabServiceSpec
  sidecarServices: LabServiceSpec[]
  /** Compose volume keys (declared + anonymous) the plan owns; materialized per run by `lowerLabVolumeCreateArgs`. */
  volumes: string[]
  telemetry: LabLoweringEvent[]
}

/** Kahn topological order over `dependsOn`; a cycle fails closed naming its members. */
function orderLabServicesByDependencies(services: readonly LabServiceSpec[]): LabServiceSpec[] {
  const pending = new Map(services.map(s => [s.name, new Set(s.dependsOn ?? [])]))
  const ordered: LabServiceSpec[] = []
  while (ordered.length < services.length) {
    const ready = services.filter(s => pending.get(s.name)?.size === 0)
    if (ready.length === 0) {
      throw new LabBootError(
        'LAB_COMPOSE_DEPENDENCY_CYCLE',
        `depends_on cycle among [${[...pending.keys()].join(', ')}].`,
      )
    }
    for (const service of ready) {
      ordered.push(service)
      pending.delete(service.name)
      for (const deps of pending.values()) deps.delete(service.name)
    }
  }
  return ordered
}

function composeDirOf(composeFile: string): string {
  const segments = composeFile.split('/')
  if (
    isAbsolute(composeFile) ||
    composeFile.includes('\\') ||
    segments.includes('..') ||
    !composeFile
  ) {
    throw new LabBootError(
      'LAB_BOOT_SPEC_INVALID',
      `compose file "${composeFile}" must be repo-relative.`,
    )
  }
  const dir = posix.dirname(composeFile)
  return dir === '.' ? '' : dir
}

function serviceProfiles(config: Record<string, unknown>): string[] {
  return Array.isArray(config.profiles) ? config.profiles.map(String) : []
}

export function planComposeLabBoot(input: ComposeLabBootPlanInput): LabBootPlan {
  const composeDir = composeDirOf(input.composeFile)
  const telemetry: LabLoweringEvent[] = []
  const document = parseComposeDocument(input.composeYaml, { env: input.env })
  // `ParsedComposeDocument` keeps services only; top-level volume declarations are re-read from the same bounded
  // loader so driver / external options are rejected instead of ignored.
  const root = parseYamlSubset(input.composeYaml, { env: input.env })
  const declaredVolumes = lowerComposeVolumeDeclarations(
    isPlainMapping(root) ? root.volumes : undefined,
    telemetry,
  )

  const active = new Set(input.activeProfiles)
  const included = document.services.filter(source => {
    const profiles = serviceProfiles(source.config)
    if (profiles.length === 0 || profiles.some(p => active.has(p))) return true
    telemetry.push({ kind: 'service_profile_inactive', service: source.name, profiles })
    return false
  })
  const includedNames = new Set(included.map(s => s.name))
  for (const source of included) {
    for (const dep of source.normalized.dependsOn) {
      if (!includedNames.has(dep)) {
        throw new LabBootError(
          'LAB_COMPOSE_PROFILE_DEPENDENCY',
          `service "${source.name}" depends on "${dep}", which no active profile enables.`,
        )
      }
    }
  }

  const ctx = {
    kind: 'planned' as const,
    repoRoot: input.repoRoot,
    composeDir,
    declaredVolumes,
    telemetry,
  }
  const lowered = included.map(source =>
    clampLabServiceResources(lowerComposeServiceSource(source, ctx), telemetry),
  )
  const services = orderLabServicesByDependencies(lowered)
  // Declaration order (not topological order) breaks a structural tie, matching the compose file the operator wrote.
  const { service: primaryService, basis } = choosePrimaryServiceWithBasis(lowered, input.labConfig)
  telemetry.push({ kind: 'primary_service_chosen', service: primaryService.name, basis })
  const volumes = new Set<string>()
  for (const service of services) {
    for (const mount of service.mounts ?? []) if (mount.kind === 'volume') volumes.add(mount.volume)
  }
  return {
    kind: 'compose',
    services,
    primaryService,
    sidecarServices: services.filter(s => s !== primaryService),
    volumes: [...volumes],
    telemetry,
  }
}

// ---------------------------------------------------------------------------
// Volume / run argv lowering
// ---------------------------------------------------------------------------

/** Deterministic run-scoped docker volume for a plan volume key (shared by every service that mounts it). */
function labPlanVolumeName(runId: string, volume: string): string {
  const nonce = createHash('sha256').update(`${runId}\0${volume}`).digest('hex')
  return labDataVolumeName(validateLabRunId(runId), volume, nonce)
}

/** `docker volume create` argv per plan volume; run-labelled so teardown and crash recovery reap them. */
export function lowerLabVolumeCreateArgs(plan: LabBootPlan, runId: string): string[][] {
  return plan.volumes.map(volume => [
    'volume',
    'create',
    '--label',
    `${LAB_LABELS.lab}=1`,
    '--label',
    `${LAB_LABELS.run}=${validateLabRunId(runId)}`,
    labPlanVolumeName(runId, volume),
  ])
}

function mountArgs(mount: LabServiceMount, runId: string): string[] {
  switch (mount.kind) {
    case 'bind':
      return ['--mount', `type=bind,src=${mount.source},dst=${mount.target},readonly`]
    case 'volume': {
      const name = labPlanVolumeName(runId, mount.volume)
      return [
        '--mount',
        `type=volume,src=${name},dst=${mount.target}${mount.readOnly ? ',readonly' : ''}`,
      ]
    }
    case 'tmpfs': {
      const size = mount.sizeBytes === null ? '' : `,tmpfs-size=${mount.sizeBytes}`
      const mode = mount.mode === null ? '' : `,tmpfs-mode=${mount.mode}`
      return ['--mount', `type=tmpfs,dst=${mount.target}${size}${mode}`]
    }
  }
}

/** `docker run` fragments for the plan-lowered mounts and working directory of one service. */
export function lowerLabServiceRunArgs(service: LabServiceSpec, runId: string): string[] {
  const args = (service.mounts ?? []).flatMap(mount => mountArgs(mount, runId))
  if (service.workingDir !== undefined) args.push('--workdir', service.workingDir)
  return args
}

// ---------------------------------------------------------------------------
// Images: ephemeral vs cache vs `$0` --locked replay
// ---------------------------------------------------------------------------

export type LabImageMode =
  | { kind: 'ephemeral' }
  | { kind: 'cache' }
  | { kind: 'locked'; platform: string; pins: Readonly<Record<string, string>> }

export type LabImageAcquisition =
  | { kind: 'build'; reaping: 'run'; labels: Record<string, string> }
  | { kind: 'build'; reaping: 'cache_gc'; labels: Record<string, string> }
  | { kind: 'reuse'; imageId: string; platform: string; buildCostUsd: 0 }

export function planLabImageAcquisition(input: {
  service: string
  runId: string
  mode: LabImageMode
}): LabImageAcquisition {
  const { service, mode } = input
  const runId = validateLabRunId(input.runId)
  switch (mode.kind) {
    case 'ephemeral':
      return {
        kind: 'build',
        reaping: 'run',
        labels: { [LAB_LABELS.run]: runId, [LAB_LABELS.service]: service },
      }
    case 'cache':
      // Never `dev.kovo.run`: run teardown drains run-labelled images, so a cache image must not carry one.
      return {
        kind: 'build',
        reaping: 'cache_gc',
        labels: { [LAB_CACHE_LABEL]: '1', [LAB_LABELS.service]: service },
      }
    case 'locked': {
      if (!PLATFORM.test(mode.platform)) {
        throw new LabBootError('LAB_LOCKED_IMAGE_UNPINNED', `invalid platform "${mode.platform}".`)
      }
      const imageId = Object.hasOwn(mode.pins, mode.platform) ? mode.pins[mode.platform] : undefined
      if (imageId === undefined || !IMAGE_ID.test(imageId)) {
        throw new LabBootError(
          'LAB_LOCKED_IMAGE_UNPINNED',
          `--locked replay has no sha256 image id pinned for platform "${mode.platform}"; rebuild without --locked.`,
        )
      }
      return { kind: 'reuse', imageId, platform: mode.platform, buildCostUsd: 0 }
    }
  }
}

/** `docker build` argv (quiet: stdout is the image id) for a plan-lowered `build`; `reuse` never builds. */
export function lowerLabImageBuildArgs(
  service: LabServiceSpec,
  acquisition: Extract<LabImageAcquisition, { kind: 'build' }>,
  repoRoot: string,
): string[] {
  const build = service.build
  if (build === undefined) {
    throw new LabBootError(
      'LAB_BOOT_SPEC_INVALID',
      `service "${service.name}" has no plan-lowered build.`,
    )
  }
  const context = join(repoRoot, build.context)
  const args = ['build', '--quiet', '--file', join(context, build.dockerfile)]
  if (build.target !== null) args.push('--target', build.target)
  for (const [key, value] of Object.entries(build.args)) args.push('--build-arg', `${key}=${value}`)
  for (const [key, value] of Object.entries(acquisition.labels))
    args.push('--label', `${key}=${value}`)
  args.push(context)
  return args
}

// ---------------------------------------------------------------------------
// Legacy persisted lab config rows
// ---------------------------------------------------------------------------

export type LabConfigBootSource =
  | { kind: 'compose'; composeFile: string }
  | { kind: 'services'; count: number }
  | { kind: 'dockerfile'; dockerfile: string }
  | { kind: 'start_command'; command: string }

/**
 * What a persisted `LabConfig` row boots from. Rows written before the plan could omit every boot source and rely
 * on file-name start-command guessing; the plan never guesses, so such rows fail with `LAB_START_COMMAND_REQUIRED`.
 */
export function resolveLabConfigBootSource(labConfig: LabConfig): LabConfigBootSource {
  if (labConfig.dockerComposeFile?.trim())
    return { kind: 'compose', composeFile: labConfig.dockerComposeFile.trim() }
  if (labConfig.services !== undefined && labConfig.services.length > 0) {
    return { kind: 'services', count: labConfig.services.length }
  }
  if (labConfig.dockerfile?.trim())
    return { kind: 'dockerfile', dockerfile: labConfig.dockerfile.trim() }
  if (labConfig.startCommand?.trim())
    return { kind: 'start_command', command: labConfig.startCommand.trim() }
  throw new LabBootError(
    'LAB_START_COMMAND_REQUIRED',
    'legacy lab config has no startCommand, compose file, services, or Dockerfile; set labConfig.startCommand ' +
      '(the boot plan never infers one from repo file names).',
  )
}
