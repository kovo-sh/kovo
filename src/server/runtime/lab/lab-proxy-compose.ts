/**
 * Total, fail-closed Compose service lowering into `LabServiceSpec`.
 *
 * One lowering function, two context kinds (an ADT, never a flag):
 * - `planned`: a repo-rooted `LabBootPlan` (`lab-boot-plan.ts`) lowers `ports` (container target only; a host
 *   publish is dropped with telemetry), named / anonymous volumes, repo-relative `:ro` binds, `build.*`, `env_file`,
 *   `tmpfs`, `deploy.resources.limits`, `mem_limit`/`cpus`/`pids_limit`, and `working_dir`; `profiles` and
 *   `depends_on` ordering are applied by the plan. Every filesystem path goes through the shared
 *   `core/fs/scoped-path.ts` jail (realpath root, `lstat` every component, any symlink fails closed).
 * - `detached`: callers with no repo root or plan (`lab-proxy.ts` sanitize-only entry points). Every directive whose
 *   lowering needs plan state is rejected with an explicit reason; nothing is silently dropped.
 */
import { readFileSync, statSync } from 'node:fs'
import { posix } from 'node:path'
import { COMPOSE_PARSER_LIMITS, parseComposeEnvFile } from '../../compose-parse.ts'
import type { ComposeServiceSource, ComposeVolumeSpec } from '../../compose-parse.ts'
import { mintScopedRepoPath } from '../../core/fs/scoped-path.ts'
import { isSecretWorkspacePath } from '../../core/fs/secret-workspace-path.ts'
import { isPlainMapping } from '../../core/compose/compose-parse-yaml.ts'
import {
  FORBIDDEN_COMPOSE_KEYS,
  FORBIDDEN_ENV_KEYS,
  LabBootError,
  SAFE_SERVICE_NAME,
  assertSafeLabImageReference,
  assertSafeLabNamedVolumeMount,
  composeHealthcheckToSpec,
  deriveHealthPathFromHealthcheck,
  parseLabByteSize,
  validateEnvMap,
} from './lab-proxy-spec.ts'
import type {
  LabConfig,
  LabLoweringEvent,
  LabNamedVolumeMount,
  LabPrimaryServiceBasis,
  LabServiceBuild,
  LabServiceMount,
  LabServiceSpec,
} from './lab-proxy-spec.ts'

export type ComposeLoweringContext =
  | { kind: 'detached' }
  | {
      kind: 'planned'
      /** Absolute repo root (the sanitized lab copy); every bind / build / env_file path is jailed under it. */
      repoRoot: string
      /** Repo-relative POSIX directory holding the compose file (`''` at the root); Compose paths resolve here. */
      composeDir: string
      /** Top-level `volumes` keys that passed `lowerComposeVolumeDeclarations`. */
      declaredVolumes: ReadonlySet<string>
      telemetry: LabLoweringEvent[]
    }

type PlannedContext = Extract<ComposeLoweringContext, { kind: 'planned' }>

const DETACHED: ComposeLoweringContext = { kind: 'detached' }
const BUILD_TARGET = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/
const TMPFS_MODE = /^[0-7]{3,4}$/
/** Absolute container path that stays a single `--mount` field (no `,` / `=` / `:` separators, no NUL). */
const CONTAINER_PATH = /^\/[^,=:\0]*$/

function rejectDirective(service: string, directive: string, reason: string): never {
  throw new Error(
    `Unsupported compose service directive "${directive}" rejected on lab service "${service}": ${reason}.`,
  )
}

/** Detached callers have no repo root / plan: the directive is rejected, never silently dropped. */
function requirePlan(
  ctx: ComposeLoweringContext,
  service: string,
  directive: string,
  reason: string,
): PlannedContext {
  if (ctx.kind === 'planned') return ctx
  return rejectDirective(
    service,
    directive,
    `${reason} (lowered only by a repo-rooted LabBootPlan)`,
  )
}

/** Compose-relative repo path → repo-relative POSIX path; absolute, `~`, and `..` forms fail closed. */
function composeRelativePath(
  ctx: PlannedContext,
  raw: string,
  what: string,
  service: string,
): string {
  const text = raw.trim()
  const segments = text.split(/[\\/]+/)
  if (
    !text ||
    text.startsWith('/') ||
    text.startsWith('~') ||
    text.includes('\0') ||
    segments.includes('..')
  ) {
    return rejectDirective(service, what, `path "${text}" must be repo-relative without ".."`)
  }
  const joined = posix.normalize(posix.join(ctx.composeDir || '.', text))
  return joined === '.' ? '' : joined.replace(/\/$/, '')
}

/** Jail a repo-relative path through the shared scoped-path primitive (symlink / escape / secret → reject). */
function jailRepoPath(
  ctx: PlannedContext,
  rel: string,
  expect: 'file' | 'directory' | 'any',
  what: string,
  service: string,
): string {
  const minted = mintScopedRepoPath(ctx.repoRoot, rel, { isSecretPath: isSecretWorkspacePath })
  if (minted === null) {
    return rejectDirective(
      service,
      what,
      `"${rel || '.'}" is missing, a symlink (any path component), a secret path, or escapes the repo`,
    )
  }
  const stat = statSync(minted)
  if ((expect === 'file' && !stat.isFile()) || (expect === 'directory' && !stat.isDirectory())) {
    return rejectDirective(service, what, `"${rel || '.'}" must be a ${expect}`)
  }
  return minted
}

function containerPath(raw: string | undefined, what: string, service: string): string {
  const text = (raw ?? '').trim()
  if (!CONTAINER_PATH.test(text)) {
    return rejectDirective(
      service,
      what,
      `container path "${text}" must be absolute without , = or :`,
    )
  }
  return text
}

/** Top-level `volumes`: driver / driver_opts / external / name would reach outside the lab; reject fail-closed. */
export function lowerComposeVolumeDeclarations(
  declarations: unknown,
  telemetry: LabLoweringEvent[],
): Set<string> {
  const declared = new Set<string>()
  if (declarations === undefined || declarations === null) return declared
  if (!isPlainMapping(declarations))
    throw new Error('Compose top-level "volumes" must be a mapping.')
  for (const [name, spec] of Object.entries(declarations)) {
    if (!SAFE_SERVICE_NAME.test(name)) throw new Error(`Invalid compose volume name "${name}".`)
    declared.add(name)
    if (spec === null || spec === undefined) continue
    if (!isPlainMapping(spec)) throw new Error(`Compose volume "${name}" must be a mapping.`)
    for (const key of Object.keys(spec)) {
      if (key === 'labels') {
        telemetry.push({
          kind: 'directive_dropped',
          service: null,
          directive: `volumes.${name}.labels`,
        })
        continue
      }
      throw new Error(
        `Forbidden compose volume option "volumes.${name}.${key}" rejected: lab volumes are lab-owned, ` +
          'run-labelled local volumes (driver, driver_opts, external and name are not supported).',
      )
    }
  }
  return declared
}

function lowerVolume(
  volume: ComposeVolumeSpec,
  rawEntry: unknown,
  index: number,
  service: string,
  ctx: PlannedContext,
): LabServiceMount {
  const what = `volumes[${index}]`
  if (isPlainMapping(rawEntry)) {
    for (const key of ['bind', 'volume', 'tmpfs', 'consistency']) {
      if (rawEntry[key] !== undefined)
        rejectDirective(service, `${what}.${key}`, 'mount options are not lowered')
    }
  }
  const target = containerPath(volume.target, what, service)
  switch (volume.type) {
    case 'tmpfs':
      return { kind: 'tmpfs', target, sizeBytes: null, mode: null }
    case 'volume': {
      if (volume.source === undefined) {
        return {
          kind: 'volume',
          volume: `${service}-anon-${index}`,
          target,
          readOnly: volume.readOnly === true,
        }
      }
      if (!ctx.declaredVolumes.has(volume.source)) {
        rejectDirective(
          service,
          what,
          `named volume "${volume.source}" is not declared in top-level volumes`,
        )
      }
      return { kind: 'volume', volume: volume.source, target, readOnly: volume.readOnly === true }
    }
    case 'bind': {
      if (volume.readOnly !== true) {
        rejectDirective(
          service,
          what,
          'repo binds must be read-only (":ro"); writable data belongs on a volume',
        )
      }
      const rel = composeRelativePath(ctx, volume.source ?? '', what, service)
      const source = jailRepoPath(ctx, rel, 'any', what, service)
      if (!CONTAINER_PATH.test(source))
        rejectDirective(service, what, `bind source "${rel}" has , = or :`)
      return { kind: 'bind', source, target, readOnly: true }
    }
  }
}

function lowerTmpfs(value: unknown, service: string): LabServiceMount[] {
  const entries = Array.isArray(value) ? value : [value]
  return entries.map((entry, index): LabServiceMount => {
    const [rawTarget = '', options = ''] = String(entry).split(/:(.*)/s)
    const target = containerPath(rawTarget, `tmpfs[${index}]`, service)
    let sizeBytes: number | null = null
    let mode: string | null = null
    for (const option of options ? options.split(',') : []) {
      const [key, val = ''] = option.split('=')
      const bytes = key === 'size' ? parseLabByteSize(val) : null
      if (bytes !== null) sizeBytes = bytes
      else if (key === 'mode' && TMPFS_MODE.test(val)) mode = val
      else
        rejectDirective(
          service,
          `tmpfs[${index}]`,
          `option "${option}" is not lowered (size=, mode= only)`,
        )
    }
    return { kind: 'tmpfs', target, sizeBytes, mode }
  })
}

function lowerEnvFiles(
  value: unknown,
  service: string,
  ctx: PlannedContext,
): Record<string, string> {
  const merged: Record<string, string> = {}
  const entries = Array.isArray(value) ? value : [value]
  entries.forEach((entry, index) => {
    const what = `env_file[${index}]`
    const spec: Record<string, unknown> = isPlainMapping(entry) ? entry : { path: entry }
    if (spec.format !== undefined)
      rejectDirective(service, `${what}.format`, 'only the default format is lowered')
    const rel = composeRelativePath(ctx, String(spec.path), what, service)
    // env_file is the declared channel for app config into the sandboxed container: secret-named files are allowed.
    const file = mintScopedRepoPath(ctx.repoRoot, rel, { isSecretPath: () => false })
    if (file === null && spec.required === false && isAbsentRepoPath(ctx.repoRoot, rel)) {
      ctx.telemetry.push({
        kind: 'directive_dropped',
        service,
        directive: `${what} (absent, required: false)`,
      })
      return
    }
    if (file === null || !statSync(file).isFile()) {
      rejectDirective(
        service,
        what,
        `"${rel}" is missing, not a file, a symlink, or escapes the repo`,
      )
    }
    const size = statSync(file).size
    if (size > COMPOSE_PARSER_LIMITS.maxBytes) {
      rejectDirective(
        service,
        what,
        `${size} bytes exceeds the ${COMPOSE_PARSER_LIMITS.maxBytes}-byte compose input ceiling`,
      )
    }
    Object.assign(merged, parseComposeEnvFile(readFileSync(file, 'utf8')))
  })
  return merged
}

function isAbsentRepoPath(repoRoot: string, rel: string): boolean {
  return statSync(posix.join(repoRoot, rel), { throwIfNoEntry: false }) === undefined
}

function lowerBuild(source: ComposeServiceSource, ctx: PlannedContext): LabServiceBuild {
  const { name, normalized } = source
  const build = normalized.build
  if (!build) throw new Error(`Compose service "${name}" has no build section.`)
  const context = composeRelativePath(ctx, build.context, 'build.context', name)
  jailRepoPath(ctx, context, 'directory', 'build.context', name)
  const dockerfile = composeRelativePath(
    { ...ctx, composeDir: context },
    build.dockerfile ?? 'Dockerfile',
    'build.dockerfile',
    name,
  )
  jailRepoPath(ctx, dockerfile, 'file', 'build.dockerfile', name)
  const args = build.args ?? {}
  for (const key of Object.keys(args)) {
    if (FORBIDDEN_ENV_KEYS.has(key))
      rejectDirective(name, `build.args.${key}`, 'forbidden loader/runtime variable')
  }
  if (build.target !== undefined && !BUILD_TARGET.test(build.target)) {
    rejectDirective(name, 'build.target', `invalid stage name "${build.target}"`)
  }
  return {
    context: context || '.',
    dockerfile: posix.relative(context || '.', dockerfile),
    args: { ...args },
    target: build.target ?? null,
  }
}

/** Legacy (detached) build gate: repo-root context only, no args / target, jail-free dockerfile path check. */
function checkDetachedBuild(source: ComposeServiceSource): void {
  const { name, normalized } = source
  if (!normalized.build) return
  const context = normalized.build.context
  if (context !== '.' && context !== './') {
    throw new Error(`Forbidden unsafe compose build context "${context}" on service "${name}".`)
  }
  if (normalized.build.args && Object.keys(normalized.build.args).length > 0) {
    throw new Error(`Unsupported compose build.args on service "${name}".`)
  }
  if (normalized.build.target !== undefined) {
    throw new Error(`Unsupported compose build.target on service "${name}".`)
  }
}

/** Container target port of a short-syntax mapping `[host_ip:][published:]target[/protocol]`; TCP only. */
function portTarget(mapping: string, service: string): number {
  const [address = '', protocol = 'tcp'] = mapping.split('/')
  const text = address.slice(address.lastIndexOf(':') + 1)
  const port = Number(text)
  if (protocol !== 'tcp' || !/^\d+$/.test(text) || port < 1 || port > 65_535) {
    return rejectDirective(
      service,
      'ports',
      `"${mapping}" must map one TCP container port (no ranges / udp)`,
    )
  }
  return port
}

interface ResourceRequest {
  memory?: string
  cpus?: string
  pids?: number
}

function lowerResources(source: ComposeServiceSource, ctx: PlannedContext): ResourceRequest {
  const { name, config } = source
  const request: ResourceRequest = {}
  const set = <K extends keyof ResourceRequest>(
    key: K,
    value: ResourceRequest[K],
    from: string,
  ): void => {
    if (value === undefined) return
    if (request[key] !== undefined)
      rejectDirective(name, from, `conflicts with another ${key} limit`)
    request[key] = value
  }
  const deploy = config.deploy
  if (isPlainMapping(deploy)) {
    for (const [key, value] of Object.entries(deploy)) {
      switch (key) {
        case 'resources': {
          const resources = isPlainMapping(value) ? value : {}
          if (resources.reservations !== undefined) {
            ctx.telemetry.push({
              kind: 'directive_dropped',
              service: name,
              directive: 'deploy.resources.reservations',
            })
          }
          const limits = isPlainMapping(resources.limits) ? resources.limits : {}
          set(
            'memory',
            limits.memory === undefined ? undefined : String(limits.memory),
            'deploy.resources.limits.memory',
          )
          set(
            'cpus',
            limits.cpus === undefined ? undefined : String(limits.cpus),
            'deploy.resources.limits.cpus',
          )
          set(
            'pids',
            limits.pids === undefined ? undefined : Number(limits.pids),
            'deploy.resources.limits.pids',
          )
          break
        }
        case 'replicas':
          if (value !== 1)
            rejectDirective(name, 'deploy.replicas', 'the lab boots exactly one replica')
          break
        case 'mode':
          if (value !== 'replicated')
            rejectDirective(name, 'deploy.mode', 'only "replicated" is lowered')
          break
        case 'labels':
        case 'restart_policy':
        case 'update_config':
        case 'rollback_config':
        case 'placement':
        case 'endpoint_mode':
          // Swarm orchestration only: the lab supervisor owns restarts and placement.
          ctx.telemetry.push({
            kind: 'directive_dropped',
            service: name,
            directive: `deploy.${key}`,
          })
          break
        default:
          rejectDirective(name, `deploy.${key}`, 'not lowered')
      }
    }
  }
  set('memory', config.mem_limit === undefined ? undefined : String(config.mem_limit), 'mem_limit')
  set('cpus', config.cpus === undefined ? undefined : String(config.cpus), 'cpus')
  set('pids', config.pids_limit === undefined ? undefined : Number(config.pids_limit), 'pids_limit')
  return request
}

function applyResources(spec: LabServiceSpec, request: ResourceRequest, name: string): void {
  if (request.memory !== undefined) {
    const bytes = parseLabByteSize(request.memory)
    if (bytes === null || bytes <= 0)
      rejectDirective(name, 'memory', `invalid byte size "${request.memory}"`)
    spec.memoryLimit = `${Math.ceil(bytes / 1024)}k`
  }
  if (request.cpus !== undefined) {
    const cpus = Number(request.cpus)
    if (!Number.isFinite(cpus) || cpus <= 0)
      rejectDirective(name, 'cpus', `invalid cpu count "${request.cpus}"`)
    spec.cpus = String(cpus)
  }
  if (request.pids !== undefined) {
    if (!Number.isInteger(request.pids))
      rejectDirective(name, 'pids', `invalid pids limit "${request.pids}"`)
    spec.pidsLimit = request.pids
  }
}

/** Reject every forbidden security directive; `ports` lowers separately (never a host publish). */
function rejectForbiddenKeys(source: ComposeServiceSource): void {
  const { name, config } = source
  for (const key of Object.keys(config)) {
    if (key.startsWith('x-')) continue
    const lower = key.toLowerCase()
    if (lower === 'secrets' || lower === 'configs') {
      rejectDirective(
        name,
        key,
        `${lower} are not supported; pass values through environment or env_file`,
      )
    }
    if (lower === 'ports' || !FORBIDDEN_COMPOSE_KEYS.has(lower)) continue
    const value = config[key]
    const isEmptyList = Array.isArray(value) && value.length === 0
    const isFalseFlag = lower === 'privileged' && (value === false || value === 'false')
    if (!isEmptyList && !isFalseFlag) {
      throw new Error(
        `Forbidden unsafe compose directive "${key}" rejected on lab service "${name}".`,
      )
    }
  }
}

function rejectRootUser(name: string, user: string | undefined): void {
  if (user === undefined) return
  const userValue = user.trim()
  const [uidPart = '', gidPart] = userValue.split(':')
  if (
    /^0+$/.test(uidPart) ||
    uidPart.toLowerCase() === 'root' ||
    (gidPart !== undefined && (/^0+$/.test(gidPart) || gidPart.toLowerCase() === 'root'))
  ) {
    throw new Error(
      `Forbidden root user "${userValue}" rejected on lab service "${name}"; lab containers must run as non-root.`,
    )
  }
}

function lowerMounts(source: ComposeServiceSource, ctx: ComposeLoweringContext): LabServiceMount[] {
  const { name, config, normalized } = source
  const mounts: LabServiceMount[] = []
  // Detached contexts lower `volumes` via `lowerStackPrivateVolumes` (named volumes only; everything else fails closed).
  if (normalized.volumes.length > 0 && ctx.kind === 'planned') {
    const rawVolumes = Array.isArray(config.volumes) ? config.volumes : []
    normalized.volumes.forEach((volume, index) => {
      mounts.push(lowerVolume(volume, rawVolumes[index], index, name, ctx))
    })
  }
  if (config.tmpfs !== undefined) {
    requirePlan(ctx, name, 'tmpfs', 'tmpfs overlays; DB data dirs are provisioned automatically')
    mounts.push(...lowerTmpfs(config.tmpfs, name))
  }
  return mounts
}

export function lowerComposeServiceSource(
  source: ComposeServiceSource,
  ctx: ComposeLoweringContext,
): LabServiceSpec {
  const { name, config, normalized } = source
  if (!SAFE_SERVICE_NAME.test(name)) {
    throw new Error(`Invalid lab service name "${name}": must match ${SAFE_SERVICE_NAME.source}.`)
  }
  rejectForbiddenKeys(source)
  rejectRootUser(name, normalized.user)

  let internalPort = normalized.expose.length > 0 ? normalized.expose[0] : undefined
  if (normalized.ports.length > 0) {
    if (ctx.kind === 'detached') {
      throw new Error(
        `Forbidden unsafe compose directive "ports" rejected on lab service "${name}": ` +
          'lab targets are reached through a loopback-only proxy and never publish host ports.',
      )
    }
    const targets = normalized.ports.map(mapping => portTarget(mapping, name))
    internalPort ??= targets[0]
    for (const mapping of normalized.ports) {
      ctx.telemetry.push({ kind: 'port_publish_dropped', service: name, mapping })
    }
  }

  if (config.deploy !== undefined)
    requirePlan(ctx, name, 'deploy', 'use memoryLimit/cpus/pidsLimit')
  if (config.profiles !== undefined)
    requirePlan(ctx, name, 'profiles', 'profiles are selected by the plan')
  if (config.env_file !== undefined) {
    requirePlan(ctx, name, 'env_file', 'pass environment values explicitly')
  }

  // Detached (LabRunner) lowering admits stack-private named volumes; a plan lowers every mount via `lowerMounts`.
  const namedVolumes = ctx.kind === 'detached' ? lowerStackPrivateVolumes(source) : []

  let build: LabServiceBuild | undefined
  if (ctx.kind === 'planned' && normalized.build) build = lowerBuild(source, ctx)
  else checkDetachedBuild(source)
  const dockerfile = build
    ? build.context === '.'
      ? build.dockerfile
      : undefined
    : normalized.build?.dockerfile
  if (
    dockerfile &&
    (dockerfile.startsWith('/') || dockerfile.includes('..') || dockerfile.includes('\0'))
  ) {
    throw new Error(`Unsafe dockerfile path "${dockerfile}" rejected on lab service "${name}".`)
  }

  const user = normalized.user?.trim() || undefined

  let image: string | undefined
  if (normalized.image !== undefined) {
    image = assertSafeLabImageReference(normalized.image, `compose service "${name}"`)
  } else if (config.image !== undefined && config.image !== null) {
    image = assertSafeLabImageReference(config.image, `compose service "${name}"`)
  }

  const fromFiles =
    ctx.kind === 'planned' && config.env_file !== undefined
      ? lowerEnvFiles(config.env_file, name, ctx)
      : undefined
  const env = fromFiles ? { ...fromFiles, ...normalized.environment } : normalized.environment
  if (env) validateEnvMap(env, `service "${name}"`)

  if (
    internalPort !== undefined &&
    (!Number.isInteger(internalPort) || internalPort < 1 || internalPort > 65_535)
  ) {
    throw new Error(`Invalid expose port "${internalPort}" on lab service "${name}".`)
  }

  const healthcheck = composeHealthcheckToSpec(normalized.healthcheck)
  const healthPath = deriveHealthPathFromHealthcheck(healthcheck)
  const spec: LabServiceSpec = {
    name,
    ...(image !== undefined ? { image } : {}),
    ...(dockerfile !== undefined ? { dockerfile } : {}),
    ...(normalized.command !== undefined ? { command: normalized.command } : {}),
    ...(normalized.entrypoint !== undefined ? { entrypoint: normalized.entrypoint } : {}),
    ...(internalPort !== undefined ? { internalPort } : {}),
    ...(healthPath !== undefined ? { healthPath } : {}),
    ...(healthcheck !== undefined ? { healthcheck } : {}),
    ...(env !== undefined ? { env } : {}),
    ...(normalized.dependsOn.length > 0 ? { dependsOn: normalized.dependsOn } : {}),
    ...(normalized.networkAliases.length > 0 ? { networkAliases: normalized.networkAliases } : {}),
    ...(user !== undefined ? { user } : {}),
    ...(namedVolumes.length > 0 ? { namedVolumes } : {}),
  }
  const mounts = lowerMounts(source, ctx)
  if (ctx.kind === 'planned') {
    if (build) spec.build = build
    if (mounts.length > 0) spec.mounts = mounts
    if (normalized.workingDir !== undefined)
      spec.workingDir = containerPath(normalized.workingDir, 'working_dir', name)
    applyResources(spec, lowerResources(source, ctx), name)
  }
  return spec
}

const VOLUME_MAPPING_LOWERED_KEYS: ReadonlySet<string> = new Set([
  'type',
  'source',
  'target',
  'read_only',
])

/**
 * Lower compose `volumes:` to stack-private named volumes only. Host bind mounts, tmpfs overlays, anonymous volumes,
 * and per-mount driver options (`volume.nocopy`, `bind.*`, `consistency`, SELinux `z` modes) fail closed, so no
 * compose volume semantics are silently dropped. The lab never honours a top-level `external:` / `driver:` declaration:
 * every name is provisioned as a fresh per-run labelled local volume and removed at teardown.
 */
function lowerStackPrivateVolumes(source: ComposeServiceSource): LabNamedVolumeMount[] {
  const { name, config, normalized } = source
  const rawEntries: unknown[] = Array.isArray(config.volumes) ? config.volumes : []
  const mounts: LabNamedVolumeMount[] = []
  normalized.volumes.forEach((volume, index) => {
    const raw = rawEntries[index]
    const reject = (reason: string): never => {
      throw new Error(
        `Forbidden unsafe compose volume directive "${volume.raw}" rejected on lab service "${name}": ${reason}.`,
      )
    }
    if (volume.type !== 'volume')
      reject('only stack-private named volumes are supported (no host bind mounts or tmpfs)')
    if (volume.source === undefined || volume.target === undefined)
      reject('anonymous volumes are not supported; declare a named volume')
    if (typeof raw === 'string') {
      const modes = raw.split(':').slice(2)
      if (modes.length > 1 || modes.some(mode => mode !== 'ro' && mode !== 'rw'))
        reject('only the "ro" / "rw" volume modes are supported')
    } else if (raw && typeof raw === 'object') {
      const extra = Object.keys(raw).filter(key => !VOLUME_MAPPING_LOWERED_KEYS.has(key))
      if (extra.length > 0) reject(`unsupported volume options ${extra.join(', ')}`)
    }
    const mount = assertSafeLabNamedVolumeMount(
      {
        name: volume.source ?? '',
        target: volume.target ?? '',
        readOnly: volume.readOnly === true,
      },
      name,
    )
    if (mounts.some(existing => existing.target === mount.target))
      reject(`duplicate volume target "${mount.target}"`)
    mounts.push(mount)
  })
  return mounts
}

/**
 * A compose named volume shared by two services would need one volume mounted into both; the lab provisions one
 * volume per service mount, so a shared name fails closed instead of silently splitting the data.
 */
export function assertLabNamedVolumesUnshared(services: readonly LabServiceSpec[]): void {
  const owners = new Map<string, string>()
  for (const service of services) {
    for (const mount of service.namedVolumes ?? []) {
      const owner = owners.get(mount.name)
      if (owner !== undefined && owner !== service.name) {
        throw new Error(
          `Unsupported shared compose volume "${mount.name}" on lab services "${owner}" and "${service.name}": ` +
            'stack-private volumes are provisioned per service.',
        )
      }
      owners.set(mount.name, service.name)
    }
  }
}

/** Sanitize-only entry point for callers without a boot plan (see `ComposeLoweringContext`). */
export function validateComposeServiceSource(source: ComposeServiceSource): LabServiceSpec {
  return lowerComposeServiceSource(source, DETACHED)
}

/**
 * Structural primary-service choice (no service-name tables): the only service, else the one listening on the
 * operator-pinned `internalPort`, else the unique dependency sink (no other service depends on it), narrowed to the
 * one built from the repo, then to the one that listens on a port; a remaining tie resolves to the first declared
 * candidate. `basis` names the rule that decided, so plans report it as telemetry.
 */
export function choosePrimaryServiceWithBasis(
  services: readonly LabServiceSpec[],
  labConfig: Pick<LabConfig, 'internalPort'>,
): { service: LabServiceSpec; basis: LabPrimaryServiceBasis } {
  const [first, ...rest] = services
  if (first === undefined) {
    throw new LabBootError('LAB_COMPOSE_NO_SERVICES', 'the lab stack has no services.')
  }
  if (rest.length === 0) return { service: first, basis: 'single_service' }
  const unique = (pool: readonly LabServiceSpec[], keep: (s: LabServiceSpec) => boolean) => {
    const [hit, ...others] = pool.filter(keep)
    return others.length === 0 ? hit : undefined
  }
  const pinned = labConfig.internalPort
  const byPort = pinned === undefined ? undefined : unique(services, s => s.internalPort === pinned)
  if (byPort) return { service: byPort, basis: 'internal_port' }
  const dependedOn = new Set(services.flatMap(s => s.dependsOn ?? []))
  const sinks = services.filter(s => !dependedOn.has(s.name))
  const sink = unique(sinks, () => true)
  if (sink) return { service: sink, basis: 'dependency_sink' }
  const repoBuilt = unique(sinks, s => s.image === undefined)
  if (repoBuilt) return { service: repoBuilt, basis: 'repo_build' }
  const listening = unique(sinks, s => s.internalPort !== undefined)
  if (listening) return { service: listening, basis: 'listening_port' }
  return { service: sinks[0] ?? first, basis: 'declaration_order' }
}

export function choosePrimaryService(
  services: readonly LabServiceSpec[],
  labConfig: Pick<LabConfig, 'internalPort'>,
): LabServiceSpec {
  return choosePrimaryServiceWithBasis(services, labConfig).service
}
