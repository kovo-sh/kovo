/**
 * Total, fail-closed Compose service lowering into `LabServiceSpec` for `LabRunner` stacks.
 *
 * Admitted: image / repo-root build (no args / target), command / entrypoint, `expose`, environment, `depends_on`,
 * network aliases, a non-root `user`, healthchecks, and stack-private named volumes (each a fresh per-run labelled
 * volume). Every other directive the lab cannot honour (`ports` host publishes, binds, tmpfs, `deploy`, `profiles`,
 * `env_file`, forbidden security keys) is rejected with an explicit reason; nothing is silently dropped.
 */
import type { ComposeServiceSource } from '../../compose-parse.ts'
import {
  FORBIDDEN_COMPOSE_KEYS,
  LabBootError,
  SAFE_SERVICE_NAME,
  assertSafeLabImageReference,
  assertSafeLabNamedVolumeMount,
  composeHealthcheckToSpec,
  deriveHealthPathFromHealthcheck,
  validateEnvMap,
} from './lab-proxy-spec.ts'
import type { LabConfig, LabNamedVolumeMount, LabServiceSpec } from './lab-proxy-spec.ts'

function rejectDirective(service: string, directive: string, reason: string): never {
  throw new Error(
    `Unsupported compose service directive "${directive}" rejected on lab service "${service}": ${reason}.`,
  )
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

/** Lower one compose service into a `LabServiceSpec`, rejecting every directive the lab cannot honour. */
export function validateComposeServiceSource(source: ComposeServiceSource): LabServiceSpec {
  const { name, config, normalized } = source
  if (!SAFE_SERVICE_NAME.test(name)) {
    throw new Error(`Invalid lab service name "${name}": must match ${SAFE_SERVICE_NAME.source}.`)
  }
  rejectForbiddenKeys(source)
  rejectRootUser(name, normalized.user)

  const internalPort = normalized.expose.length > 0 ? normalized.expose[0] : undefined
  if (normalized.ports.length > 0) {
    throw new Error(
      `Forbidden unsafe compose directive "ports" rejected on lab service "${name}": ` +
        'lab targets are reached through a loopback-only proxy and never publish host ports.',
    )
  }

  if (config.deploy !== undefined) rejectDirective(name, 'deploy', 'use memoryLimit/cpus/pidsLimit')
  if (config.profiles !== undefined)
    rejectDirective(name, 'profiles', 'profiles are not selected by the lab')
  if (config.env_file !== undefined)
    rejectDirective(name, 'env_file', 'pass environment values explicitly')
  if (config.tmpfs !== undefined) {
    rejectDirective(name, 'tmpfs', 'tmpfs overlays; DB data dirs are provisioned automatically')
  }

  const namedVolumes = lowerStackPrivateVolumes(source)
  checkDetachedBuild(source)
  const dockerfile = normalized.build?.dockerfile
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

  const env = normalized.environment
  if (env) validateEnvMap(env, `service "${name}"`)

  if (
    internalPort !== undefined &&
    (!Number.isInteger(internalPort) || internalPort < 1 || internalPort > 65_535)
  ) {
    throw new Error(`Invalid expose port "${internalPort}" on lab service "${name}".`)
  }

  const healthcheck = composeHealthcheckToSpec(normalized.healthcheck)
  const healthPath = deriveHealthPathFromHealthcheck(healthcheck)
  return {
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

/**
 * Structural primary-service choice (no service-name tables): the only service, else the one listening on the
 * operator-pinned `internalPort`, else the unique dependency sink (no other service depends on it), narrowed to the
 * one built from the repo, then to the one that listens on a port; a remaining tie resolves to the first declared
 * candidate.
 */
export function choosePrimaryService(
  services: readonly LabServiceSpec[],
  labConfig: Pick<LabConfig, 'internalPort'>,
): LabServiceSpec {
  const [first, ...rest] = services
  if (first === undefined) {
    throw new LabBootError('LAB_COMPOSE_NO_SERVICES', 'the lab stack has no services.')
  }
  if (rest.length === 0) return first
  const unique = (pool: readonly LabServiceSpec[], keep: (s: LabServiceSpec) => boolean) => {
    const [hit, ...others] = pool.filter(keep)
    return others.length === 0 ? hit : undefined
  }
  const pinned = labConfig.internalPort
  const byPort = pinned === undefined ? undefined : unique(services, s => s.internalPort === pinned)
  if (byPort) return byPort
  const dependedOn = new Set(services.flatMap(s => s.dependsOn ?? []))
  const sinks = services.filter(s => !dependedOn.has(s.name))
  return (
    unique(sinks, () => true) ??
    unique(sinks, s => s.image === undefined) ??
    unique(sinks, s => s.internalPort !== undefined) ??
    sinks[0] ??
    first
  )
}
