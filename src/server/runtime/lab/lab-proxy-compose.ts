import type { ComposeServiceSource } from '../../compose-parse.ts'
import {
  FORBIDDEN_COMPOSE_KEYS,
  SAFE_SERVICE_NAME,
  assertSafeLabImageReference,
  assertSafeLabNamedVolumeMount,
  composeHealthcheckToSpec,
  deriveHealthPathFromHealthcheck,
  validateEnvMap,
} from './lab-proxy-spec.ts'
import type { LabConfig, LabNamedVolumeMount, LabServiceSpec } from './lab-proxy-spec.ts'

const COMPOSE_UNSUPPORTED_SERVICE_DIRECTIVES: ReadonlyMap<string, string> = new Map([
  ['env_file', 'env_file is not supported; pass environment values explicitly'],
  ['volumes_from', 'volumes_from is not supported'],
  ['extends', 'extends is not supported'],
  ['links', 'links is not supported'],
  ['tmpfs', 'tmpfs overlays are not supported; DB data dirs are provisioned automatically'],
  ['deploy', 'deploy is not supported; use memoryLimit/cpus/pidsLimit'],
  ['profiles', 'profiles are not supported'],
  ['secrets', 'secrets are not supported'],
  ['configs', 'configs are not supported'],
])

export function validateComposeServiceSource(source: ComposeServiceSource): LabServiceSpec {
  const { name, config, normalized } = source
  if (!SAFE_SERVICE_NAME.test(name)) {
    throw new Error(`Invalid lab service name "${name}": must match ${SAFE_SERVICE_NAME.source}.`)
  }

  // Reject every forbidden/unsupported directive explicitly: never let an unrecognised Compose
  // key silently become no-op semantics.
  for (const key of Object.keys(config)) {
    if (key.startsWith('x-')) continue
    const lower = key.toLowerCase()
    if (COMPOSE_UNSUPPORTED_SERVICE_DIRECTIVES.has(lower)) {
      throw new Error(
        `Unsupported compose service directive "${key}" rejected on lab service "${name}": ` +
          `${COMPOSE_UNSUPPORTED_SERVICE_DIRECTIVES.get(lower)}.`,
      )
    }
    if (FORBIDDEN_COMPOSE_KEYS.has(lower)) {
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

  if (normalized.ports.length > 0) {
    throw new Error(
      `Forbidden unsafe compose directive "ports" rejected on lab service "${name}": ` +
        'lab targets are reached through a loopback-only proxy and never publish host ports.',
    )
  }

  const namedVolumes = lowerStackPrivateVolumes(source)

  if (normalized.build) {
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

  const dockerfile = normalized.build?.dockerfile
  if (
    dockerfile &&
    (dockerfile.startsWith('/') || dockerfile.includes('..') || dockerfile.includes('\0'))
  ) {
    throw new Error(`Unsafe dockerfile path "${dockerfile}" rejected on lab service "${name}".`)
  }

  const user = normalized.user?.trim() || undefined
  if (user !== undefined) {
    const [uidPart = '', gidPart] = user.split(':')
    if (
      /^0+$/.test(uidPart) ||
      uidPart.toLowerCase() === 'root' ||
      (gidPart !== undefined && (/^0+$/.test(gidPart) || gidPart.toLowerCase() === 'root'))
    ) {
      throw new Error(
        `Forbidden root user "${user}" rejected on lab service "${name}"; lab containers must run as non-root.`,
      )
    }
  }

  let image: string | undefined
  if (normalized.image !== undefined) {
    image = assertSafeLabImageReference(normalized.image, `compose service "${name}"`)
  } else if (config.image !== undefined && config.image !== null) {
    image = assertSafeLabImageReference(config.image, `compose service "${name}"`)
  }

  const env = normalized.environment
  if (env) validateEnvMap(env, `service "${name}"`)

  const healthcheck = composeHealthcheckToSpec(normalized.healthcheck)
  const healthPath = deriveHealthPathFromHealthcheck(healthcheck)

  const internalPort = normalized.expose.length > 0 ? normalized.expose[0] : undefined
  if (
    internalPort !== undefined &&
    (!Number.isInteger(internalPort) || internalPort < 1 || internalPort > 65_535)
  ) {
    throw new Error(`Invalid expose port "${internalPort}" on lab service "${name}".`)
  }

  const command = normalized.command
  const dependsOn = normalized.dependsOn.length > 0 ? normalized.dependsOn : undefined
  const networkAliases =
    normalized.networkAliases.length > 0 ? normalized.networkAliases : undefined

  return {
    name,
    image,
    dockerfile,
    command,
    entrypoint: normalized.entrypoint,
    internalPort,
    healthPath,
    healthcheck,
    env,
    dependsOn,
    networkAliases,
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

export function choosePrimaryService(
  services: readonly LabServiceSpec[],
  labConfig: LabConfig,
): LabServiceSpec {
  return (
    services.find(s => s.name === 'app') ??
    services.find(s => s.name === 'web' || s.name === 'api') ??
    (labConfig.internalPort
      ? services.find(s => s.internalPort === labConfig.internalPort)
      : undefined) ??
    services[0]
  )
}
