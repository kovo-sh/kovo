/**
 * Total, fail-closed Compose service lowering into `LabServiceSpec` for `LabRunner` stacks.
 *
 * Admitted: image / repo-root build (no args / target), command / entrypoint, `expose`, environment, `depends_on`,
 * network aliases (and `container_name` as one), a non-root `user`, `working_dir`, `hostname`, `init`, healthchecks,
 * stack-private named volumes (each a fresh per-run labelled volume), and `mem_limit` / `cpus` / `pids_limit` /
 * `deploy.resources.limits.{memory,cpus,pids}` (clamped to registered ceilings at launch).
 * {@link SERVICE_KEY_HANDLING} names what happens to every key the parser admits: lowered, decided by the lab itself,
 * or rejected with an explicit reason; nothing is silently dropped.
 */
import type { ComposeServiceKey, ComposeServiceSource } from '../../compose-parse.ts'
import { classifyDeclaredContainerUser } from './lab-container-user.ts'
import {
  isForbiddenComposeKey,
  LabBootError,
  SAFE_SERVICE_NAME,
  assertSafeLabImageReference,
  assertSafeLabNamedVolumeMount,
  composeHealthcheckToSpec,
  deriveHealthPathFromHealthcheck,
  lowerProcessSettings,
  validateEnvMap,
} from './lab-proxy-spec.ts'
import type { LabConfig, LabNamedVolumeMount, LabServiceSpec } from './lab-proxy-spec.ts'

function rejectDirective(service: string, directive: string, reason: string): never {
  throw new Error(
    `Unsupported compose service directive "${directive}" rejected on lab service "${service}": ${reason}.`,
  )
}

/**
 * `lowered`: reaches the `LabServiceSpec`, or its own lowering refuses it. `forbidden`: {@link rejectForbiddenKeys}.
 * `lab_owned`: the lab decides it for every container, whatever the file says: lifecycle (`restart`,
 * `stop_grace_period`), `labels`, `logging`, `cap_drop` (always ALL) and `read_only` (on, except for database images).
 */
type ServiceKeyHandling = 'lowered' | 'forbidden' | 'lab_owned' | { readonly reject: string }

const LAB_RESOLVER = { reject: 'the lab runs its own resolver on an isolated network' } as const
const NO_TERMINAL = { reject: 'lab containers run without a terminal or an open stdin' } as const

const SERVICE_KEY_HANDLING: Readonly<Record<ComposeServiceKey, ServiceKeyHandling>> = {
  image: 'lowered',
  build: 'lowered',
  command: 'lowered',
  entrypoint: 'lowered',
  environment: 'lowered',
  expose: 'lowered',
  depends_on: 'lowered',
  volumes: 'lowered',
  healthcheck: 'lowered',
  networks: 'lowered',
  container_name: 'lowered',
  hostname: 'lowered',
  user: 'lowered',
  working_dir: 'lowered',
  init: 'lowered',
  mem_limit: 'lowered',
  cpus: 'lowered',
  pids_limit: 'lowered',
  deploy: 'lowered',
  ports: 'forbidden',
  network_mode: 'forbidden',
  cap_add: 'forbidden',
  devices: 'forbidden',
  privileged: 'forbidden',
  pid: 'forbidden',
  ipc: 'forbidden',
  uts: 'forbidden',
  userns_mode: 'forbidden',
  security_opt: 'forbidden',
  sysctls: 'forbidden',
  extra_hosts: 'forbidden',
  restart: 'lab_owned',
  stop_grace_period: 'lab_owned',
  labels: 'lab_owned',
  logging: 'lab_owned',
  cap_drop: 'lab_owned',
  read_only: 'lab_owned',
  profiles: { reject: 'profiles are not selected by the lab' },
  env_file: { reject: 'pass environment values explicitly' },
  tmpfs: { reject: 'tmpfs overlays; DB data dirs are provisioned automatically' },
  secrets: { reject: 'secrets are not supported; pass values through environment' },
  configs: { reject: 'configs are not supported; pass values through environment' },
  shm_size: { reject: 'lab containers keep the engine default /dev/shm size' },
  platform: { reject: 'the lab runs the image for the platform of its engine' },
  tty: NO_TERMINAL,
  stdin_open: NO_TERMINAL,
  ulimits: { reject: 'lab containers keep the engine default ulimits' },
  oom_score_adj: { reject: 'the lab does not tune the OOM killer' },
  memswap_limit: { reject: 'lab containers get no swap beyond their memory limit' },
  dns: LAB_RESOLVER,
  dns_search: LAB_RESOLVER,
  domainname: LAB_RESOLVER,
  mac_address: { reject: 'the engine assigns the address' },
}

/** Reject every directive the lab cannot honour; `null` and `false` declare nothing beyond the default. */
function rejectUnhonouredKeys({ name, config }: ComposeServiceSource): void {
  for (const [key, handling] of Object.entries(SERVICE_KEY_HANDLING)) {
    const value = config[key]
    if (typeof handling === 'string' || value === undefined || value === null || value === false)
      continue
    rejectDirective(name, key, handling.reject)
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

/** Reject every forbidden security directive; `ports` lowers separately (never a host publish). */
function rejectForbiddenKeys(source: ComposeServiceSource): void {
  const { name, config } = source
  for (const key of Object.keys(config)) {
    if (key.startsWith('x-')) continue
    const lower = key.toLowerCase()
    if (lower === 'ports' || !isForbiddenComposeKey(lower)) continue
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
  if (classifyDeclaredContainerUser(user).kind !== 'root') return
  throw new Error(
    `Forbidden root user "${user?.trim()}" rejected on lab service "${name}"; lab containers must run as non-root.`,
  )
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

  const limits = lowerResourceLimits(name, config)
  rejectUnhonouredKeys(source)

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
  const networkAliases = lowerNetworkAliases(source)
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
    ...(networkAliases.length > 0 ? { networkAliases } : {}),
    ...(user !== undefined ? { user } : {}),
    ...(namedVolumes.length > 0 ? { namedVolumes } : {}),
    ...lowerProcessSettings(name, {
      workingDir: normalized.workingDir,
      hostname: config.hostname,
      init: config.init,
    }),
    ...limits,
  }
}

/** Network aliases plus `container_name`, which Compose's DNS answers too; the lab names the container itself. */
function lowerNetworkAliases({ name, config, normalized }: ComposeServiceSource): string[] {
  const containerName = config.container_name
  if (containerName === undefined || containerName === null) return normalized.networkAliases
  if (typeof containerName !== 'string' || !SAFE_SERVICE_NAME.test(containerName))
    rejectDirective(
      name,
      'container_name',
      `the lab answers it as a network alias, which must match ${SAFE_SERVICE_NAME.source}`,
    )
  return [...new Set([...normalized.networkAliases, containerName])]
}

/**
 * Docker / compose memory size (`512m`, `2g`, `1.5gb`, `1048576b`, bare number = MiB as `--memory` documents for the
 * lab config) in MiB, or `null` when unparseable.
 */
export function parseDockerMemoryLimitMb(raw: string | undefined): number | null {
  if (!raw) return null
  const match = /^(\d+(?:\.\d+)?)\s*(?:([kmg])b?|(b))?$/i.exec(raw.trim())
  if (!match) return null
  const amount = Number(match[1])
  if (!Number.isFinite(amount) || amount <= 0) return null
  if (match[3] !== undefined) return Math.max(1, Math.ceil(amount / 1024 ** 2))
  const unit = (match[2] ?? 'm').toLowerCase()
  if (unit === 'g') return Math.round(amount * 1024)
  if (unit === 'k') return Math.max(1, Math.round(amount / 1024))
  return Math.round(amount)
}

/** A compose memory value (`"2g"` string, or an integer byte count) as a lab `memoryLimit`, rejecting anything else. */
function lowerMemoryValue(service: string, directive: string, value: unknown): string {
  const text = typeof value === 'number' && Number.isSafeInteger(value) ? `${value}b` : value
  const mb = typeof text === 'string' ? parseDockerMemoryLimitMb(text) : null
  if (mb === null)
    rejectDirective(service, directive, `unparseable memory size ${JSON.stringify(value)}`)
  return `${mb}m`
}

function lowerCpusValue(service: string, directive: string, value: unknown): string {
  const cpus = typeof value === 'string' || typeof value === 'number' ? Number(value) : Number.NaN
  if (!Number.isFinite(cpus) || cpus <= 0)
    rejectDirective(service, directive, `invalid cpus ${JSON.stringify(value)}`)
  return String(cpus)
}

/** A positive whole PIDs limit (a string one comes from `${VAR}`); `-1` (unlimited) is never given to a lab container. */
function lowerPidsValue(service: string, directive: string, value: unknown): number {
  const pids = typeof value === 'string' || typeof value === 'number' ? Number(value) : Number.NaN
  if (!Number.isSafeInteger(pids) || pids <= 0)
    rejectDirective(
      service,
      directive,
      `not a positive integer pids limit: ${JSON.stringify(value)}`,
    )
  return pids
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

/**
 * Lowers compose `mem_limit` / `cpus` / `pids_limit` and `deploy.resources.limits.{memory,cpus,pids}` onto the lab's
 * `memoryLimit` / `cpus` / `pidsLimit` (launch clamps them to the registered container ceilings). Every other `deploy`
 * key fails closed, as does a service-level limit that disagrees with its `deploy.resources.limits` twin.
 */
function lowerResourceLimits(
  name: string,
  config: ComposeServiceSource['config'],
): Pick<LabServiceSpec, 'memoryLimit' | 'cpus' | 'pidsLimit'> {
  const out: Pick<LabServiceSpec, 'memoryLimit' | 'cpus' | 'pidsLimit'> = {}
  const memLimit = config.mem_limit
  if (memLimit !== undefined && memLimit !== null)
    out.memoryLimit = lowerMemoryValue(name, 'mem_limit', memLimit)
  if (config.cpus !== undefined && config.cpus !== null)
    out.cpus = lowerCpusValue(name, 'cpus', config.cpus)
  if (config.pids_limit !== undefined && config.pids_limit !== null)
    out.pidsLimit = lowerPidsValue(name, 'pids_limit', config.pids_limit)
  const deploy: unknown = config.deploy
  if (deploy === undefined || deploy === null) return out
  const only = (value: unknown, key: string, path: string): Record<string, unknown> => {
    if (!isRecord(value)) rejectDirective(name, path, 'expected a mapping')
    const extra = Object.keys(value).filter(k => k !== key)
    if (extra.length > 0)
      rejectDirective(name, `${path}.${extra[0]}`, `only ${path}.${key} is honoured by the lab`)
    return value
  }
  const resources = only(deploy, 'resources', 'deploy').resources
  if (resources === undefined) return out
  const limits = only(resources, 'limits', 'deploy.resources').limits
  if (!isRecord(limits)) rejectDirective(name, 'deploy.resources.limits', 'expected a mapping')
  for (const [key, value] of Object.entries(limits)) {
    const path = `deploy.resources.limits.${key}`
    if (key === 'memory') {
      const memoryLimit = lowerMemoryValue(name, path, value)
      if (out.memoryLimit !== undefined && out.memoryLimit !== memoryLimit)
        rejectDirective(name, path, `conflicts with mem_limit ${out.memoryLimit}`)
      out.memoryLimit = memoryLimit
    } else if (key === 'cpus') {
      const cpus = lowerCpusValue(name, path, value)
      if (out.cpus !== undefined && out.cpus !== cpus)
        rejectDirective(name, path, `conflicts with cpus ${out.cpus}`)
      out.cpus = cpus
    } else if (key === 'pids') {
      const pidsLimit = lowerPidsValue(name, path, value)
      if (out.pidsLimit !== undefined && out.pidsLimit !== pidsLimit)
        rejectDirective(name, path, `conflicts with pids_limit ${out.pidsLimit}`)
      out.pidsLimit = pidsLimit
    } else {
      rejectDirective(name, path, 'only memory, cpus and pids limits are honoured')
    }
  }
  return out
}

/** Long-syntax compose volume keys this lowering consumes; any other key fails closed. */
const VOLUME_MAPPING_LOWERED_KEYS: Readonly<
  Record<'type' | 'source' | 'target' | 'read_only', true>
> = {
  type: true,
  source: true,
  target: true,
  read_only: true,
}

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
      const extra = Object.keys(raw).filter(key => !Object.hasOwn(VOLUME_MAPPING_LOWERED_KEYS, key))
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
 * Structural primary-service choice (no image, port or service-name tables): the only service, else the one listening
 * on the operator-pinned `internalPort`. Otherwise the dependency sinks (no other service `depends_on` them, so a
 * depended-on backing store is never the target): the only one, else the only one built from the repo, else the only
 * one listening on a port. A surviving tie fails closed: the lab never guesses. A pin only selects a service that
 * declares its port, so the remedy names both halves (the declaration and the pin).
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
  const pool = sinks.length > 0 ? sinks : services
  const chosen =
    unique(pool, () => true) ??
    unique(pool, s => s.dockerfile !== undefined || s.image === undefined) ??
    unique(pool, s => s.internalPort !== undefined)
  if (chosen === undefined) {
    throw new LabBootError(
      'LAB_PRIMARY_SERVICE_AMBIGUOUS',
      `lab services ${pool.map(s => `"${s.name}"`).join(', ')} could each be the target` +
        (pinned === undefined
          ? ''
          : ` and labConfig.internalPort ${pinned} is not the declared port of exactly one service`) +
        ': declare the application port on exactly one service (first compose `expose:` entry, or ' +
        '`internalPort` in labConfig.services) and set labConfig.internalPort to that port.',
    )
  }
  return chosen
}
