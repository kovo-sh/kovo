import { validateOciImageReference } from '../../compose-parse.ts'
import type { ComposeHealthcheckSpec } from '../../compose-parse.ts'
import { checkHostName } from './sandbox-rule-add-host.ts'
import type { SandboxRuleRole } from './sandbox-rule.ts'

export { LAB_LABELS } from './lab-labels.ts'

export interface LabServiceHealthcheck {
  test?: string | string[]
  intervalMs?: number
  timeoutMs?: number
  retries?: number
  startPeriodMs?: number
  disabled?: boolean
}

export interface LabServiceSpec {
  name: string
  image?: string
  dockerfile?: string
  startCommand?: string
  command?: string | string[]
  entrypoint?: string | string[]
  internalPort?: number
  healthPath?: string
  healthcheck?: LabServiceHealthcheck
  env?: Record<string, string>
  memoryLimit?: string
  cpus?: string
  pidsLimit?: number
  dependsOn?: string[]
  networkAliases?: string[]
  /** Compose `user:` as declared (root is rejected at parse); resolved to a non-root numeric uid:gid at launch. */
  user?: string
  /** Compose-declared stack-private named volumes (each lowered to a fresh per-run labelled Docker volume). */
  namedVolumes?: LabNamedVolumeMount[]
  /** Absolute working directory of the process; the image's own `WORKDIR` when undeclared. */
  workingDir?: string
  hostname?: string
  /** Run the engine's init as PID 1. */
  init?: boolean
}

/**
 * A compose `name:/target` volume lowered under SANDBOX-RULE: the lab creates a fresh labelled local volume per run and
 * removes it at teardown, so the compose name never resolves to a host path or a pre-existing Docker volume.
 */
export interface LabNamedVolumeMount {
  readonly name: string
  readonly target: string
  readonly readOnly: boolean
}

export interface LabConfig {
  enabled?: boolean
  repo?: string
  startCommand?: string
  dockerfile?: string
  dockerComposeFile?: string
  healthPath?: string
  internalPort?: number
  image?: string
  env?: Record<string, string>
  buildTimeoutMs?: number
  healthTimeoutMs?: number
  memoryLimit?: string
  cpus?: string
  pidsLimit?: number
  services?: LabServiceSpec[]
  iastEnabled?: boolean
  iastRuntime?: 'node' | 'python' | 'jvm' | 'generic'
  /** Repo-relative seed recipe bound to the lab; a seed-bound primary keeps its DB on a volume across patch rebuilds. */
  seedRecipe?: string
}

/** Typed lab boot failures; `code` is the stable machine contract, `message` the operator remediation. */
export type LabBootErrorCode =
  | 'LAB_BOOT_SPEC_TOO_LARGE'
  | 'LAB_BOOT_SPEC_INVALID'
  | 'LAB_START_COMMAND_REQUIRED'
  | 'LAB_IMAGE_REQUIRED'
  | 'LAB_PRIMARY_SERVICE_AMBIGUOUS'
  | 'LAB_COMPOSE_NO_SERVICES'

export class LabBootError extends Error {
  readonly code: LabBootErrorCode

  constructor(code: LabBootErrorCode, message: string) {
    super(`${code}: ${message}`)
    this.name = 'LabBootError'
    this.code = code
  }
}

export type DockerRunner = (
  args: string[],
  signal?: AbortSignal,
  role?: SandboxRuleRole,
) => Promise<string>

export const SAFE_ENV_KEY = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/
export const SAFE_SERVICE_NAME = /^[a-z0-9][a-z0-9_-]{0,63}$/
export const SAFE_LABEL_VALUE = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/

/**
 * `dev.kovo.role` values of a run's own relays a fork bridge may carry (`lab-fork-pg-bridge.ts`), stamped by the host
 * at launch: the lab proxy (its `kovo-egress` sink) and the `kovo-ext` sidecar. Neither forwards to a live database.
 * An attach run's `attach-proxy` (`fork.sock` only) never joins the live network, so it is never a peer to carry.
 */
export const LAB_RELAY_ROLES = {
  proxy: 'proxy',
  extSidecar: 'ext-sidecar',
  attachProxy: 'attach-proxy',
} as const

export const LAB_PROXY_IMAGE_ENV = 'KOVO_LAB_PROXY_IMAGE'
export const LAB_DB_VOLUMES_ENV = 'KOVO_LAB_DB_VOLUMES'
export const LAB_PROXY_TARGET_FILE = 'target'
export const LAB_PROXY_SOCKET_FILE = 'proxy.sock'
export const LAB_PROXY_DIR_PREFIX = 'kovo-lab-proxy-'
/** The sinkhole's host stream; its deepest home is a fork's private sensor dir, `<proxyDir>/f<6>/`. */
export const SINKHOLE_SOCKET_FILE = 'sink.sock'
// kovo-cap: physical: AF_UNIX `sun_path` holds 108 bytes on Linux, 104 on macOS (trailing NUL included).
export const LAB_PROXY_SOCKET_PATH_BUDGET_BYTES = 100
const LAB_REPO_DIR_PREFIX = 'kovo-lab-repo-'

/** Scratch-directory prefixes; exported so recovery/cleanup policies are unit-testable. */
export const LAB_PATHS = {
  repoPrefix: LAB_REPO_DIR_PREFIX,
  proxyPrefix: LAB_PROXY_DIR_PREFIX,
} as const

type ForbiddenEnvKey =
  | 'LD_PRELOAD'
  | 'LD_LIBRARY_PATH'
  | 'LD_AUDIT'
  | 'LD_DEBUG'
  | 'PATH'
  | 'NODE_OPTIONS'
  | 'NODE_EXTRA_CA_CERTS'
  | 'PYTHONPATH'
  | 'PYTHONSTARTUP'
  | 'PYTHONHOME'
  | 'PERL5OPT'
  | 'RUBYOPT'
  | 'BASH_ENV'
  | 'ENV'
  | 'IFS'
  | 'GCONV_PATH'
  | 'DYLD_INSERT_LIBRARIES'
  | 'DYLD_LIBRARY_PATH'
  | 'HOSTALIASES'
  | 'OPENSSL_CONF'
/** Loader / interpreter / resolver env keys that never reach a lab container (bar heap-only `NODE_OPTIONS`). */
const FORBIDDEN_ENV_KEY: Readonly<Record<ForbiddenEnvKey, true>> = {
  LD_PRELOAD: true,
  LD_LIBRARY_PATH: true,
  LD_AUDIT: true,
  LD_DEBUG: true,
  PATH: true,
  NODE_OPTIONS: true,
  NODE_EXTRA_CA_CERTS: true,
  PYTHONPATH: true,
  PYTHONSTARTUP: true,
  PYTHONHOME: true,
  PERL5OPT: true,
  RUBYOPT: true,
  BASH_ENV: true,
  ENV: true,
  IFS: true,
  GCONV_PATH: true,
  DYLD_INSERT_LIBRARIES: true,
  DYLD_LIBRARY_PATH: true,
  HOSTALIASES: true,
  OPENSSL_CONF: true,
}

/**
 * The only admitted `NODE_OPTIONS` shape: numeric V8 heap-sizing flags. Module preloading (`--require` / `--import` /
 * `--loader`), `--eval`, the inspector, and config-file flags never reach a lab container.
 */
const NODE_OPTIONS_HEAP_SIZING_ONLY =
  /^--max-(?:old|semi)-space-size=[0-9]+(?:\s+--max-(?:old|semi)-space-size=[0-9]+)*$/

/** True when `key=value` must never reach a lab container ({@link FORBIDDEN_ENV_KEY}, bar heap-only `NODE_OPTIONS`). */
export function isForbiddenLabEnvEntry(key: string, value: string): boolean {
  if (!Object.hasOwn(FORBIDDEN_ENV_KEY, key)) return false
  return !(key === 'NODE_OPTIONS' && NODE_OPTIONS_HEAP_SIZING_ONLY.test(value))
}

type ForbiddenComposeKey =
  | 'privileged'
  | 'network_mode'
  | 'cap_add'
  | 'ports'
  | 'devices'
  | 'pid'
  | 'ipc'
  | 'uts'
  | 'userns_mode'
  | 'security_opt'
  | 'sysctls'
  | 'extra_hosts'
/** Compose service keys that widen container privilege or host reach; rejected unless empty / `privileged: false`. */
const FORBIDDEN_COMPOSE_KEY: Readonly<Record<ForbiddenComposeKey, true>> = {
  privileged: true,
  network_mode: true,
  cap_add: true,
  ports: true,
  devices: true,
  pid: true,
  ipc: true,
  uts: true,
  userns_mode: true,
  security_opt: true,
  sysctls: true,
  extra_hosts: true,
}
export const isForbiddenComposeKey = (key: string): key is ForbiddenComposeKey =>
  Object.hasOwn(FORBIDDEN_COMPOSE_KEY, key)

/** Operator override for the lab container uid:gid. Must be a non-root numeric user. */
export const LAB_CONTAINER_USER_ENV = 'KOVO_LAB_USER'

export function assertValidNonRootNumericUser(candidate: string, label: string): string {
  // Parse numerically: Docker accepts leading zeros (`00:00` is uid 0), so a textual check on the
  // first character is not enough. Reject any non-numeric form and any uid/gid that resolves to 0.
  const match = /^(\d{1,10}):(\d{1,10})$/.exec(candidate)
  if (!match) {
    throw new Error(`${label} must be numeric uid:gid.`)
  }
  const uid = Number(match[1])
  const gid = Number(match[2])
  if (!Number.isSafeInteger(uid) || !Number.isSafeInteger(gid) || uid < 0 || gid < 0) {
    throw new Error(`${label} must be numeric uid:gid.`)
  }
  if (uid === 0 || gid === 0) {
    throw new Error(`Lab containers must run as a non-root user; ${label}=0:* or *:0 is rejected.`)
  }
  return `${uid}:${gid}`
}

/**
 * Validate a container image reference against the strict OCI `[registry/]repo[:tag][@digest]`
 * grammar before it enters any service spec or `docker run` / `docker build` argv.
 */
export function assertSafeLabImageReference(image: unknown, context = 'lab container'): string {
  const result = validateOciImageReference(image)
  if (!result.ok) {
    const preview =
      typeof image === 'string'
        ? image.replace(/[\x00-\x1f\x7f]/g, '?').slice(0, 64)
        : String(image).slice(0, 64)
    throw new Error(`Unsafe ${context} image reference "${preview}" rejected: ${result.reason}.`)
  }
  return result.image
}

// ===========================================================================
// Compose & service spec validation
// ===========================================================================

export function validateEnvMap(env: Record<string, string> | undefined, context: string): void {
  if (!env) return
  for (const [key, value] of Object.entries(env)) {
    if (!SAFE_ENV_KEY.test(key)) {
      throw new Error(
        `Unsafe environment variable key "${key}" rejected in ${context}: must match ${SAFE_ENV_KEY.source}.`,
      )
    }
    if (isForbiddenLabEnvEntry(key, String(value))) {
      const hint =
        key === 'NODE_OPTIONS'
          ? ' (only numeric --max-old-space-size / --max-semi-space-size flags are admitted)'
          : ''
      throw new Error(
        `Forbidden unsafe environment variable key "${key}" rejected in ${context}${hint}.`,
      )
    }
  }
}

const SAFE_NAMED_VOLUME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/
/** Absolute container path: plain segments only, so it can never inject `--mount` CSV fields (`,` / `=`). */
const SAFE_VOLUME_TARGET = /^(?:\/[A-Za-z0-9_][A-Za-z0-9._-]{0,127}){1,16}$/
/**
 * Container system mount points a stack volume may never shadow (the lab owns `/tmp` and `/app`; only a
 * data dir below the `/usr/src/app` image `WORKDIR` is admitted under `/usr`). `/etc` itself is
 * reserved but an application config directory below it (`/etc/<app>`) is admitted, except the engine-managed and
 * account-database files a volume would shadow.
 */
type ReservedVolumeTargetRoot =
  | 'app'
  | 'bin'
  | 'boot'
  | 'dev'
  | 'lib'
  | 'lib32'
  | 'lib64'
  | 'libx32'
  | 'proc'
  | 'run'
  | 'sbin'
  | 'sys'
  | 'tmp'
  | 'usr'
const RESERVED_VOLUME_TARGET_ROOT: Readonly<Record<ReservedVolumeTargetRoot, true>> = {
  app: true,
  bin: true,
  boot: true,
  dev: true,
  lib: true,
  lib32: true,
  lib64: true,
  libx32: true,
  proc: true,
  run: true,
  sbin: true,
  sys: true,
  tmp: true,
  usr: true,
}
type ReservedEtcEntry =
  | 'hostname'
  | 'hosts'
  | 'resolv.conf'
  | 'passwd'
  | 'shadow'
  | 'gshadow'
  | 'group'
  | 'sudoers'
  | 'sudoers.d'
const RESERVED_ETC_ENTRY: Readonly<Record<ReservedEtcEntry, true>> = {
  hostname: true,
  hosts: true,
  'resolv.conf': true,
  passwd: true,
  shadow: true,
  gshadow: true,
  group: true,
  sudoers: true,
  'sudoers.d': true,
}

/**
 * A data directory BELOW the conventional `/usr/src/app` image `WORKDIR` (`/usr/src/app/<dir>...`): the rest of
 * `/usr` stays reserved, and `/usr/src/app` itself is never shadowed (it holds the image's application code).
 */
function isWorkdirDataTarget(segments: readonly string[]): boolean {
  return (
    segments.length >= 4 && segments[0] === 'usr' && segments[1] === 'src' && segments[2] === 'app'
  )
}

/** Fail-closed admission of one stack-private named volume mount (never a host path, never `/` or a system root). */
export function assertSafeLabNamedVolumeMount(
  mount: LabNamedVolumeMount,
  serviceName: string,
): LabNamedVolumeMount {
  if (!SAFE_NAMED_VOLUME.test(mount.name)) {
    throw new Error(
      `Forbidden unsafe compose volume source "${mount.name}" rejected on lab service "${serviceName}": ` +
        'only stack-private named volumes are supported (no host bind mounts).',
    )
  }
  const segments = mount.target.split('/').slice(1)
  if (
    !SAFE_VOLUME_TARGET.test(mount.target) ||
    segments.some(segment => segment === '.' || segment === '..') ||
    (Object.hasOwn(RESERVED_VOLUME_TARGET_ROOT, segments[0] ?? '') &&
      !isWorkdirDataTarget(segments)) ||
    (segments[0] === 'etc' &&
      (segments.length < 2 || Object.hasOwn(RESERVED_ETC_ENTRY, segments[1] ?? ''))) ||
    (segments[0] === 'var' && segments[1] === 'run')
  ) {
    throw new Error(
      `Forbidden unsafe compose volume target "${mount.target}" rejected on lab service "${serviceName}": ` +
        'targets must be a clean absolute data path outside / and container system directories.',
    )
  }
  return { name: mount.name, target: mount.target, readOnly: mount.readOnly }
}

/** The declared working directory, host name and init of a service's process, each refused by name when unusable. */
export function lowerProcessSettings(
  service: string,
  declared: { readonly workingDir: unknown; readonly hostname: unknown; readonly init: unknown },
): Pick<LabServiceSpec, 'workingDir' | 'hostname' | 'init'> {
  const { workingDir, hostname, init } = declared
  const reject = (directive: string, reason: string): never => {
    throw new Error(`Invalid "${directive}" rejected on lab service "${service}": ${reason}.`)
  }
  const out: Pick<LabServiceSpec, 'workingDir' | 'hostname' | 'init'> = {}
  if (workingDir !== undefined && workingDir !== null) {
    if (typeof workingDir !== 'string' || !workingDir.startsWith('/') || workingDir.includes('\0'))
      return reject('working_dir', 'must be an absolute container path')
    out.workingDir = workingDir
  }
  if (hostname !== undefined && hostname !== null) {
    if (typeof hostname !== 'string') return reject('hostname', 'must be a string')
    const problem = checkHostName(hostname)
    if (problem !== null) return reject('hostname', problem)
    out.hostname = hostname
  }
  if (init !== undefined && init !== null) {
    if (typeof init !== 'boolean') return reject('init', 'must be true or false')
    if (init) out.init = true
  }
  return out
}

export function composeHealthcheckToSpec(
  healthcheck: ComposeHealthcheckSpec | undefined,
): LabServiceHealthcheck | undefined {
  if (!healthcheck) return undefined
  if (healthcheck.test === undefined) return undefined
  const spec: LabServiceHealthcheck = { test: healthcheck.test }
  if (healthcheck.intervalMs !== undefined) spec.intervalMs = healthcheck.intervalMs
  if (healthcheck.timeoutMs !== undefined) spec.timeoutMs = healthcheck.timeoutMs
  if (healthcheck.retries !== undefined) spec.retries = healthcheck.retries
  if (healthcheck.startPeriodMs !== undefined) spec.startPeriodMs = healthcheck.startPeriodMs
  if (healthcheck.disabled !== undefined) spec.disabled = healthcheck.disabled
  return spec
}

/**
 * Readiness path of an exec-form (`CMD`) healthcheck: the pathname of its final argument when that is an http(s) URL.
 * Shell-form text is never scraped: it returns undefined, like any other command, and the caller probes the configured
 * healthPath or the root.
 */
export function deriveHealthPathFromHealthcheck(
  healthcheck: LabServiceHealthcheck | undefined,
): string | undefined {
  if (!healthcheck || healthcheck.disabled || !Array.isArray(healthcheck.test)) return undefined
  const [form, ...argv] = healthcheck.test
  const last = argv.at(-1)
  if (form !== 'CMD' || last === undefined || !URL.canParse(last)) return undefined
  const url = new URL(last)
  return url.protocol === 'http:' || url.protocol === 'https:' ? url.pathname : undefined
}
