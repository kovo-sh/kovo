import { validateOciImageReference } from '../../compose-parse.ts'
import type { ComposeHealthcheckSpec } from '../../compose-parse.ts'
import type { SandboxRuleRole } from './sandbox-rule.ts'

export interface LabServiceHealthcheck {
  test?: string | string[]
  intervalMs?: number
  timeoutMs?: number
  retries?: number
  startPeriodMs?: number
  disabled?: boolean
}

/**
 * A lowered Compose mount. Binds are repo-confined, read-only, symlink-free realpaths (minted by the shared
 * `core/fs/scoped-path.ts` jail); named volumes are declared, driver-free, and lab-owned (run-labelled, reaped).
 */
export type LabServiceMount =
  | { kind: 'bind'; source: string; target: string; readOnly: true }
  | { kind: 'volume'; volume: string; target: string; readOnly: boolean }
  | { kind: 'tmpfs'; target: string; sizeBytes: number | null; mode: string | null }

/** Lowered Compose `build`: repo-relative POSIX context + context-relative Dockerfile, both jail-verified. */
export interface LabServiceBuild {
  context: string
  dockerfile: string
  args: Record<string, string>
  target: string | null
}

export interface LabServiceSpec {
  name: string
  image?: string
  dockerfile?: string
  build?: LabServiceBuild
  mounts?: LabServiceMount[]
  workingDir?: string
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
  | 'LAB_COMPOSE_NO_SERVICES'
  | 'LAB_COMPOSE_DEPENDENCY_CYCLE'
  | 'LAB_COMPOSE_PROFILE_DEPENDENCY'
  | 'LAB_RESOURCE_INVALID'
  | 'LAB_LOCKED_IMAGE_UNPINNED'

export class LabBootError extends Error {
  readonly code: LabBootErrorCode

  constructor(code: LabBootErrorCode, message: string) {
    super(`${code}: ${message}`)
    this.name = 'LabBootError'
    this.code = code
  }
}

export type LabPrimaryServiceBasis =
  | 'single_service'
  | 'internal_port'
  | 'dependency_sink'
  | 'repo_build'
  | 'listening_port'
  | 'declaration_order'

/** Lowering / clamping telemetry: every dropped directive and clamped resource is reported, never silent. */
export type LabLoweringEvent =
  | { kind: 'port_publish_dropped'; service: string; mapping: string }
  | { kind: 'directive_dropped'; service: string | null; directive: string }
  | { kind: 'service_profile_inactive'; service: string; profiles: string[] }
  | { kind: 'primary_service_chosen'; service: string; basis: LabPrimaryServiceBasis }
  | {
      kind: 'resource_clamped'
      service: string
      field: 'memory_bytes' | 'nano_cpus' | 'pids'
      requested: number
      applied: number
    }

const BYTE_UNITS: Readonly<Record<string, number>> = {
  '': 1,
  b: 1,
  k: 1024,
  kb: 1024,
  m: 1024 ** 2,
  mb: 1024 ** 2,
  g: 1024 ** 3,
  gb: 1024 ** 3,
}

/** Docker byte size (`512m`, `1.5g`, `1048576`; a bare number is bytes) → bytes, or `null` when malformed. */
export function parseLabByteSize(text: string): number | null {
  const [, amount, unitText] = /^(\d+(?:\.\d+)?)\s*([a-z]*)$/i.exec(text.trim()) ?? []
  const unitKey = (unitText ?? '').toLowerCase()
  const unit = Object.hasOwn(BYTE_UNITS, unitKey) ? BYTE_UNITS[unitKey] : undefined
  if (amount === undefined || unit === undefined) return null
  const bytes = Math.round(Number(amount) * unit)
  return Number.isSafeInteger(bytes) ? bytes : null
}

export type DockerRunner = (
  args: string[],
  signal?: AbortSignal,
  role?: SandboxRuleRole,
) => Promise<string>

export const SAFE_ENV_KEY = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/
export const SAFE_SERVICE_NAME = /^[a-z0-9][a-z0-9_-]{0,63}$/
export const SAFE_LABEL_VALUE = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/

/** Docker labels used to persist and reap every lab resource. */
export const LAB_LABELS = {
  lab: 'dev.kovo.lab',
  run: 'dev.kovo.run',
  service: 'dev.kovo.service',
  role: 'dev.kovo.role',
} as const

export const LAB_PROXY_IMAGE_ENV = 'KOVO_LAB_PROXY_IMAGE'
export const LAB_DB_VOLUMES_ENV = 'KOVO_LAB_DB_VOLUMES'
export const LAB_PROXY_TARGET_FILE = 'target'
export const LAB_PROXY_SOCKET_FILE = 'proxy.sock'
export const LAB_PROXY_DIR_PREFIX = 'kovo-lab-proxy-'
const LAB_REPO_DIR_PREFIX = 'kovo-lab-repo-'

/** Scratch-directory prefixes; exported so recovery/cleanup policies are unit-testable. */
export const LAB_PATHS = {
  repoPrefix: LAB_REPO_DIR_PREFIX,
  proxyPrefix: LAB_PROXY_DIR_PREFIX,
} as const

export const FORBIDDEN_ENV_KEYS = new Set([
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'LD_AUDIT',
  'LD_DEBUG',
  'PATH',
  'NODE_OPTIONS',
  'NODE_EXTRA_CA_CERTS',
  'PYTHONPATH',
  'PYTHONSTARTUP',
  'PYTHONHOME',
  'PERL5OPT',
  'RUBYOPT',
  'BASH_ENV',
  'ENV',
  'IFS',
  'GCONV_PATH',
  'DYLD_INSERT_LIBRARIES',
  'DYLD_LIBRARY_PATH',
  'HOSTALIASES',
  'OPENSSL_CONF',
])

export const FORBIDDEN_COMPOSE_KEYS = new Set([
  'privileged',
  'network_mode',
  'cap_add',
  'ports',
  'devices',
  'pid',
  'ipc',
  'uts',
  'userns_mode',
  'security_opt',
  'sysctls',
  'extra_hosts',
])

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
  for (const key of Object.keys(env)) {
    if (!SAFE_ENV_KEY.test(key)) {
      throw new Error(
        `Unsafe environment variable key "${key}" rejected in ${context}: must match ${SAFE_ENV_KEY.source}.`,
      )
    }
    if (FORBIDDEN_ENV_KEYS.has(key)) {
      throw new Error(`Forbidden unsafe environment variable key "${key}" rejected in ${context}.`)
    }
  }
}

const SAFE_NAMED_VOLUME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/
/** Absolute container path: plain segments only, so it can never inject `--mount` CSV fields (`,` / `=`). */
const SAFE_VOLUME_TARGET = /^(?:\/[A-Za-z0-9_][A-Za-z0-9._-]{0,127}){1,16}$/
/**
 * Container system mount points a stack volume may never shadow (the lab owns `/tmp` and `/app`). `/etc` itself is
 * reserved but an application config directory below it (`/etc/<app>`) is admitted, except the engine-managed and
 * account-database files a volume would shadow.
 */
const RESERVED_VOLUME_TARGET_ROOTS: ReadonlySet<string> = new Set([
  'app',
  'bin',
  'boot',
  'dev',
  'lib',
  'lib32',
  'lib64',
  'libx32',
  'proc',
  'run',
  'sbin',
  'sys',
  'tmp',
  'usr',
])
const RESERVED_ETC_ENTRIES: ReadonlySet<string> = new Set([
  'hostname',
  'hosts',
  'resolv.conf',
  'passwd',
  'shadow',
  'gshadow',
  'group',
  'sudoers',
  'sudoers.d',
])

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
    RESERVED_VOLUME_TARGET_ROOTS.has(segments[0] ?? '') ||
    (segments[0] === 'etc' &&
      (segments.length < 2 || RESERVED_ETC_ENTRIES.has(segments[1] ?? ''))) ||
    (segments[0] === 'var' && segments[1] === 'run')
  ) {
    throw new Error(
      `Forbidden unsafe compose volume target "${mount.target}" rejected on lab service "${serviceName}": ` +
        'targets must be a clean absolute data path outside / and container system directories.',
    )
  }
  return { name: mount.name, target: mount.target, readOnly: mount.readOnly }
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
 * Derive a readiness path from a Compose healthcheck command. Only a bounded http(s) URL is
 * considered; everything else returns undefined and the caller falls back to the configured
 * healthPath + TCP readiness probe.
 */
export function deriveHealthPathFromHealthcheck(
  healthcheck: LabServiceHealthcheck | undefined,
): string | undefined {
  if (!healthcheck || healthcheck.disabled) return undefined
  const test = healthcheck.test
  const parts = Array.isArray(test) ? test : typeof test === 'string' ? [test] : []
  for (const part of parts) {
    const match = /https?:\/\/[^\s/'"`]+(\/[^\s'"`]*)?/.exec(part)
    if (match) {
      const path = (match[1] ?? '/').split('?')[0]
      if (path.startsWith('/') && path.length <= 256) return path
    }
  }
  return undefined
}
