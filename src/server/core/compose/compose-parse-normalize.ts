/**
 * Compose service normalization (structural only; security decisions stay in `lab-proxy-compose.ts`). Every error
 * names the offending field path (`services.<svc>.<key>[i].<sub>`), and every collection is bounded by the single
 * `assertComposeCollectionWithinCeiling` gate (no per-field micro-caps).
 */
import { isPlainMapping } from './compose-parse-yaml.ts'
import { validateOciImageReference } from './compose-parse-oci.ts'
import { assertComposeCollectionWithinCeiling } from './compose-parse-limits.ts'
import { ComposeParseError } from './compose-parse-types.ts'
import type {
  ComposeBuildSpec,
  ComposeHealthcheckSpec,
  ComposeServiceSource,
  ComposeVolumeSpec,
  NormalizedComposeService,
} from './compose-parse-types.ts'

// ---------------------------------------------------------------------------
// Compose normalization
// ---------------------------------------------------------------------------

const TOP_LEVEL_KEY_TABLE: Readonly<Record<string, true>> = {
  version: true,
  name: true,
  services: true,
  networks: true,
  volumes: true,
}
export const TOP_LEVEL_KEYS: Set<string> = new Set(Object.keys(TOP_LEVEL_KEY_TABLE))

/**
 * Compose-spec service keys accepted by the parser. Intent-bearing keys the lab may not honour (`env_file`, `tmpfs`,
 * `deploy`, `profiles`, `secrets`, `configs`) are shape-validated here and stay on the raw `config`, so
 * `lab-proxy-compose.ts` lowers or rejects them with an explicit reason instead of a parse-time "unsupported key".
 * That module's handling table is keyed by {@link ComposeServiceKey}: a key added here fails `tsc` until it is handled.
 */
const SERVICE_KEYS = {
  image: true,
  build: true,
  command: true,
  entrypoint: true,
  environment: true,
  env_file: true,
  expose: true,
  ports: true,
  depends_on: true,
  volumes: true,
  tmpfs: true,
  healthcheck: true,
  networks: true,
  network_mode: true,
  container_name: true,
  hostname: true,
  user: true,
  working_dir: true,
  restart: true,
  labels: true,
  cap_add: true,
  cap_drop: true,
  devices: true,
  privileged: true,
  read_only: true,
  pid: true,
  ipc: true,
  uts: true,
  userns_mode: true,
  security_opt: true,
  sysctls: true,
  extra_hosts: true,
  shm_size: true,
  stop_grace_period: true,
  pids_limit: true,
  mem_limit: true,
  cpus: true,
  deploy: true,
  profiles: true,
  secrets: true,
  configs: true,
  platform: true,
  tty: true,
  stdin_open: true,
  init: true,
  logging: true,
  ulimits: true,
  oom_score_adj: true,
  memswap_limit: true,
  dns: true,
  dns_search: true,
  domainname: true,
  mac_address: true,
} as const satisfies Readonly<Record<string, true>>
export type ComposeServiceKey = keyof typeof SERVICE_KEYS

const DEPENDS_ON_CONDITIONS: Readonly<Record<string, true>> = {
  service_started: true,
  service_healthy: true,
  service_completed_successfully: true,
}

const isLetter = (ch: string): boolean => (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
const isDigit = (ch: string): boolean => ch >= '0' && ch <= '9'
const isAlnum = (ch: string): boolean => isLetter(ch) || isDigit(ch)
const isSpace = (ch: string): boolean => ch !== '' && ch.trim() === ''
const asciiLower = (v: string): string =>
  [...v].map(ch => (ch >= 'A' && ch <= 'Z' ? ch.toLowerCase() : ch)).join('')

/** Compose object name (service / network / profile / alias): alphanumeric start, then `[A-Za-z0-9_.-]`, <= 64 chars. */
const isComposeName = (v: string): boolean =>
  v.length >= 1 &&
  v.length <= 64 &&
  isAlnum(v[0]!) &&
  [...v].every(ch => isAlnum(ch) || ch === '_' || ch === '.' || ch === '-')

/** POSIX environment variable name: letter or `_` start, then `[A-Za-z0-9_]`, <= 64 chars. */
const isEnvName = (v: string): boolean =>
  v.length >= 1 &&
  v.length <= 64 &&
  (isLetter(v[0]!) || v[0] === '_') &&
  [...v].every(ch => isAlnum(ch) || ch === '_')

/** Length of the leading unsigned decimal (`\d+` with an optional `.\d+` fraction), `0` when there is none. */
function leadingDecimalLength(v: string): number {
  let i = 0
  while (i < v.length && isDigit(v[i]!)) i += 1
  if (i === 0) return 0
  if (v[i] === '.' && isDigit(v[i + 1] ?? '')) {
    i += 1
    while (i < v.length && isDigit(v[i]!)) i += 1
  }
  return i
}

function fail(path: string, message: string): never {
  throw new ComposeParseError(`${path} ${message}`)
}

export function ensureStringScalar(value: unknown, label: string): string {
  if (typeof value === 'string') return value.trim()
  if (typeof value === 'number' || typeof value === 'boolean') return String(value)
  return fail(label, 'must be a scalar')
}

function ensureNonEmptyScalar(value: unknown, path: string): string {
  const text = ensureStringScalar(value, path)
  if (!text) fail(path, 'must not be empty')
  return text
}

function ensureBoolean(value: unknown, path: string): boolean {
  if (typeof value !== 'boolean') fail(path, 'must be a boolean')
  return value
}

function ensureMapping(value: unknown, path: string): Record<string, unknown> {
  if (!isPlainMapping(value)) fail(path, 'must be a mapping')
  assertComposeCollectionWithinCeiling(path, Object.keys(value).length)
  return value
}

function assertKnownKeys(
  value: Record<string, unknown>,
  allowed: readonly string[],
  path: string,
  what: string,
): void {
  for (const key of Object.keys(value)) {
    if (!allowed.includes(key)) fail(path, `has unsupported ${what} key "${key}"`)
  }
}

/** A scalar-or-list field as `[entry, entryPath]` pairs, bounded by the shared collection ceiling. */
function listEntries(value: unknown, path: string): Array<[unknown, string]> {
  if (!Array.isArray(value)) return [[value, path]]
  assertComposeCollectionWithinCeiling(path, value.length)
  return value.map((entry, index): [unknown, string] => [entry, `${path}[${index}]`])
}

function normalizeStringOrArray(value: unknown, path: string): string | string[] {
  if (typeof value === 'string') {
    const trimmed = value.trim()
    if (!trimmed) fail(path, 'must not be empty')
    return trimmed
  }
  if (Array.isArray(value)) {
    if (value.length === 0) fail(path, 'must not be an empty list')
    return listEntries(value, path).map(([entry, at]) => {
      if (typeof entry !== 'string' && typeof entry !== 'number') fail(at, 'must be a scalar')
      return String(entry)
    })
  }
  return fail(path, 'must be a string or a list of strings')
}

function normalizeEnvironment(value: unknown, path: string): Record<string, string> | undefined {
  if (value === undefined || value === null) return undefined
  const vars = new Map<string, string>()
  const assign = (key: unknown, val: unknown, at: string): void => {
    const name = ensureStringScalar(key, `${at} key`)
    if (!isEnvName(name)) fail(at, `has invalid environment variable name "${name}"`)
    if (val === null || val === undefined) return
    if (typeof val !== 'string' && typeof val !== 'number' && typeof val !== 'boolean')
      fail(at, 'must be a scalar')
    vars.set(name, String(val))
  }
  if (Array.isArray(value)) {
    for (const [entry, at] of listEntries(value, path)) {
      if (typeof entry !== 'string') fail(at, 'must be a KEY=VALUE string')
      const eq = entry.indexOf('=')
      if (eq <= 0) assign(entry, undefined, at)
      else assign(entry.slice(0, eq), entry.slice(eq + 1), at)
    }
    return Object.fromEntries(vars)
  }
  if (!isPlainMapping(value)) fail(path, 'must be a mapping or a list of KEY=VALUE strings')
  assertComposeCollectionWithinCeiling(path, Object.keys(value).length)
  for (const [key, val] of Object.entries(value)) assign(key, val, `${path}.${key}`)
  return Object.fromEntries(vars)
}

function normalizeExpose(value: unknown, path: string): number[] {
  if (value === undefined) return []
  const out: number[] = []
  for (const [entry, at] of listEntries(value, path)) {
    const portSpec = ensureStringScalar(entry, at).split('/')[0]
    if (portSpec === undefined) fail(at, 'must be a port number')
    const text = portSpec.trim()
    const port = Number(text)
    if (!Number.isInteger(port) || port < 1 || port > 65_535)
      fail(at, `has invalid expose port "${text}"`)
    out.push(port)
  }
  return [...new Set(out)]
}

const PORT_MAPPING_KEYS = [
  'target',
  'published',
  'host_ip',
  'protocol',
  'mode',
  'name',
  'app_protocol',
]

/** Ports in Compose short syntax; the long form is folded to `[host_ip:][published:]target[/protocol]`. */
function normalizePorts(value: unknown, path: string): string[] {
  if (value === undefined || value === null) return []
  return listEntries(value, path).map(([entry, at]) => {
    if (!isPlainMapping(entry)) return ensureNonEmptyScalar(entry, at)
    assertKnownKeys(entry, PORT_MAPPING_KEYS, at, 'ports')
    if (entry.target === undefined) fail(at, 'mapping requires "target"')
    const target = ensureNonEmptyScalar(entry.target, `${at}.target`)
    const published =
      entry.published === undefined ? '' : ensureStringScalar(entry.published, `${at}.published`)
    const hostIp =
      entry.host_ip === undefined ? '' : ensureNonEmptyScalar(entry.host_ip, `${at}.host_ip`)
    const protocol =
      entry.protocol === undefined
        ? ''
        : `/${ensureNonEmptyScalar(entry.protocol, `${at}.protocol`)}`
    const prefix = hostIp ? `${hostIp}:${published}:` : published ? `${published}:` : ''
    return `${prefix}${target}${protocol}`
  })
}

const DEPENDS_ON_KEYS = ['condition', 'required', 'restart']

function normalizeDependsOn(value: unknown, path: string): string[] {
  if (value === undefined || value === null) return []
  const names: Array<[string, string]> = []
  if (isPlainMapping(value)) {
    for (const [name, settings] of Object.entries(ensureMapping(value, path))) {
      const at = `${path}.${name}`
      names.push([name, at])
      if (settings === null || settings === undefined) continue
      const spec = ensureMapping(settings, at)
      assertKnownKeys(spec, DEPENDS_ON_KEYS, at, 'depends_on')
      if (spec.condition !== undefined) {
        const condition = ensureStringScalar(spec.condition, `${at}.condition`)
        if (!Object.hasOwn(DEPENDS_ON_CONDITIONS, condition))
          fail(`${at}.condition`, `has unsupported value "${condition}"`)
      }
      if (spec.required !== undefined) ensureBoolean(spec.required, `${at}.required`)
      if (spec.restart !== undefined) ensureBoolean(spec.restart, `${at}.restart`)
    }
  } else {
    for (const [entry, at] of listEntries(value, path))
      names.push([ensureStringScalar(entry, at), at])
  }
  for (const [name, at] of names) {
    if (!isComposeName(name)) fail(at, `has invalid depends_on service name "${name}"`)
  }
  return [...new Set(names.map(([name]) => name))]
}

const VOLUME_MAPPING_KEYS = [
  'type',
  'source',
  'target',
  'read_only',
  'bind',
  'volume',
  'tmpfs',
  'consistency',
]

function normalizeVolumes(value: unknown, path: string): ComposeVolumeSpec[] {
  if (value === undefined || value === null) return []
  if (!Array.isArray(value)) fail(path, 'must be a list')
  const out: ComposeVolumeSpec[] = []
  for (const [entry, at] of listEntries(value, path)) {
    if (typeof entry === 'string') {
      const parts = entry.split(':')
      const first = parts[0]
      if (first === undefined) fail(at, 'volume entry is empty')
      const second = parts[1]
      const source = second !== undefined ? first.trim() : undefined
      const target = second !== undefined ? second.trim() : first.trim()
      const readOnly = parts
        .slice(2)
        .some(modes => modes.split(',').some(flag => flag.trim() === 'ro'))
      const isHostPath =
        source !== undefined &&
        (source.startsWith('/') || source.startsWith('.') || source.startsWith('~'))
      out.push({
        type: isHostPath ? 'bind' : 'volume',
        ...(source ? { source } : {}),
        ...(target ? { target } : {}),
        readOnly,
        raw: entry,
      })
      continue
    }
    if (!isPlainMapping(entry)) fail(at, 'must be a string or a mapping')
    assertKnownKeys(entry, VOLUME_MAPPING_KEYS, at, 'volumes')
    const type = ensureStringScalar(entry.type ?? 'volume', `${at}.type`)
    if (type !== 'bind' && type !== 'volume' && type !== 'tmpfs')
      fail(`${at}.type`, `has unsupported volume type "${type}"`)
    if (entry.read_only !== undefined) ensureBoolean(entry.read_only, `${at}.read_only`)
    out.push({
      type,
      ...(entry.source !== undefined
        ? { source: ensureStringScalar(entry.source, `${at}.source`) }
        : {}),
      ...(entry.target !== undefined
        ? { target: ensureStringScalar(entry.target, `${at}.target`) }
        : {}),
      ...(entry.read_only === true ? { readOnly: true } : {}),
      raw: JSON.stringify(entry),
    })
  }
  return out
}

/** Compose duration units (case-sensitive) and their millisecond multipliers. */
const DURATION_UNIT_MS: Readonly<Record<string, number>> = {
  ms: 1,
  s: 1_000,
  m: 60_000,
  h: 3_600_000,
}

/** Go `time.ParseDuration` style: one or more `<decimal><unit>` segments, summed (`1m30s` is 90 000 ms). */
function parseDurationMs(value: unknown, label: string): number {
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || value <= 0) fail(label, 'must be positive')
    return Math.round(value)
  }
  if (typeof value !== 'string') fail(label, 'must be a duration string')
  const text = value.trim()
  let total = 0
  let pos = 0
  do {
    const unitStart = pos + leadingDecimalLength(text.slice(pos))
    let end = unitStart
    while (end < text.length && isLetter(text[end]!)) end += 1
    const unit = text.slice(unitStart, end)
    if (unitStart === pos || !Object.hasOwn(DURATION_UNIT_MS, unit))
      fail(label, 'must be a duration like "10s", "500ms" or "1m30s"')
    total += Number(text.slice(pos, unitStart)) * DURATION_UNIT_MS[unit]!
    pos = end
  } while (pos < text.length)
  const ms = Math.round(total)
  if (!Number.isSafeInteger(ms) || ms <= 0) fail(label, 'is out of range')
  return ms
}

const HEALTHCHECK_KEYS = ['test', 'interval', 'timeout', 'retries', 'start_period', 'disable']

function normalizeHealthcheck(value: unknown, path: string): ComposeHealthcheckSpec | undefined {
  if (value === undefined || value === null) return undefined
  if (typeof value === 'string') return { test: value }
  const spec = ensureMapping(value, path)
  assertKnownKeys(spec, HEALTHCHECK_KEYS, path, 'healthcheck')
  const out: ComposeHealthcheckSpec = {}
  // Each test entry is already bounded by MAX_SCALAR_LENGTH (interpolation) and the list by the collection ceiling.
  if (spec.test !== undefined) out.test = normalizeStringOrArray(spec.test, `${path}.test`)
  if (spec.interval !== undefined)
    out.intervalMs = parseDurationMs(spec.interval, `${path}.interval`)
  if (spec.timeout !== undefined) out.timeoutMs = parseDurationMs(spec.timeout, `${path}.timeout`)
  if (spec.start_period !== undefined)
    out.startPeriodMs = parseDurationMs(spec.start_period, `${path}.start_period`)
  if (spec.retries !== undefined) {
    const retries = Number(spec.retries)
    if (!Number.isInteger(retries) || retries < 0 || retries > 100) {
      fail(`${path}.retries`, 'must be an integer between 0 and 100')
    }
    out.retries = retries
  }
  if (spec.disable !== undefined) out.disabled = ensureBoolean(spec.disable, `${path}.disable`)
  return out
}

function normalizeNetworks(
  value: unknown,
  path: string,
): { networks: string[]; aliases: string[] } {
  if (value === undefined || value === null) return { networks: [], aliases: [] }
  const networks: string[] = []
  const aliases: string[] = []
  const addNetwork = (name: string, at: string): void => {
    if (!isComposeName(name)) fail(at, `has invalid network name "${name}"`)
    networks.push(name)
  }
  if (Array.isArray(value)) {
    for (const [entry, at] of listEntries(value, path))
      addNetwork(ensureStringScalar(entry, at), at)
    return { networks, aliases }
  }
  if (!isPlainMapping(value)) fail(path, 'must be a list or a mapping')
  for (const [name, settings] of Object.entries(ensureMapping(value, path))) {
    const at = `${path}.${name}`
    addNetwork(name, at)
    if (settings === null || settings === undefined) continue
    const spec = ensureMapping(settings, at)
    if (spec.aliases === undefined) continue
    for (const [alias, aliasAt] of listEntries(spec.aliases, `${at}.aliases`)) {
      const text = ensureStringScalar(alias, aliasAt)
      if (!isComposeName(text)) fail(aliasAt, `has invalid network alias "${text}"`)
      if (!aliases.includes(text)) aliases.push(text)
    }
  }
  assertComposeCollectionWithinCeiling(`${path} aliases`, aliases.length)
  return { networks, aliases }
}

const BUILD_KEYS = ['context', 'dockerfile', 'target', 'args']

function normalizeBuild(value: unknown, path: string): ComposeBuildSpec {
  if (typeof value === 'string') return { context: ensureNonEmptyScalar(value, `${path} context`) }
  if (!isPlainMapping(value)) fail(path, 'must be a string or a mapping')
  assertKnownKeys(value, BUILD_KEYS, path, 'build')
  const spec: ComposeBuildSpec = {
    context:
      value.context === undefined ? '.' : ensureNonEmptyScalar(value.context, `${path}.context`),
  }
  if (value.dockerfile !== undefined)
    spec.dockerfile = ensureNonEmptyScalar(value.dockerfile, `${path}.dockerfile`)
  if (value.target !== undefined) spec.target = ensureNonEmptyScalar(value.target, `${path}.target`)
  const args = normalizeEnvironment(value.args, `${path}.args`)
  if (args) spec.args = args
  return spec
}

// ---------------------------------------------------------------------------
// Intent-bearing keys kept on the raw `config` for `lab-proxy-compose.ts` (shape-validated only)
// ---------------------------------------------------------------------------

const ENV_FILE_KEYS = ['path', 'required', 'format']

function validateEnvFile(value: unknown, path: string): void {
  for (const [entry, at] of listEntries(value, path)) {
    if (!isPlainMapping(entry)) {
      ensureNonEmptyScalar(entry, at)
      continue
    }
    assertKnownKeys(entry, ENV_FILE_KEYS, at, 'env_file')
    ensureNonEmptyScalar(entry.path, `${at}.path`)
    if (entry.required !== undefined) ensureBoolean(entry.required, `${at}.required`)
    if (entry.format !== undefined) ensureNonEmptyScalar(entry.format, `${at}.format`)
  }
}

function validateTmpfs(value: unknown, path: string): void {
  for (const [entry, at] of listEntries(value, path)) {
    const mount = ensureNonEmptyScalar(entry, at)
    if (!mount.startsWith('/')) fail(at, `must be an absolute container path, got "${mount}"`)
  }
}

const DEPLOY_KEYS = [
  'mode',
  'replicas',
  'labels',
  'resources',
  'restart_policy',
  'rollback_config',
  'update_config',
  'placement',
  'endpoint_mode',
]
const DEPLOY_RESOURCE_KEYS = ['limits', 'reservations']
const DEPLOY_LIMIT_KEYS = ['cpus', 'memory', 'pids']
const DEPLOY_RESERVATION_KEYS = ['cpus', 'memory', 'devices', 'generic_resources']
/** Byte-size unit suffixes (case-insensitive); an empty suffix means bytes. */
const BYTE_SIZE_UNITS: Readonly<Record<string, true>> = {
  '': true,
  b: true,
  k: true,
  kb: true,
  m: true,
  mb: true,
  g: true,
  gb: true,
}

/** A byte size like `512m`, `1.5 GB`, or `1024`: decimal, optional whitespace, optional unit. */
function isByteSize(v: string): boolean {
  const numberLength = leadingDecimalLength(v)
  if (numberLength === 0) return false
  let at = numberLength
  while (at < v.length && isSpace(v[at]!)) at += 1
  return Object.hasOwn(BYTE_SIZE_UNITS, asciiLower(v.slice(at)))
}

function validateResourceSpec(value: unknown, allowed: readonly string[], path: string): void {
  const spec = ensureMapping(value, path)
  assertKnownKeys(spec, allowed, path, 'deploy resources')
  if (spec.cpus !== undefined) {
    const cpus = Number(ensureNonEmptyScalar(spec.cpus, `${path}.cpus`))
    if (!Number.isFinite(cpus) || cpus <= 0) fail(`${path}.cpus`, 'must be a positive number')
  }
  if (spec.memory !== undefined) {
    const memory = ensureNonEmptyScalar(spec.memory, `${path}.memory`)
    if (!isByteSize(memory))
      fail(`${path}.memory`, `must be a byte size like "512m", got "${memory}"`)
  }
  if (spec.pids !== undefined && (!Number.isInteger(spec.pids) || Number(spec.pids) < -1)) {
    fail(`${path}.pids`, 'must be an integer >= -1')
  }
  for (const key of ['devices', 'generic_resources']) {
    const list = spec[key]
    if (list === undefined) continue
    if (!Array.isArray(list)) fail(`${path}.${key}`, 'must be a list')
    assertComposeCollectionWithinCeiling(`${path}.${key}`, list.length)
  }
}

function validateDeploy(value: unknown, path: string): void {
  const deploy = ensureMapping(value, path)
  assertKnownKeys(deploy, DEPLOY_KEYS, path, 'deploy')
  if (
    deploy.replicas !== undefined &&
    (!Number.isInteger(deploy.replicas) || Number(deploy.replicas) < 0)
  ) {
    fail(`${path}.replicas`, 'must be a non-negative integer')
  }
  if (deploy.resources === undefined) return
  const resources = ensureMapping(deploy.resources, `${path}.resources`)
  assertKnownKeys(resources, DEPLOY_RESOURCE_KEYS, `${path}.resources`, 'deploy resources')
  if (resources.limits !== undefined)
    validateResourceSpec(resources.limits, DEPLOY_LIMIT_KEYS, `${path}.resources.limits`)
  if (resources.reservations !== undefined) {
    validateResourceSpec(
      resources.reservations,
      DEPLOY_RESERVATION_KEYS,
      `${path}.resources.reservations`,
    )
  }
}

function validateProfiles(value: unknown, path: string): void {
  if (!Array.isArray(value)) fail(path, 'must be a list')
  for (const [entry, at] of listEntries(value, path)) {
    const profile = ensureStringScalar(entry, at)
    if (!isComposeName(profile)) fail(at, `has invalid profile name "${profile}"`)
  }
}

const GRANT_KEYS = ['source', 'target', 'uid', 'gid', 'mode']

/** Service-level `secrets` / `configs` grants: short `name` or long `{ source, target, uid, gid, mode }`. */
function validateGrants(value: unknown, path: string): void {
  if (!Array.isArray(value)) fail(path, 'must be a list')
  for (const [entry, at] of listEntries(value, path)) {
    const source = isPlainMapping(entry) ? entry.source : entry
    const sourcePath = isPlainMapping(entry) ? `${at}.source` : at
    if (isPlainMapping(entry)) {
      assertKnownKeys(entry, GRANT_KEYS, at, 'grant')
      for (const key of ['target', 'uid', 'gid', 'mode']) {
        if (entry[key] !== undefined) ensureNonEmptyScalar(entry[key], `${at}.${key}`)
      }
    }
    const name = ensureNonEmptyScalar(source, sourcePath)
    if (!isComposeName(name)) fail(sourcePath, `has invalid name "${name}"`)
  }
}

export function normalizeService(name: string, config: unknown): ComposeServiceSource {
  const path = `services.${name}`
  if (!isPlainMapping(config)) throw new ComposeParseError(`service "${name}" must be a mapping`)
  for (const key of Object.keys(config)) {
    if (key.startsWith('x-')) continue
    if (!Object.hasOwn(SERVICE_KEYS, key)) {
      throw new ComposeParseError(
        `unsupported compose service key "${key}" on service "${name}" (${path}.${key})`,
      )
    }
  }

  const normalized: NormalizedComposeService = {
    name,
    expose: [],
    ports: [],
    dependsOn: [],
    volumes: [],
    networks: [],
    networkAliases: [],
  }

  if (config.image !== undefined && config.image !== null) {
    if (typeof config.image !== 'string') fail(`${path}.image`, 'must be a string')
    const imageCheck = validateOciImageReference(config.image)
    if (!imageCheck.ok) fail(`${path}.image`, `has invalid image reference: ${imageCheck.reason}`)
    normalized.image = imageCheck.image
  }
  if (config.build !== undefined) normalized.build = normalizeBuild(config.build, `${path}.build`)
  if (config.command !== undefined)
    normalized.command = normalizeStringOrArray(config.command, `${path}.command`)
  if (config.entrypoint !== undefined) {
    normalized.entrypoint = normalizeStringOrArray(config.entrypoint, `${path}.entrypoint`)
  }
  const environment = normalizeEnvironment(config.environment, `${path}.environment`)
  if (environment) normalized.environment = environment
  normalized.expose = normalizeExpose(config.expose, `${path}.expose`)
  normalized.ports = normalizePorts(config.ports, `${path}.ports`)
  normalized.dependsOn = normalizeDependsOn(config.depends_on, `${path}.depends_on`)
  normalized.volumes = normalizeVolumes(config.volumes, `${path}.volumes`)
  const healthcheck = normalizeHealthcheck(config.healthcheck, `${path}.healthcheck`)
  if (healthcheck) normalized.healthcheck = healthcheck
  const networkSettings = normalizeNetworks(config.networks, `${path}.networks`)
  normalized.networks = networkSettings.networks
  normalized.networkAliases = networkSettings.aliases
  if (config.user !== undefined && config.user !== null) {
    normalized.user = ensureStringScalar(config.user, `${path}.user`)
  }
  if (config.working_dir !== undefined)
    normalized.workingDir = ensureNonEmptyScalar(config.working_dir, `${path}.working_dir`)
  if (config.restart !== undefined)
    normalized.restart = ensureStringScalar(config.restart, `${path}.restart`)

  if (config.env_file !== undefined) validateEnvFile(config.env_file, `${path}.env_file`)
  if (config.tmpfs !== undefined) validateTmpfs(config.tmpfs, `${path}.tmpfs`)
  if (config.deploy !== undefined) validateDeploy(config.deploy, `${path}.deploy`)
  if (config.profiles !== undefined) validateProfiles(config.profiles, `${path}.profiles`)
  if (config.secrets !== undefined) validateGrants(config.secrets, `${path}.secrets`)
  if (config.configs !== undefined) validateGrants(config.configs, `${path}.configs`)

  return { name, config, normalized }
}
