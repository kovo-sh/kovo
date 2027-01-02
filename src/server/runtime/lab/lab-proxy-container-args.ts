import { createHash, randomUUID } from 'node:crypto'
import {
  isForbiddenLabEnvEntry,
  LAB_CONTAINER_USER_ENV,
  LAB_LABELS,
  SAFE_ENV_KEY,
  SAFE_SERVICE_NAME,
  assertSafeLabImageReference,
  assertValidNonRootNumericUser,
} from './lab-proxy-spec.ts'
import { LAB_BRIDGE_POOL_CIDR } from './sandbox-rule-dns.ts'
import type { LabBridgeIpv4 } from './sandbox-rule-dns.ts'
import { LOGGED } from './sandbox-rule-log-driver.ts'

// ===========================================================================
// Writable database overlays & container run argv
// ===========================================================================

export type LabDatabaseKind = 'postgres' | 'mysql' | 'mariadb' | 'redis' | 'mongo' | 'sqlite'

const DB_DEFAULT_PORTS: Record<Exclude<LabDatabaseKind, 'sqlite'>, number> = {
  postgres: 5432,
  mysql: 3306,
  mariadb: 3306,
  redis: 6379,
  mongo: 27017,
}

/** Strip registry, tag and digest from an image reference so `docker.io/library/postgres:16` -> `postgres`. */
export function normalizeImageRepository(image: string | undefined): string | undefined {
  if (!image) return undefined
  const [withoutDigest = ''] = image.split('@')
  const lastSegment = withoutDigest.slice(withoutDigest.lastIndexOf('/') + 1)
  const [repoSegment = ''] = lastSegment.split(':')
  const repo = repoSegment.trim().toLowerCase()
  return repo || undefined
}

/**
 * Detect a database service from its image repository, or an in-app SQLite store from the parsed
 * `DATABASE_URL` protocol. Never pattern-matches command/env text: an app whose env merely names a
 * remote DB (`DATABASE_URL=postgres://...`) is not a DB container and keeps its read-only rootfs.
 */
export function detectLabDatabaseKind(input: {
  image?: string
  env?: Record<string, string | undefined>
}): LabDatabaseKind | null {
  const repo = normalizeImageRepository(input.image)
  if (repo === 'postgres' || repo === 'postgresql') return 'postgres'
  if (repo === 'mysql' || repo === 'mariadb' || repo === 'redis') return repo
  if (repo === 'mongo' || repo === 'mongodb') return 'mongo'
  if (repo?.includes('sqlite')) return 'sqlite'
  const databaseUrl = input.env?.DATABASE_URL?.trim()
  if (databaseUrl && URL.canParse(databaseUrl) && new URL(databaseUrl).protocol === 'sqlite:') {
    return 'sqlite'
  }
  return null
}

/** Default container port for a detected database (used for readiness probes and base URLs). */
export function defaultLabDatabasePort(kind: LabDatabaseKind): number | undefined {
  return kind === 'sqlite' ? undefined : DB_DEFAULT_PORTS[kind]
}

export function labDataVolumeName(runId: string, serviceName: string, nonce?: string): string {
  const runSlug =
    runId
      .replace(/[^a-z0-9]/gi, '')
      .slice(0, 12)
      .toLowerCase() || 'run'
  const svcSlug =
    serviceName
      .replace(/[^a-z0-9]/gi, '')
      .slice(0, 20)
      .toLowerCase() || 'svc'
  const suffix = (
    nonce ?? createHash('sha256').update(`${runId}:${serviceName}:${randomUUID()}`).digest('hex')
  ).slice(0, 8)
  return `kovo-lab-vol-${runSlug}-${svcSlug}-${suffix}`
}

export interface LabWritableOverlayInput {
  kind: LabDatabaseKind
  serviceName: string
  runId: string
  containerUser: string
  /** `tmpfs` (default) keeps DB state ephemeral; `volume` uses a labelled per-run named volume. */
  backing?: 'tmpfs' | 'volume'
  nonce?: string
  sizeMb?: number
}

export interface LabWritableOverlay {
  kind: LabDatabaseKind
  dataDir: string
  readOnlyRootfs: boolean
  tmpfsArgs: string[]
  mountArgs: string[]
  env: Record<string, string>
  volumeName?: string
}

function tmpfsSpec(
  target: string,
  options: { uid: number; gid: number; mode: number; sizeMb: number },
): string {
  return `${target}:rw,nosuid,nodev,size=${options.sizeMb}m,uid=${options.uid},gid=${options.gid},mode=0${options.mode.toString(8)}`
}

/**
 * Plan the writable data-dir overlay for a database service.
 */
export function buildWritableDataOverlay(input: LabWritableOverlayInput): LabWritableOverlay {
  const [uidRaw, gidRaw] = input.containerUser.split(':')
  const uid = Number(uidRaw)
  const gid = Number(gidRaw)
  if (!Number.isInteger(uid) || !Number.isInteger(gid) || uid <= 0 || gid <= 0) {
    throw new Error(
      `${LAB_CONTAINER_USER_ENV} must resolve to a non-root numeric uid:gid for writable overlays.`,
    )
  }
  const backing = input.backing ?? 'tmpfs'
  const sizeMb = input.sizeMb ?? 256
  const dataTmpfs = tmpfsSpec('<data>', { uid, gid, mode: 0o700, sizeMb })
  const socketTmpfs = (target: string, mode: number): string =>
    tmpfsSpec(target, { uid, gid, mode, sizeMb: 16 })

  const plan = (
    dataDir: string,
    extraTmpfs: string[],
    env: Record<string, string> = {},
  ): LabWritableOverlay => {
    const overlay: LabWritableOverlay = {
      kind: input.kind,
      dataDir,
      // DB init writes outside the data dir on some images; the data dir is still uid-scoped.
      readOnlyRootfs: false,
      tmpfsArgs: [],
      mountArgs: [],
      env,
    }
    if (backing === 'volume') {
      overlay.volumeName = labDataVolumeName(input.runId, input.serviceName, input.nonce)
      overlay.mountArgs.push(
        '--mount',
        `type=volume,source=${overlay.volumeName},target=${dataDir}`,
      )
    } else {
      overlay.tmpfsArgs.push(dataTmpfs.replace('<data>', dataDir))
    }
    overlay.tmpfsArgs.push(...extraTmpfs)
    return overlay
  }

  switch (input.kind) {
    case 'postgres': {
      const dataDir = '/var/lib/postgresql/data'
      return plan(dataDir, [socketTmpfs('/var/run/postgresql', 0o775)], { PGDATA: dataDir })
    }
    case 'mysql':
      return plan('/var/lib/mysql', [socketTmpfs('/var/run/mysqld', 0o775)])
    case 'mariadb':
      return plan('/var/lib/mysql', [socketTmpfs('/run/mysqld', 0o775)])
    case 'redis':
      return plan('/data', [])
    case 'mongo':
      return plan('/data/db', [socketTmpfs('/data/configdb', 0o700)])
    case 'sqlite':
      // SQLite runs inside the app container: keep the app rootfs read-only but give the DB file a
      // writable per-run data dir, and point DATABASE_URL at it when the URL names a repo file.
      return {
        ...plan('/app/data', [socketTmpfs('/data', 0o700)], { KOVO_LAB_DATA_DIR: '/app/data' }),
        readOnlyRootfs: true,
      }
  }
}

/** Rewrite a repo-relative sqlite URL to the writable per-run data dir. Bounded, no host paths. */
export function rewriteSqliteDatabaseUrl(value: string): string {
  const match =
    /^sqlite:(?:\/\/)?(?:file:)?(?:\.\/)?\/?(?:[A-Za-z0-9._-]+\/)?([A-Za-z0-9._-]{1,128}\.(?:db|sqlite|sqlite3))$/i.exec(
      value.trim(),
    )
  if (!match) return value
  return `sqlite:/app/data/${match[1]}`
}

export function buildSyntheticEnvArgs(
  internalPort: number,
  env: Record<string, string> | undefined,
  extraInternalEnv: Record<string, string> = {},
): string[] {
  const synthetic = new Map<string, string>(
    Object.entries({ PORT: String(internalPort), HOST: '0.0.0.0' }),
  )
  for (const [k, v] of Object.entries(env ?? {})) {
    if (!SAFE_ENV_KEY.test(k) || isForbiddenLabEnvEntry(k, String(v))) {
      throw new Error(`Forbidden unsafe environment variable key "${k}" rejected.`)
    }
    // Intact: silently clipping a DSN/secret/JSON env value corrupts the lab app; the OS argv ceiling (E2BIG) fails closed.
    synthetic.set(k, String(v))
  }
  for (const [k, v] of Object.entries(extraInternalEnv)) {
    synthetic.set(k, v)
  }
  const args: string[] = []
  for (const [k, v] of synthetic) {
    args.push('-e', `${k}=${v}`)
  }
  return args
}

export interface LabContainerRunArgsInput {
  containerName: string
  networkName: string
  runId: string
  serviceName: string
  imageName: string
  cmd: string[]
  internalPort: number
  mountArgs: string[]
  env: Record<string, string>
  extraEnv: Record<string, string>
  memoryLimit: string
  cpus: string
  pidsLimit: number
  user: string
  /** Defaults to true. Only database images that initialise outside their data dir opt out. */
  readOnly?: boolean
  /** Extra `--tmpfs <spec>` mounts (writable DB overlays). */
  writableTmpfs?: string[]
  /** Extra network aliases (Compose `networks.<name>.aliases`). */
  networkAliases?: string[]
  /** Docker `--entrypoint` override (Compose `entrypoint`). */
  entrypoint?: string
  /** Docker `--workdir` (Compose `working_dir`); the image's own `WORKDIR` when undeclared. */
  workingDir?: string
  /** Docker `--hostname` (Compose `hostname`). */
  hostname?: string
  /** Docker `--init` (Compose `init: true`). */
  init?: boolean
  /** Owner-identity labels (`ContainerSupervisor.ownerExtraLabels()`); validated fail-closed by {@link labOwnerLabelArgs}. */
  extraLabels?: Readonly<Record<string, string>>
  resolver: LabContainerResolver
  networkIdentity: LabContainerNetworkIdentity
}

/**
 * Where the container's embedded resolver forwards non-lab names: the `kovo-net-sinkhole` on the container's own bridge
 * (`--dns`: the run's, or an isolated fork's own one), or the engine default when no sinkhole is bound for the launch;
 * an `--internal` bridge resolves no outside name either way.
 */
export type LabContainerResolver =
  | { readonly kind: 'lab_sinkhole'; readonly ip: LabBridgeIpv4 }
  | { readonly kind: 'engine_internal'; readonly reason: 'sinkhole_not_bound' }

/**
 * `behind_db_tap`: the DB container answers no alias; its `kovo-db-tap` answers them and dials it by name.
 * `fork_unaliased`: a fork universe's primary answers no live service alias (the proxy dials it by container name).
 */
export type LabContainerNetworkIdentity =
  | { readonly kind: 'service_aliases' }
  | { readonly kind: 'behind_db_tap' }
  | { readonly kind: 'fork_unaliased' }

/** Every network alias a service answers on (its name + Compose aliases), filtered to safe DNS labels. */
export function labServiceNetworkAliases(
  serviceName: string,
  networkAliases: readonly string[] | undefined,
): string[] {
  return [...new Set([serviceName, ...(networkAliases ?? [])])].filter(alias =>
    SAFE_SERVICE_NAME.test(alias),
  )
}

/** `SAFE_LABEL_VALUE` plus `[`/`]`: the owner PID-namespace label is `readlink /proc/self/ns/pid` (`pid:[N]`). */
const SAFE_OWNER_LABEL_VALUE = /^[a-zA-Z0-9][a-zA-Z0-9._:[\]-]{0,127}$/

/**
 * Owner-identity `--label` argv shared by every lab container builder. Fails closed (never drops a label silently): an
 * empty map, a key outside the `dev.kovo.*` namespace, a key shadowing a lab/run/service/role label, or an unsafe value
 * is rejected, because a container missing its owner labels reads as ownerless and a sibling `recoverAll()` reaps it.
 */
export function labOwnerLabelArgs(ownerLabels: Readonly<Record<string, string>>): string[] {
  const entries = Object.entries(ownerLabels)
  if (entries.length === 0) {
    throw new Error('Lab container owner labels are required (ownerExtraLabels() was empty).')
  }
  const reserved = new Set<string>(Object.values(LAB_LABELS))
  const args: string[] = []
  for (const [key, value] of entries) {
    if (!/^dev\.kovo\.[a-z-]{1,32}$/.test(key) || reserved.has(key)) {
      throw new Error(`Unsafe lab owner label key "${key}" rejected.`)
    }
    if (!SAFE_OWNER_LABEL_VALUE.test(value)) {
      throw new Error(`Unsafe lab owner label value for "${key}" rejected.`)
    }
    args.push('--label', `${key}=${value}`)
  }
  return args
}

/** The folder that Kovo itself mounts in memory on every lab container it boots; the app never declared it. */
export const LAB_BOOT_TMPFS_TARGET = '/tmp'

/** Pure builder for the `docker run` argv; exported so security invariants are unit-testable. */
export function buildLabContainerRunArgs(input: LabContainerRunArgsInput): string[] {
  const imageName = assertSafeLabImageReference(
    input.imageName,
    `lab container "${input.serviceName}"`,
  )
  const containerUser = assertValidNonRootNumericUser(input.user, LAB_CONTAINER_USER_ENV)
  const aliases =
    input.networkIdentity.kind === 'service_aliases'
      ? labServiceNetworkAliases(input.serviceName, input.networkAliases)
      : []
  const labels: string[] = [
    `${LAB_LABELS.lab}=1`,
    `${LAB_LABELS.run}=${input.runId}`,
    `${LAB_LABELS.service}=${input.serviceName}`,
  ]
  const ownerLabelArgs = input.extraLabels === undefined ? [] : labOwnerLabelArgs(input.extraLabels)
  const args: string[] = [
    'run',
    '-d',
    '--pull=never',
    '--name',
    input.containerName,
    '--network',
    input.networkName,
  ]
  for (const alias of aliases) args.push('--network-alias', alias)
  if (input.resolver.kind === 'lab_sinkhole') args.push('--dns', input.resolver.ip)
  args.push('--user', containerUser, '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges')
  args.push(...LOGGED)
  if (input.readOnly !== false) args.push('--read-only')
  args.push('--tmpfs', `${LAB_BOOT_TMPFS_TARGET}:rw,nosuid,nodev,size=64m`)
  for (const spec of input.writableTmpfs ?? []) args.push('--tmpfs', spec)
  args.push(
    '--memory',
    input.memoryLimit,
    '--memory-swap',
    input.memoryLimit,
    '--cpus',
    input.cpus,
    '--pids-limit',
    String(input.pidsLimit),
  )
  for (const label of labels) args.push('--label', label)
  args.push(...ownerLabelArgs)
  if (input.entrypoint) args.push('--entrypoint', input.entrypoint)
  if (input.workingDir !== undefined) args.push('--workdir', input.workingDir)
  if (input.hostname !== undefined) args.push('--hostname', input.hostname)
  if (input.init === true) args.push('--init')
  args.push(
    ...buildSyntheticEnvArgs(input.internalPort, input.env, input.extraEnv),
    ...input.mountArgs,
    '--',
    imageName,
    ...input.cmd,
  )
  return args
}

/**
 * Pure builder for the ONE lab `--internal` bridge network argv (`subnet` pins an allocator pool block;
 * `extraLabelArgs` are pre-validated `--label` pairs, e.g. a fork bridge's role and owner labels).
 */
export function buildLabNetworkCreateArgs(
  runId: string,
  networkName: string,
  subnet?: string,
  extraLabelArgs: readonly string[] = [],
): string[] {
  if (!SAFE_SERVICE_NAME.test(networkName)) {
    throw new Error(`Unsafe lab network name "${networkName}" rejected.`)
  }
  if (subnet !== undefined && parseLabSubnetBlock(subnet) === null) {
    throw new Error(`Unsafe lab network subnet "${subnet}" rejected.`)
  }
  return [
    'network',
    'create',
    '--driver',
    'bridge',
    '--internal',
    // An engine-wide IPv6 default would hand the bridge a host gateway address `inhibit_ipv4` never covers.
    '--ipv6=false',
    '-o',
    'com.docker.network.bridge.inhibit_ipv4=true',
    ...(subnet ? ['--subnet', subnet] : []),
    '--label',
    `${LAB_LABELS.lab}=1`,
    '--label',
    `${LAB_LABELS.run}=${runId}`,
    ...extraLabelArgs,
    networkName,
  ]
}

// ===========================================================================
// Stack-sized bridge subnet blocks
// ===========================================================================

/**
 * Lab bridge address pool: `10.220.0.0/18` carved into aligned blocks of `/28` units. Docker's default
 * pools hand every bridge a `/16`-`/20` and run dry after ~31 networks; each lab instead gets the
 * smallest aligned block (never below a `/28`) that fits its resolved stack, so small labs keep the
 * historical `/28` slots and 12+ service stacks grow to a `/27`, `/26`, ... instead of failing IPAM.
 */
const LAB_SUBNET_POOL = Object.freeze({
  cidr: LAB_BRIDGE_POOL_CIDR,
  /** Second octet pair `10.220`; the pool spans third octets `0..63`. */
  octets: '10.220',
  poolPrefix: 18,
  unitPrefix: 28,
  unitCount: 1 << (28 - 18),
  unitAddresses: 1 << (32 - 28),
})

/** Addresses Docker withholds from containers on every bridge: network, gateway, broadcast. */
const LAB_BRIDGE_RESERVED_ADDRESSES = 3
/** Non-service containers attached to every lab bridge: the loopback proxy, the `kovo-ext` sidecar, the sinkhole. */
const LAB_BRIDGE_INFRA_CONTAINERS = 3

/** An aligned pool block: `unit` is its offset in `/28` units, `prefix` its CIDR length. */
interface LabSubnetBlock {
  unit: number
  prefix: number
}

/** Number of `/28` units a block of `prefix` spans. */
function labSubnetBlockUnits(prefix: number): number {
  return 1 << (LAB_SUBNET_POOL.unitPrefix - prefix)
}

/**
 * The ONE stack-size derivation shared by the allocator and the validator: the smallest prefix (at
 * most `/28`) whose block holds `serviceCount` services, a db-tap per non-primary service, the proxy + ext sidecar +
 * sinkhole, and the bridge's
 * network/gateway/broadcast addresses. Stacks larger than the whole pool fail fast.
 */
function labSubnetPrefixForStack(serviceCount: number): number {
  if (!Number.isInteger(serviceCount) || serviceCount < 1) {
    throw new Error(`Lab stack service count ${serviceCount} must be a positive integer.`)
  }
  // Every non-primary service may be a network database fronted by its own `kovo-db-tap`.
  const dbTaps = serviceCount - 1
  const addresses =
    serviceCount + dbTaps + LAB_BRIDGE_INFRA_CONTAINERS + LAB_BRIDGE_RESERVED_ADDRESSES
  const hostBits = 32 - Math.clz32(addresses - 1)
  const prefix = Math.min(LAB_SUBNET_POOL.unitPrefix, 32 - hostBits)
  if (prefix < LAB_SUBNET_POOL.poolPrefix) {
    throw new Error(
      `A ${serviceCount}-service lab stack needs ${addresses} bridge addresses (/${prefix}), ` +
        `more than the whole ${LAB_SUBNET_POOL.cidr} lab pool.`,
    )
  }
  return prefix
}

/** CIDR of an aligned pool block (`unit` counts `/28` units from `10.220.0.0`). */
function labSubnetCidr(block: LabSubnetBlock): string {
  const units = labSubnetBlockUnits(block.prefix)
  if (
    !Number.isInteger(block.unit) ||
    block.unit < 0 ||
    block.unit % units !== 0 ||
    block.unit + units > LAB_SUBNET_POOL.unitCount
  ) {
    throw new Error(
      `Lab subnet block ${block.unit}/${block.prefix} outside the ${LAB_SUBNET_POOL.cidr} pool.`,
    )
  }
  const offset = block.unit * LAB_SUBNET_POOL.unitAddresses
  return `${LAB_SUBNET_POOL.octets}.${offset >> 8}.${offset & 255}/${block.prefix}`
}

/** Parse a lab bridge CIDR back into its aligned pool block; `null` for anything the allocator cannot emit. */
function parseLabSubnetBlock(cidr: string): LabSubnetBlock | null {
  const m = /^10\.220\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(cidr)
  if (!m) return null
  const [third, fourth, prefix] = [Number(m[1]), Number(m[2]), Number(m[3])]
  if (third > 255 || fourth > 255) return null
  if (prefix < LAB_SUBNET_POOL.poolPrefix || prefix > LAB_SUBNET_POOL.unitPrefix) return null
  const offset = (third << 8) | fourth
  if (offset % LAB_SUBNET_POOL.unitAddresses !== 0) return null
  const block = { unit: offset / LAB_SUBNET_POOL.unitAddresses, prefix }
  const units = labSubnetBlockUnits(prefix)
  if (block.unit % units !== 0 || block.unit + units > LAB_SUBNET_POOL.unitCount) return null
  return block
}

interface LabSubnetClaim {
  slot: number
  subnet: string
  prefix: number
}

/**
 * In-process block ledger over `/28` units. The start block is a deterministic hash of the network
 * name and probing is linear over aligned blocks of the requested size, so allocation is
 * collision-free within the process; `foreign` records units another daemon network already owns
 * (Docker rejected the create with an overlap) so the probe skips them.
 */
class LabSubnetAllocator {
  private readonly byKey = new Map<string, LabSubnetBlock>()
  private readonly held = new Set<number>()
  private readonly foreign = new Set<number>()

  get slotsInUse(): number {
    return this.held.size
  }

  allocate(key: string, prefix: number): LabSubnetClaim | null {
    const existing = this.byKey.get(key)
    if (existing !== undefined) {
      if (existing.prefix !== prefix) {
        throw new Error(
          `Lab network ${key} already holds /${existing.prefix}; release it before claiming /${prefix}.`,
        )
      }
      return { slot: existing.unit, subnet: labSubnetCidr(existing), prefix }
    }
    const claim = this.probe(key, prefix)
    if (claim || this.foreign.size === 0) return claim
    // A full pass blocked only by foreign-marked units forgets them once: those networks may be gone.
    this.foreign.clear()
    return this.probe(key, prefix)
  }

  private probe(key: string, prefix: number): LabSubnetClaim | null {
    const units = labSubnetBlockUnits(prefix)
    const blocks = LAB_SUBNET_POOL.unitCount / units
    const start = createHash('sha256').update(key).digest().readUInt32BE(0) % blocks
    for (let i = 0; i < blocks; i += 1) {
      const unit = ((start + i) % blocks) * units
      if (this.blockTaken(unit, units)) continue
      for (let u = unit; u < unit + units; u += 1) this.held.add(u)
      const block = { unit, prefix }
      this.byKey.set(key, block)
      return { slot: unit, subnet: labSubnetCidr(block), prefix }
    }
    return null
  }

  private blockTaken(unit: number, units: number): boolean {
    for (let u = unit; u < unit + units; u += 1) {
      if (this.held.has(u) || this.foreign.has(u)) return true
    }
    return false
  }

  /** Release `key`'s block; `foreign` keeps its units skipped because another network owns them. */
  release(key: string, foreign = false): boolean {
    const block = this.byKey.get(key)
    if (block === undefined) return false
    this.byKey.delete(key)
    for (let u = block.unit; u < block.unit + labSubnetBlockUnits(block.prefix); u += 1) {
      this.held.delete(u)
      if (foreign) this.foreign.add(u)
    }
    return true
  }
}

const sharedLabSubnetAllocator = new LabSubnetAllocator()

/**
 * The engine's IPAM rejection when a requested `--subnet` collides with an existing network: Docker `Pool overlaps
 * with other one`, Podman (netavark / CNI) `subnet 10.220.0.0/28 is already used on the host or by another config`.
 */
const SUBNET_OVERLAP_RE = /pool overlaps|(?:subnet|network) [\d./]+ is already (?:being )?used/i

interface LabSubnetAllocation extends LabSubnetClaim {
  attempts: number
  /** `/28` units held across the pool after this claim. */
  slotsInUse: number
  /** Pool size in `/28` units. */
  slotCapacity: number
}

/**
 * Create the per-run `--internal` bridge on the smallest pool block that fits `serviceCount` resolved
 * compose services (plus their db-taps, the proxy, ext sidecar and sinkhole, and the bridge's reserved addresses). Overlap rejections
 * mark the block foreign and probe onward (each retry consumes distinct units, so the loop is bounded
 * by the pool). Any other failure (an abort mid-create above all) may still have created the bridge, so it propagates
 * with the block claimed: the caller names the bridge in its own ledger BEFORE this call, and its reaper returns the
 * block ({@link releaseLabNetworkSubnet}) once the engine no longer holds the bridge.
 */
export async function createLabNetworkOnSubnetSlot(input: {
  docker: (args: string[], signal?: AbortSignal) => Promise<string>
  runId: string
  networkName: string
  /** Resolved stack services that join the bridge (primary + compose sidecars). */
  serviceCount: number
  /** Extra `--label` argv pairs stamped at the bridge's atomic creation (a fork bridge's role/owner labels). */
  extraLabelArgs: readonly string[]
  signal?: AbortSignal
}): Promise<LabSubnetAllocation> {
  const allocator = sharedLabSubnetAllocator
  const prefix = labSubnetPrefixForStack(input.serviceCount)
  for (let attempts = 1; attempts <= LAB_SUBNET_POOL.unitCount; attempts += 1) {
    const claim = allocator.allocate(input.networkName, prefix)
    if (!claim) break
    try {
      await input.docker(
        buildLabNetworkCreateArgs(
          input.runId,
          input.networkName,
          claim.subnet,
          input.extraLabelArgs,
        ),
        input.signal,
      )
    } catch (err) {
      const overlap = SUBNET_OVERLAP_RE.test(err instanceof Error ? err.message : String(err))
      if (!overlap) throw err
      allocator.release(input.networkName, true)
      continue
    }
    return {
      ...claim,
      attempts,
      slotsInUse: allocator.slotsInUse,
      slotCapacity: LAB_SUBNET_POOL.unitCount,
    }
  }
  throw new Error(
    `Lab subnet pool ${LAB_SUBNET_POOL.cidr} exhausted (${allocator.slotsInUse}/${LAB_SUBNET_POOL.unitCount} ` +
      `/28 units held; a ${input.serviceCount}-service stack needs a free /${prefix}); ` +
      'stop idle labs or remove stale kovo-lab networks.',
  )
}

/** Return a removed lab network's pool block. */
export function releaseLabNetworkSubnet(networkName: string): boolean {
  return sharedLabSubnetAllocator.release(networkName)
}
