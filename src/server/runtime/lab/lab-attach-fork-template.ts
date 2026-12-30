/**
 * The fork template of an attached stack's running primary (`layer: runtime`), read once from the engine's own `inspect`:
 * image, env, entrypoint / cmd, workdir, mounts, networks, cgroup limits, the container port behind the attached origin and
 * the numeric user its forks run as. A document that does not answer one of them throws; a mount of a type no fork can
 * own a copy of is answered as `unsupported_mounts`, so no template without it ever launches.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import { attachTmpfsMounts } from './lab-attach-fork-launch.ts'
import type {
  AttachForkTemplate,
  InspectedAttachMount,
  LaunchedMount,
  PrimaryEntrypoint,
  PrimaryUser,
  UnsupportedAttachMount,
} from './lab-attach-fork-launch.ts'
import { engineItems, readEngineList } from './lab-engine-list.ts'
import { volumeSubpath } from './lab-fork-host-paths.ts'
import { forkOriginBase } from './lab-fork-origin.ts'
import type { ContainerQuota, ContainerQuotas } from './lab-runner-boot.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
import { attachOriginPort, originPublicationOf } from './target-log-reader.ts'

const asRecord = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
const asString = (value: unknown): string => (typeof value === 'string' ? value : '')

/** `Config[key]` as a string list, empty when the engine leaves it out or null; any other shape throws. */
function configStrings(config: Record<string, unknown>, key: 'Env' | 'Entrypoint' | 'Cmd') {
  const value = config[key] ?? []
  if (Array.isArray(value) && value.every((v): v is string => typeof v === 'string')) return value
  throw new Error(`lab attach fork: Config.${key} is not a list of strings`)
}

/** Engines report a cleared entrypoint as null, `[]` or `['']`; an empty executable with arguments throws. */
function primaryEntrypoint(config: Record<string, unknown>): PrimaryEntrypoint {
  const [head = '', ...args] = configStrings(config, 'Entrypoint')
  if (head !== '') return { kind: 'argv', head, args }
  if (args.length === 0) return { kind: 'none' }
  throw new Error('lab attach fork: Config.Entrypoint has arguments but no executable')
}

/**
 * One `.Mounts` entry, a volume's with the subpath `requested` names for it; one without a type, target, access or
 * (volume, bind) source throws, and so does a subpath that leaves its volume.
 */
function inspectedMount(raw: unknown, requested: readonly unknown[]): InspectedAttachMount {
  const { Type: type, Destination: target, RW, Name, Source } = asRecord(raw)
  if (typeof type !== 'string' || type === '' || typeof target !== 'string' || target === '')
    throw new Error('lab attach fork: a .Mounts entry has no Type / Destination')
  if (typeof RW !== 'boolean')
    throw new Error(`lab attach fork: the .Mounts entry at ${target} has no RW`)
  const readOnly = !RW
  const source = (value: unknown): string => {
    if (typeof value === 'string' && value !== '') return value
    throw new Error(`lab attach fork: the ${type} mount at ${target} names no source`)
  }
  switch (type) {
    case 'volume':
      return {
        ...{ kind: 'volume', name: source(Name), target, readOnly },
        subpath: volumeSubpath(requested, target),
      }
    case 'bind':
      return { kind: 'bind', source: source(Source), target, readOnly }
    case 'tmpfs':
      return { kind: 'tmpfs', target, readOnly }
    default:
      return { kind: 'unsupported', type, target, readOnly }
  }
}

/** The document's `.Mounts`, each entry decoded (none when null or absent); any other shape throws. */
function inspectedMounts(value: unknown, host: Record<string, unknown>): InspectedAttachMount[] {
  const mounts = value ?? []
  if (!Array.isArray(mounts)) throw new Error('lab attach fork: .Mounts is not an array')
  const requested = engineItems(readEngineList(host.Mounts, 'HostConfig.Mounts'))
  return (mounts as unknown[]).map(raw => inspectedMount(raw, requested))
}

/** A numeric `uid:gid` string, or null (names, a bare uid, or anything else). */
function numericUidGid(value: string): { uid: number; gid: number } | null {
  const parts = value.split(':')
  if (parts.length !== 2 || parts.some(p => p === '' || [...p].some(c => c < '0' || c > '9')))
    return null
  const [uid, gid] = parts.map(Number) as [number, number]
  return Number.isSafeInteger(uid) && Number.isSafeInteger(gid) ? { uid, gid } : null
}

/** The CFS period in microseconds the kernel runs a `CpuQuota` under when no `CpuPeriod` is set. */
// kovo-cap: physical:LAB_CONTAINER_CPU (the kernel default period: a unit conversion, bounds nothing)
const DEFAULT_CPU_PERIOD_US = 100_000

/** Numeric `HostConfig[key]`, 0 when the engine leaves it out or null (its "not set"); any other value throws. */
function hostConfigNumber(host: Record<string, unknown>, key: string): number {
  const value = host[key] ?? 0
  if (typeof value === 'number' && Number.isFinite(value)) return value
  throw new Error(`lab attach fork: HostConfig.${key} ${JSON.stringify(value)} is not a number`)
}

/** Engines report "no limit" as 0 or a negative number. */
const quotaOf = (amount: number): ContainerQuota =>
  amount > 0 ? { kind: 'limited', amount } : { kind: 'unlimited' }

/** The primary's cgroup limits. CPU is `NanoCpus`, else `CpuQuota / CpuPeriod` (rootless Podman, `--cpu-quota`). */
function primaryQuotas(host: Record<string, unknown>): ContainerQuotas {
  const nanoCpus = hostConfigNumber(host, 'NanoCpus')
  const periodUs = hostConfigNumber(host, 'CpuPeriod')
  const cpus =
    nanoCpus > 0
      ? nanoCpus / 1_000_000_000
      : hostConfigNumber(host, 'CpuQuota') / (periodUs > 0 ? periodUs : DEFAULT_CPU_PERIOD_US)
  return {
    memoryBytes: quotaOf(hostConfigNumber(host, 'Memory')),
    cpus: quotaOf(cpus),
    pids: quotaOf(hostConfigNumber(host, 'PidsLimit')),
  }
}

/** The unprivileged group a fork runs in when its non-root primary runs in group 0 (the sandbox rule refuses gid 0). */
const NON_ROOT_GID = 65532

/** The user a clone of a container running as non-root `uid:gid` runs as: its own uid, never the root group. */
export const forkUserOf = ({ uid, gid }: { readonly uid: number; readonly gid: number }): string =>
  `${uid}:${gid === 0 ? NON_ROOT_GID : gid}`

function run(exec: DbPlantExecutor, argv: string[], signal: AbortSignal): Promise<string> {
  assertSandboxRuleArgv(argv, 'lab')
  return exec.run(argv, signal)
}

/** What a container was launched with, as far as a clone of it needs: read alike off a primary and off its siblings. */
export type ContainerLaunchSpec = Pick<
  AttachForkTemplate,
  'image' | 'env' | 'entrypoint' | 'cmd' | 'workdir' | 'quotas' | 'mounts' | 'tmpfs'
>

/** A container's launch spec, or its mounts of a type no clone can own a copy of. */
export type ContainerLaunchRead =
  | { readonly kind: 'launch'; readonly launch: ContainerLaunchSpec }
  | {
      readonly kind: 'unsupported_mounts'
      readonly mounts: readonly [UnsupportedAttachMount, ...UnsupportedAttachMount[]]
    }

/** The launch spec an `inspect` document declares; one that does not answer a field throws. */
export function containerLaunchSpec(doc: Record<string, unknown>): ContainerLaunchRead {
  const config = asRecord(doc.Config)
  const host = asRecord(doc.HostConfig)
  const envEntries = new Map<string, string>()
  for (const entry of configStrings(config, 'Env')) {
    const eq = entry.indexOf('=')
    if (eq > 0) envEntries.set(entry.slice(0, eq), entry.slice(eq + 1))
  }
  const env = Object.fromEntries(envEntries)
  const mounts: LaunchedMount[] = []
  const unsupported: UnsupportedAttachMount[] = []
  const inspected = inspectedMounts(doc.Mounts, host)
  for (const m of inspected)
    switch (m.kind) {
      case 'volume':
      case 'bind':
        mounts.push(m)
        break
      case 'tmpfs':
        break // the fork's own fresh one, below
      case 'unsupported':
        unsupported.push(m)
        break
      default:
        return assertNever(m)
    }
  const [head, ...rest] = unsupported
  if (head !== undefined) return { kind: 'unsupported_mounts', mounts: [head, ...rest] }
  const launch = {
    image: asString(doc.Image),
    env,
    entrypoint: primaryEntrypoint(config),
    cmd: configStrings(config, 'Cmd'),
    workdir: asString(config.WorkingDir),
    quotas: primaryQuotas(host),
    mounts,
    tmpfs: attachTmpfsMounts(inspected, host.Tmpfs),
  }
  return { kind: 'launch', launch }
}

/** The primary's template, or its mounts no fork can own a copy of (a standing fact: its fork is refused). */
export type AttachForkTemplateRead =
  | { readonly kind: 'template'; readonly template: AttachForkTemplate }
  | {
      readonly kind: 'unsupported_mounts'
      readonly primaryContainer: AttachForkTemplate['primaryContainer']
      readonly mounts: readonly [UnsupportedAttachMount, ...UnsupportedAttachMount[]]
    }

/** Container `id`'s template, the one publishing `origin`'s port (an engine fault rejects). */
export async function readAttachForkTemplate(
  exec: DbPlantExecutor,
  id: string,
  origin: string,
  signal: AbortSignal,
): Promise<AttachForkTemplateRead> {
  const raw = await run(
    exec,
    ['inspect', '--type', 'container', '--format', '{{json .}}', id],
    signal,
  )
  const doc = asRecord(JSON.parse(raw.trim()) as unknown)
  const config = asRecord(doc.Config)
  const settings = asRecord(doc.NetworkSettings)
  const publication = originPublicationOf(settings.Ports, origin)
  if (publication.kind !== 'owns')
    throw new Error(
      `lab attach fork: ${id} publishes no tcp container port behind every address of host port ${attachOriginPort(origin)}`,
    )
  const read = containerLaunchSpec(doc)
  const fullId = asString(doc.Id)
  const name = asString(doc.Name)
  const primaryContainer = { name: name.startsWith('/') ? name.slice(1) : name, id: fullId }
  if (read.kind === 'unsupported_mounts') return { ...read, primaryContainer }
  const template: AttachForkTemplate = {
    ...read.launch,
    primaryContainer,
    user: await primaryUser(exec, fullId, asString(config.User), signal),
    networks: Object.keys(asRecord(settings.Networks)),
    internalPort: publication.containerPort,
    originBase: forkOriginBase(origin),
  }
  return { kind: 'template', template }
}

async function primaryUser(
  exec: DbPlantExecutor,
  id: string,
  configured: string,
  signal: AbortSignal,
): Promise<PrimaryUser> {
  let ids = numericUidGid(configured)
  if (ids === null) {
    const uid = (await run(exec, ['exec', id, 'id', '-u'], signal)).trim()
    const gid = (await run(exec, ['exec', id, 'id', '-g'], signal)).trim()
    ids = numericUidGid(`${uid}:${gid}`)
    if (ids === null) throw new Error(`lab attach fork: ${id} reported a non-numeric uid:gid`)
  }
  if (ids.uid === 0) return { kind: 'root' }
  // A non-root uid in group 0 keeps its owner uid (and so its file access); only the root group is replaced.
  return { kind: 'non_root', user: forkUserOf(ids) }
}
