/**
 * What a copy takes over from its original (`layer: runtime`), read from the engine's own description of the container.
 *
 * The rule for rights is closed: a setting is copied as it is, known to be of no use to a copy, or it refuses the copy
 * when it is set. So a setting nobody thought of here never turns into a copy with more rights than its original.
 */
import { posix } from 'node:path'
import { isErr, ok } from '../../core/fx/result.ts'
import type { Err, Result } from '../../core/fx/result.ts'
import { asList, asRecord, asText, refused } from './refusal.ts'
import type { Refused } from './refusal.ts'

/** Which part of the lab a container is. */
export type Part = 'app' | 'database'

export type OriginalMount =
  /** `subpath` is empty for the whole volume. */
  | {
      readonly kind: 'volume'
      readonly volume: string
      readonly subpath: string
      readonly target: string
      readonly readOnly: boolean
    }
  /** A read-only file or folder of the computer; `source` is where the engine has it. */
  | { readonly kind: 'host_file'; readonly source: string; readonly target: string }

export interface Original {
  readonly part: Part
  readonly id: string
  /** One run of its processes: a restart, unlike a pause, changes it. */
  readonly run: string
  /** The engine's `Config`, cut to what a copy keeps. */
  readonly config: Readonly<Record<string, unknown>>
  /** The engine's `HostConfig`, cut to the same rights and limits. */
  readonly hostConfig: Readonly<Record<string, unknown>>
  readonly env: ReadonlyMap<string, string>
  /** Every name the rest of the lab calls it by. */
  readonly aliases: readonly string[]
  readonly mounts: readonly OriginalMount[]
  /** In-memory disks, by where they are mounted. A copy gets each of them empty. */
  readonly inMemory: readonly string[]
}

const CONFIG_KEPT = [
  ...['Hostname', 'Domainname', 'User', 'Tty', 'OpenStdin', 'StdinOnce', 'Env'],
  ...['Healthcheck', 'WorkingDir', 'StopSignal', 'StopTimeout', 'Shell', 'ExposedPorts'],
]

/** Rights and limits a copy gets exactly as its original has them. */
const HOST_KEPT = [
  ...[
    'CpuShares',
    'CpuPeriod',
    'CpuQuota',
    'CpuRealtimePeriod',
    'CpuRealtimeRuntime',
    'CpusetCpus',
    'CpusetMems',
  ],
  ...[
    'NanoCpus',
    'Memory',
    'MemoryReservation',
    'MemorySwap',
    'MemorySwappiness',
    'OomKillDisable',
  ],
  ...[
    'OomScoreAdj',
    'PidsLimit',
    'Ulimits',
    'BlkioWeight',
    'ShmSize',
    'Tmpfs',
    'ReadonlyRootfs',
    'Init',
  ],
  ...[
    'LogConfig',
    'CapDrop',
    'GroupAdd',
    'SecurityOpt',
    'Sysctls',
    'MaskedPaths',
    'ReadonlyPaths',
    'Runtime',
  ],
  ...['CgroupnsMode', 'IpcMode'],
]

/** Settings the gate decides itself for a copy, or that only matter to who started the original. */
const HOST_IGNORED = [
  ...['Binds', 'Mounts', 'ContainerIDFile', 'NetworkMode', 'PortBindings', 'PublishAllPorts'],
  ...[
    'RestartPolicy',
    'AutoRemove',
    'VolumeDriver',
    'ConsoleSize',
    'Dns',
    'DnsOptions',
    'DnsSearch',
  ],
  ...['Isolation', 'Annotations'],
]

/** The engine's `IpcMode`s under which a container shares no memory with another. */
type OwnMemory = '' | 'private' | 'shareable' | 'none'
const OWN_MEMORY: ReadonlySet<string> = new Set<OwnMemory>(['', 'private', 'shareable', 'none'])

const isUnset = (value: unknown): boolean =>
  value === null ||
  value === undefined ||
  value === false ||
  value === 0 ||
  value === '' ||
  (Array.isArray(value) && value.length === 0) ||
  (typeof value === 'object' && Object.keys(value).length === 0)

const pick = (from: Record<string, unknown>, keys: readonly string[]): Record<string, unknown> =>
  Object.fromEntries(keys.filter(key => !isUnset(from[key])).map(key => [key, from[key]]))

export const named = (part: Part): string => (part === 'app' ? 'The app' : 'The database')

function hostConfigOf(
  host: Record<string, unknown>,
  part: Part,
): Result<Record<string, unknown>, Refused> {
  const notCopied = (what: string): Err<Refused> =>
    refused('setting_not_copied', `${named(part)} has ${what}, which Kovo gives to no copy.`)
  const known = new Set([...HOST_KEPT, ...HOST_IGNORED])
  if (Object.keys(host).some(key => !known.has(key) && !isUnset(host[key])))
    return notCopied('an extra right or a setting Kovo does not know')
  if (!OWN_MEMORY.has(asText(host.IpcMode)))
    return notCopied('the memory of another container or of the computer')
  const turnsOff = (opt: string): boolean => opt.endsWith('unconfined') || opt.endsWith('disable')
  if (asList(host.SecurityOpt).some(opt => turnsOff(String(opt))))
    return notCopied('a protection turned off')
  const mode = asText(host.NetworkMode)
  if (mode === 'host' || mode === 'none' || mode.startsWith('container:'))
    return notCopied('no network of its own')
  const dropped = asList(host.CapDrop).map(String)
  // Without raw frames an app cannot address the bridge itself, as in the lab (`closeToHost`, `lab-network.mjs`).
  const CapDrop = dropped.includes('ALL') ? dropped : [...dropped, 'NET_RAW']
  return ok({ ...pick({ ...host, LogConfig: logConfigOf(host) }, HOST_KEPT), CapDrop })
}

/** The log drivers that keep a container's output with the engine, where it goes when the container is removed. */
type LogThatStays = 'json-file' | 'local' | 'none'
const LOGS_THAT_STAY: ReadonlySet<string> = new Set<LogThatStays>(['json-file', 'local', 'none'])

/** The original's own log settings. One that sends its output elsewhere would be a way out for a copy: that one has no log. */
function logConfigOf(host: Record<string, unknown>): Record<string, unknown> {
  const config = asRecord(host.LogConfig)
  const type = asText(config.Type)
  return type === '' || LOGS_THAT_STAY.has(type) ? config : { Type: 'none' }
}

/** A path as the engine writes it in its list of mounts, however the lab file does. */
const asMounted = (path: unknown): string => posix.resolve('/', asText(path))

export const isUnder = (path: string, folder: string): boolean =>
  path === folder || path.startsWith(`${folder}/`)

/** An absolute path that means what it says. */
function cleanPath(path: string): Result<string, Refused> {
  if (posix.isAbsolute(path) && path !== '/' && posix.normalize(path) === path) return ok(path)
  return refused('unsafe_name', 'A folder the lab mounts has a path Kovo does not use.')
}

const LOWER = 'abcdefghijklmnopqrstuvwxyz'
const NAME_CHARS = `${LOWER}${LOWER.toUpperCase()}0123456789_.-`
/** A name for the copy's own name service: letters, digits, `_`, `.` and `-`, not starting with `-` or `.`. */
const isNetworkName = (name: string): boolean =>
  name !== '' &&
  [...name].every(char => NAME_CHARS.includes(char)) &&
  !name.startsWith('-') &&
  !name.startsWith('.')

function aliasesOf(settings: Record<string, unknown>): Result<string[], Refused> {
  const names = Object.values(asRecord(settings.Networks)).flatMap(endpoint => {
    const { Aliases, DNSNames } = asRecord(endpoint)
    return [...asList(Aliases), ...asList(DNSNames)].map(String)
  })
  if (!names.every(isNetworkName))
    return refused('unsafe_name', 'A container of the lab has a network name Kovo does not use.')
  return ok([...new Set(names)].sort())
}

function mountsOf(doc: Record<string, unknown>, part: Part): Result<OriginalMount[], Refused> {
  const asked = asList(asRecord(doc.HostConfig).Mounts).map(asRecord)
  const mounts: OriginalMount[] = []
  for (const { Type, Name, Source, Destination, RW } of asList(doc.Mounts).map(asRecord)) {
    const path = cleanPath(asText(Destination))
    if (isErr(path)) return path
    const target = path.value
    if (Type === 'tmpfs') continue
    if (Type === 'volume') {
      const options = asRecord(
        asked.find(mount => asMounted(mount.Target) === target)?.VolumeOptions,
      )
      const volume = { volume: asText(Name), subpath: asText(options.Subpath) }
      mounts.push({ kind: 'volume', ...volume, target, readOnly: RW === false })
      continue
    }
    if (Type !== 'bind')
      return refused('setting_not_copied', `${named(part)} has a mount Kovo does not copy.`)
    if (RW !== false)
      return refused(
        'data_on_host_path',
        `${named(part)} writes to a folder of the computer. Use a named volume in the lab file instead.`,
      )
    mounts.push({ kind: 'host_file', source: asText(Source), target })
  }
  return ok(mounts)
}

/** The original of one part of a copy. Refuses one that is not running, or that has something a copy cannot have. */
export function originalOf(raw: unknown, part: Part): Result<Original, Refused> {
  const doc = asRecord(raw)
  const config = asRecord(doc.Config)
  const host = asRecord(doc.HostConfig)
  const kept = hostConfigOf(host, part)
  if (isErr(kept)) return kept
  const hostConfig = kept.value
  const aliases = aliasesOf(asRecord(doc.NetworkSettings))
  if (isErr(aliases)) return aliases
  const mounts = mountsOf(doc, part)
  if (isErr(mounts)) return mounts
  // `--mount type=tmpfs` keeps its size and mode only here.
  const tmpfs = asList(host.Mounts).filter(mount => asRecord(mount).Type === 'tmpfs')
  const env = asList(config.Env).map(entry => {
    const text = String(entry)
    const eq = text.indexOf('=')
    return eq < 0 ? ([text, ''] as const) : ([text.slice(0, eq), text.slice(eq + 1)] as const)
  })
  return ok({
    ...{ part, id: asText(doc.Id), run: runOf(doc) },
    // The labels of the lab stay behind, or compose would take the copy for a part of the lab. An image made from the
    // original's files carries them too, so each is emptied by name.
    config: {
      ...pick(config, CONFIG_KEPT),
      // Named even when empty: left out, the engine would take the image's.
      Entrypoint: config.Entrypoint ?? [''],
      Cmd: config.Cmd ?? [],
      Labels: Object.fromEntries(Object.keys(asRecord(config.Labels)).map(key => [key, ''])),
    },
    hostConfig: tmpfs.length === 0 ? hostConfig : { ...hostConfig, Mounts: tmpfs },
    env: new Map(env),
    aliases: aliases.value,
    mounts: mounts.value,
    inMemory: [
      ...Object.keys(asRecord(host.Tmpfs)).map(asMounted),
      ...tmpfs.map(mount => asMounted(asRecord(mount).Target)),
      '/dev',
    ],
  })
}

export function stateOf(raw: unknown): { readonly running: boolean; readonly paused: boolean } {
  const { Running, Restarting, Paused } = asRecord(asRecord(raw).State)
  return { running: Running === true && Restarting !== true, paused: Paused === true }
}

export function runOf(raw: unknown): string {
  const { Pid, StartedAt } = asRecord(asRecord(raw).State)
  return `${String(Pid)}@${asText(StartedAt)}`
}
