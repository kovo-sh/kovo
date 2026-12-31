/**
 * Whether a fork primary's mounts could reach a live PostgreSQL server over a unix socket or its data files
 * (`layer: runtime`, read by `lab-fork-pg-route.ts`): the caller refuses such a fork. Mount sources compare as the host
 * stores them, never as spelled:
 *
 *   - a bind source is canonicalized on the host (`.` / `..` / duplicate slashes, then `realpath` of its longest
 *     existing prefix, so a symlink to a live server's directory is that directory), but only on an engine attested to
 *     run on this host (`lab-fork-host-paths.ts`); an engine attested elsewhere has no comparable host path
 *     (`unattestable`, a standing fact), and one that did not answer settles nothing (`unattested`);
 *   - a named volume is `docker volume inspect`ed: its `Mountpoint`, and the host `device` of a bind-backed local
 *     volume (`type=none` + `o=bind`), join the comparison. One of another container that is only in memory
 *     ({@link isInMemory}) lies at its `Mountpoint` alone. A volume on any other driver or device is `unattestable`, and one
 *     the engine failed to inspect is `unattested`;
 *   - a mount targeting (inside, at or above) a packaged or attested socket dir refuses whatever its source, and so
 *     does one whose host source is (inside, at or above) a packaged socket dir (a host server's socket bound in);
 *   - a primary/live pair mounted `readOnly` in both containers never shares (neither side can write there).
 *
 * {@link otherContainerMounts} widens the live side to EVERY other container on the engine, stopped ones included
 * (`docker ps --all` + `docker inspect`: a stopped container can start at any time), whatever its env or network: a
 * sidecar on `network_mode: none` serving a live server's socket in a writable volume the primary also mounts reaches
 * that server as surely as the server itself. Containers are listed afresh each time, while the mounts of one already
 * inspected come from the coordinator's `LabForkMountCache` (`lab-fork-mount-cache.ts`). Which of them the fork's own copy
 * of the stack already settles is the caller's to leave out (`lab-fork-pg-route.ts`).
 *
 * A container can vanish after its mounts were attested, taking its volumes along: {@link hasSharedPgMount} drops a
 * volume the engine answers `no such volume` for only when it came from an unprotected container a fresh `ps --all` no
 * longer lists. A missing volume of the primary, of a protected container or of one still listed is `unattested`.
 */
import { posix } from 'node:path'
import type { DbPlantExecutor } from './db-plant.ts'
import type { AttachMount } from './lab-attach-fork-launch.ts'
import { composeServiceOf, labelsOfDoc, standingServiceOf } from './lab-container-lifecycle.ts'
import type { SurveyedContainer } from './lab-container-lifecycle.ts'
import { shortId } from './lab-db-anchor.ts'
import {
  listContainers,
  listThenInspect,
  readEngineList,
  settledListing,
} from './lab-engine-list.ts'
import type { ListedContainer } from './lab-engine-list.ts'
import { canonicalHostPath } from './lab-fork-host-paths.ts'
import type { EngineLocality } from './lab-fork-host-paths.ts'
import type { ImmutableContainerFacts, LabForkMountCache } from './lab-fork-mount-cache.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** PostgreSQL's packaged socket directories (Debian / Alpine images; `PG_ADAPTER.packagedSocketDirs`). */
export const PACKAGED_PG_SOCKET_DIRS: readonly string[] = ['/var/run/postgresql', '/run/postgresql']

/** Whether absolute path `outer` is `inner` or one of its ancestors. */
export const covers = (outer: string, inner: string): boolean =>
  outer === '/' || inner === outer || inner.startsWith(`${outer}/`)
/** Whether one of two absolute paths is the other or holds it. */
export const overlaps = (a: string, b: string): boolean => covers(a, b) || covers(b, a)

/**
 * Where a mount's data lives on the host: canonical host paths (`in_memory`: those of a mountpoint that holds a tmpfs),
 * or none this engine or driver will ever name.
 */
type MountSource =
  | { readonly kind: 'host_paths' | 'in_memory'; readonly paths: readonly string[] }
  | { readonly kind: 'unattestable' }

/** One named volume as the engine inspects it: a local volume's mountpoint and any `Options`, or another driver's. */
type InspectedVolume =
  | { readonly kind: 'local'; readonly mountpoint: string; readonly device: 'none' | HostDevice }
  /** A tmpfs the local driver mounts at `mountpoint`, and nowhere else on the host. */
  | { readonly kind: 'in_memory'; readonly mountpoint: string }
  | { readonly kind: 'unattestable' }
/** The host path a bind-backed local volume (`type=none` + `o=bind`) mounts. */
interface HostDevice {
  readonly path: string
}

/** One volume's inspect document, undecoded. */
interface VolumeDoc {
  readonly Name?: unknown
  readonly Driver?: unknown
  readonly Mountpoint?: unknown
  readonly Options?: Readonly<Record<string, unknown>> | null
}

/** The documents of `names`, one to a line, in one engine call. It rejects when the engine lacks any of them. */
async function askVolumes(
  exec: Pick<DbPlantExecutor, 'run'>,
  names: readonly string[],
  signal: AbortSignal,
): Promise<readonly VolumeDoc[]> {
  const argv = ['volume', 'inspect', '--format', '{{json .}}', '--', ...names]
  assertSandboxRuleArgv(argv, 'lab')
  const lines = (await exec.run(argv, signal)).trim().split('\n')
  return lines.map(line => JSON.parse(line) as VolumeDoc)
}

/**
 * Every volume `mounts` name, asked for at once, by the name the engine answers. The engine refuses the whole call for
 * the ones that are gone and names each: the others are asked for again without them. A name left out here is asked for
 * alone where it is needed ({@link inspectVolume}), which is what says that it is gone.
 */
async function volumesOf(
  exec: Pick<DbPlantExecutor, 'run'>,
  mounts: readonly AttachMount[],
  signal: AbortSignal,
): Promise<ReadonlyMap<string, VolumeDoc>> {
  let names = [...new Set(mounts.flatMap(m => (m.kind === 'volume' ? [m.name] : [])))]
  while (names.length > 1) {
    try {
      const docs = await askVolumes(exec, names, signal)
      return new Map(docs.flatMap(d => (typeof d.Name === 'string' ? [[d.Name, d] as const] : [])))
    } catch (err) {
      signal.throwIfAborted()
      if (!volumeGone(err)) throw err
      const said = errDetail(err)
      const left = names.filter(name => !said.includes(name))
      if (left.length === names.length) break
      names = left
    }
  }
  return new Map()
}

/** Inspect volume `name`; an answer that names no driver, or no mountpoint of a local volume, throws. */
export async function inspectVolume(
  exec: Pick<DbPlantExecutor, 'run'>,
  name: string,
  signal: AbortSignal,
): Promise<InspectedVolume> {
  const [doc = {}] = await askVolumes(exec, [name], signal)
  return readVolume(doc, name)
}

/** What `mount(8)` takes for a tmpfs without giving it a source: its own sizes and owner, and access flags. */
const TMPFS_OPTIONS: ReadonlySet<string> = new Set([
  ...['size', 'nr_blocks', 'nr_inodes', 'mode', 'uid', 'gid', 'defaults', 'rw', 'ro'],
  ...['suid', 'nosuid', 'dev', 'nodev', 'exec', 'noexec', 'sync', 'async', 'dirsync'],
  ...['atime', 'noatime', 'diratime', 'nodiratime', 'relatime', 'norelatime', 'strictatime'],
])

/** What Podman lists beside `o`: the size and the owner it read out of it. */
const TMPFS_ECHOES: ReadonlySet<string> = new Set(['SIZE', 'UID', 'GID'])

/**
 * Whether a local volume of these `Options` is a tmpfs and nothing else. The kernel ignores its `device` then, but only
 * then: `bind` and `rbind` mount that device whatever the type is, so an option not known here says no.
 */
const isInMemory = (opts: Readonly<Record<string, unknown>>): boolean => {
  const { type, device, o = '', ...others } = opts
  if (type !== 'tmpfs' || typeof device !== 'string' || typeof o !== 'string') return false
  const given = o === '' ? [] : o.split(',')
  return (
    Object.keys(others).every(key => TMPFS_ECHOES.has(key)) &&
    given.every(option => TMPFS_OPTIONS.has(option.split('=')[0] ?? ''))
  )
}

function readVolume(doc: VolumeDoc, name: string): InspectedVolume {
  if (typeof doc.Driver !== 'string' || doc.Driver === '')
    throw new Error(`volume inspect ${name} named no driver`)
  if (doc.Driver !== 'local') return { kind: 'unattestable' }
  if (typeof doc.Mountpoint !== 'string' || !doc.Mountpoint.startsWith('/'))
    throw new Error(`volume inspect ${name} named no mountpoint`)
  const mountpoint = doc.Mountpoint
  const opts = doc.Options ?? {}
  if (opts.device === undefined) return { kind: 'local', mountpoint, device: 'none' }
  if (isInMemory(opts)) return { kind: 'in_memory', mountpoint }
  const bind = typeof opts.o === 'string' && opts.o.split(',').includes('bind')
  return bind && typeof opts.device === 'string'
    ? { kind: 'local', mountpoint, device: { path: opts.device } }
    : { kind: 'unattestable' }
}

type SettledLocality = Exclude<EngineLocality, { readonly kind: 'unsettled' }>

/** What one comparison knows of the engine: where it runs, and the volumes it answered for at once. */
interface MountReading {
  readonly locality: SettledLocality
  readonly volumes: ReadonlyMap<string, VolumeDoc>
}

/**
 * A mount's host data. On an engine attested to run elsewhere a bind source (or a volume's bind device) is
 * unattestable, while a volume's own mountpoint compares as the engine spells it.
 */
async function mountSource(
  exec: DbPlantExecutor,
  mount: AttachMount,
  { locality, volumes }: MountReading,
  signal: AbortSignal,
): Promise<MountSource> {
  const local = locality.kind === 'local'
  if (mount.kind === 'bind')
    return local
      ? { kind: 'host_paths', paths: [canonicalHostPath(mount.source)] }
      : { kind: 'unattestable' }
  const doc = volumes.get(mount.name)
  const volume =
    doc === undefined ? await inspectVolume(exec, mount.name, signal) : readVolume(doc, mount.name)
  if (volume.kind === 'unattestable') return volume
  if (volume.kind === 'in_memory') {
    const { kind, mountpoint } = volume
    return { kind, paths: [local ? canonicalHostPath(mountpoint) : posix.normalize(mountpoint)] }
  }
  if (!local)
    return volume.device === 'none'
      ? { kind: 'host_paths', paths: [posix.normalize(volume.mountpoint)] }
      : { kind: 'unattestable' }
  const paths = [canonicalHostPath(volume.mountpoint)]
  if (volume.device !== 'none') paths.push(canonicalHostPath(volume.device.path))
  return { kind: 'host_paths', paths }
}

/**
 * {@link mountSource} of another container's mount, or `vanished` when its volume is gone because the container itself
 * is: the engine answers `no such volume`, the container is unprotected, and a fresh `ps --all` no longer lists it (a
 * removed container holds no mount). Every other failure rejects.
 */
async function otherMountSource(
  exec: DbPlantExecutor,
  other: OtherContainerMount,
  reading: MountReading,
  signal: AbortSignal,
): Promise<MountSource | 'vanished'> {
  try {
    return await mountSource(exec, other.mount, reading, signal)
  } catch (err) {
    signal.throwIfAborted()
    if (other.owner === 'protected' || !volumeGone(err)) throw err
    const now = await listContainers(exec, 'any', signal)
    if (now.some(({ id }) => id === other.containerId)) throw err
    return 'vanished'
  }
}

const pathsOverlap = (a: readonly string[], b: readonly string[]): boolean =>
  a.some(path => b.some(other => overlaps(path, other)))

/**
 * How a fork primary's mounts relate to every live process. `shared` and `unattestable` are what the engine attested
 * (`lab-s0-forkability.ts` settles whether a sharer proves it standing); `unattested` is a fault of this moment. The caller refuses all but
 * `unshared`.
 */
export type LiveMountShare =
  | { readonly kind: 'unshared' }
  /** A mount at, inside or above a socket dir: the primary's own mounts prove it. */
  | { readonly kind: 'shared'; readonly via: 'socket_dir' }
  /**
   * Every other container found holding the shared data (none when only a frozen server's recorded mounts name it), and
   * every one whose mount has no host path to compare: whichever of them is a service of the primary's own project
   * proves the target unforkable.
   */
  | {
      readonly kind: 'shared'
      readonly via: 'mount'
      readonly sharers: readonly SurveyedContainer[]
      readonly unattestable: readonly SurveyedContainer[]
    }
  /**
   * A source this engine (attested on another host) or volume driver never names a host path for: a mount of the
   * primary itself, or mounts of the other containers in `holders`.
   */
  | { readonly kind: 'unattestable'; readonly via: 'own_mount'; readonly detail: string }
  | {
      readonly kind: 'unattestable'
      readonly via: 'other_mount'
      readonly holders: readonly SurveyedContainer[]
      readonly detail: string
    }
  | {
      readonly kind: 'unattested'
      readonly fault: 'fork_engine_locality_unattested' | 'fork_mounts_unattested'
      readonly detail: string
    }

const SOCKET_DIR = { kind: 'shared', via: 'socket_dir' } as const

/** One live mount a primary mount is weighed against: another container's, or a frozen server's recorded one. */
type LiveMount =
  | { readonly kind: 'container'; readonly mount: AttachMount; readonly from: OtherContainerMount }
  | { readonly kind: 'frozen_server'; readonly mount: AttachMount }

/**
 * Whether a fork primary's mounts could reach a live server: a mount targeting (inside, at or above) a packaged or
 * attested socket dir, or a mount whose HOST source (canonical bind path, volume mountpoint or bind-backed volume
 * device) is at, inside or above a packaged socket dir (a host server's socket,
 * e.g. `/var/run/postgresql` bound anywhere), whatever its `readOnly` (a unix socket connects through a read-only
 * mount); or a primary/live mount pair sharing data (the same named volume, or overlapping host sources) where either
 * side is writable. A mutually read-only pair (`readOnly` in both containers, e.g. a shared secrets volume) is not
 * shared: neither container can create a socket inode or mutate a file there. A source with no attestable host path
 * could be any of them. `livePgMounts` are always strict: any volume of theirs the engine cannot inspect is
 * `unattested`; `otherMounts` tolerate only a vanished container's removed volume. An abort still rejects.
 */
export async function hasSharedPgMount(
  exec: DbPlantExecutor,
  input: {
    readonly primaryMounts: readonly AttachMount[]
    readonly livePgMounts: readonly AttachMount[]
    /** Every other container's mounts ({@link otherContainerMounts}). */
    readonly otherMounts: readonly OtherContainerMount[]
    readonly unixSocketDirs: readonly string[]
    readonly mountCache: LabForkMountCache
    readonly signal: AbortSignal
  },
  packagedSocketDirs: readonly string[] = PACKAGED_PG_SOCKET_DIRS,
): Promise<LiveMountShare> {
  const socketDirs = [...packagedSocketDirs, ...input.unixSocketDirs]
  const { primaryMounts, livePgMounts, otherMounts, signal } = input
  if (primaryMounts.some(m => socketDirs.some(dir => overlaps(posix.normalize(m.target), dir))))
    return SOCKET_DIR
  const liveMounts: readonly LiveMount[] = [
    ...livePgMounts.map(mount => ({ kind: 'frozen_server', mount }) as const),
    ...otherMounts.map(from => ({ kind: 'container', mount: from.mount, from }) as const),
  ]
  const writablePair = (primary: AttachMount, live: LiveMount): boolean =>
    !primary.readOnly || !live.mount.readOnly
  const sameVolume = (primary: AttachMount, { mount }: LiveMount): boolean =>
    primary.kind === 'volume' && mount.kind === 'volume' && primary.name === mount.name
  const byName = liveMounts.filter(l =>
    primaryMounts.some(p => sameVolume(p, l) && writablePair(p, l)),
  )
  if (primaryMounts.length === 0) return { kind: 'unshared' }
  const locality = await input.mountCache.locality(exec, signal)
  // The engine named a shared volume itself: a host path it cannot read now does not unsettle that.
  const unread = (
    fault: Extract<LiveMountShare, { kind: 'unattested' }>['fault'],
    detail: string,
  ): LiveMountShare =>
    byName.some(isServiceMount) ? sharedBy(byName, []) : { kind: 'unattested', fault, detail }
  if (locality.kind === 'unsettled') return unread(locality.fault, locality.detail)
  const sharers = new Set(byName)
  const unattestable = new Set<LiveMount>()
  try {
    const mounts = [...primaryMounts, ...liveMounts.map(({ mount }) => mount)]
    const reading = { locality, volumes: await volumesOf(exec, mounts, signal) }
    const live: { readonly at: LiveMount; readonly source: MountSource }[] = []
    for (const at of liveMounts) {
      const source =
        at.kind === 'container'
          ? await otherMountSource(exec, at.from, reading, signal)
          : await mountSource(exec, at.mount, reading, signal)
      if (source !== 'vanished') live.push({ at, source })
    }
    const canonicalDirs = locality.kind === 'local' ? packagedSocketDirs.map(canonicalHostPath) : []
    const hostSocketDirs = [...new Set([...packagedSocketDirs, ...canonicalDirs])]
    for (const mount of primaryMounts) {
      const source = await mountSource(exec, mount, reading, signal)
      const pairs = live.filter(l => writablePair(mount, l.at))
      // No fork gets a copy of the lab's own volume in memory: it stays as refused as one without a host path.
      if (source.kind !== 'host_paths') {
        if (hostSocketDirs.length === 0 && pairs.length === 0) continue
        const why = locality.kind === 'remote' ? locality.detail : 'its volume driver names none'
        const detail = `its mount at ${mount.target} has no attestable host source: ${why}`
        return { kind: 'unattestable', via: 'own_mount', detail }
      }
      if (pathsOverlap(source.paths, hostSocketDirs)) return SOCKET_DIR
      for (const { at, source: other } of pairs)
        if (other.kind === 'unattestable') unattestable.add(at)
        else if (pathsOverlap(source.paths, other.paths)) sharers.add(at)
    }
  } catch (err) {
    signal.throwIfAborted()
    return unread('fork_mounts_unattested', errDetail(err))
  }
  if (sharers.size > 0) return sharedBy([...sharers], [...unattestable])
  if (unattestable.size === 0) return { kind: 'unshared' }
  const detail = unattestableDetail([...unattestable])
  const holders = containersOf([...unattestable])
  return { kind: 'unattestable', via: 'other_mount', holders, detail }
}

const isServiceMount = (live: LiveMount): boolean =>
  live.kind === 'container' && live.from.service !== null

const containersOf = (mounts: readonly LiveMount[]): SurveyedContainer[] =>
  mounts.flatMap(l => (l.kind === 'container' ? [l.from] : []))

/** Who holds the first of `mounts` that a container is known for, which mount it is, and how many more there are. */
function unattestableDetail(mounts: readonly LiveMount[]): string {
  const at = mounts.find(({ kind }) => kind === 'container') ?? mounts[0]
  if (at === undefined) throw new Error('no mount without an attestable host source')
  const { mount } = at
  const holder =
    at.kind === 'container' ? `container ${at.from.containerName}` : 'a live database server'
  const what = mount.kind === 'volume' ? `volume ${mount.name}` : `host path ${mount.source}`
  const more = mounts.length > 1 ? ` (and ${mounts.length - 1} more like it)` : ''
  return `${holder} holds ${what} at ${mount.target}, which has no attestable host source${more}`
}

const sharedBy = (
  sharers: readonly LiveMount[],
  unattestable: readonly LiveMount[],
): LiveMountShare => ({
  kind: 'shared',
  via: 'mount',
  sharers: containersOf(sharers),
  unattestable: containersOf(unattestable),
})

/** One mount of another container, and whether that container may vanish (`protected`: a live server or the primary). */
export interface OtherContainerMount extends SurveyedContainer {
  /** For a diagnostic only: its name, or its short id when it has none. */
  readonly containerName: string
  readonly owner: 'protected' | 'unprotected'
  readonly mount: AttachMount
}

/**
 * Every other container's mounts, or why the engine could not attest them (the caller refuses the fork). `services` says
 * whether each `service` was read from a container's state just now, or some only from the labels the mount cache holds
 * (`claimed`: that service may have stopped since, so a refusal citing it is surveyed again `live`).
 */
export type OtherContainerMounts =
  | {
      readonly kind: 'attested'
      readonly mounts: readonly OtherContainerMount[]
      readonly services: 'attested' | 'claimed'
    }
  | { readonly kind: 'unattested'; readonly detail: string }

interface OtherContainerMountsInput {
  readonly runId: string
  readonly primary: { readonly name: string; readonly id: string }
  /** The role labels this run's own forks and their helper containers carry (`lab-fork-pg-route.ts`). */
  readonly ownForkRoles: ReadonlySet<string>
  /** Engine ids (full or 12-hex short) the fallback never skips as vanished: the primary and every live server. */
  readonly protectedIds: ReadonlySet<string>
  readonly mountCache: LabForkMountCache
  /** `cached`: a listed container the cache knows is not inspected again. `live`: every one is. */
  readonly read: 'cached' | 'live'
  readonly signal: AbortSignal
}

const asRecord = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
const asString = (value: unknown): string => (typeof value === 'string' ? value : '')

/** One inspected container's mounts that own a shared source (a tmpfs owns none), or the first unattestable one. */
function inspectedMounts(
  rawMounts: readonly unknown[],
  label: string,
): AttachMount[] | { readonly unattested: string } {
  const mounts: AttachMount[] = []
  for (const raw of rawMounts) {
    const m = asRecord(raw)
    const target = asString(m.Destination)
    // Writable unless the engine attests `RW: false` (a missing flag never makes a mount read-only).
    const readOnly = m.RW === false
    const name = asString(m.Name)
    const source = asString(m.Source)
    if (m.Type === 'volume' && name !== '') mounts.push({ kind: 'volume', name, target, readOnly })
    else if (m.Type === 'bind' && source.startsWith('/'))
      mounts.push({ kind: 'bind', source, target, readOnly })
    else if (m.Type !== 'tmpfs')
      return {
        unattested: `${label} mount ${JSON.stringify(m.Type)} at ${target} has no attested source`,
      }
  }
  return mounts
}

/** One inspected container's name (Docker spells it with a leading slash). */
function inspectedName(doc: Record<string, unknown>): string {
  const name = asString(doc.Name)
  return name.startsWith('/') ? name.slice(1) : name
}

const immutableFactsOf = (
  doc: Record<string, unknown>,
  rawMounts: readonly unknown[],
): ImmutableContainerFacts => ({
  ...{ name: inspectedName(doc), labels: labelsOfDoc(doc), rawMounts },
  networkMode: asRecord(doc.HostConfig).NetworkMode,
})

/** One listed container as it was read: its immutable facts, and the compose service it is. */
interface ReadContainer {
  readonly id: string
  readonly facts: ImmutableContainerFacts
  readonly service: SurveyedContainer['service']
}

/** Listed container `id` read from its fresh inspect document (its facts join the cache), or why it is unattested. */
function readInspected(
  raw: unknown,
  id: string,
  mountCache: LabForkMountCache,
): ReadContainer | { readonly unattested: string } {
  const doc = asRecord(raw)
  if (asString(doc.Id) !== id)
    return { unattested: `inspect of ${id} answered id ${JSON.stringify(doc.Id)}` }
  const mounts = readEngineList(doc.Mounts, '.Mounts')
  if (mounts.kind === 'malformed') return { unattested: `inspect of ${id}: ${mounts.detail}` }
  const facts = immutableFactsOf(doc, mounts.items)
  mountCache.remember(id, facts)
  return { id, facts, service: standingServiceOf(doc) }
}

/** The containers among `ids` the cache already knows, by id (none when every one is read `live`). */
function readCached(
  ids: readonly string[],
  { mountCache, read }: Pick<OtherContainerMountsInput, 'mountCache' | 'read'>,
): Map<string, ReadContainer> {
  const known = new Map<string, ReadContainer>()
  if (read === 'live') return known
  for (const id of ids) {
    const facts = mountCache.get(id)
    if (facts !== undefined)
      known.set(id, { id, facts, service: composeServiceOf(id, facts.labels) })
  }
  return known
}

/** One read container's mounts, `skip` for this run's own forks, or why it is unattested. */
function containerMounts(
  { id, facts, service }: ReadContainer,
  input: Pick<OtherContainerMountsInput, 'runId' | 'ownForkRoles' | 'protectedIds'>,
): OtherContainerMount[] | 'skip' | { readonly unattested: string } {
  const { name, labels, rawMounts } = facts
  const role = asString(labels[LAB_LABELS.role])
  const ownFork =
    labels[LAB_LABELS.lab] === '1' &&
    labels[LAB_LABELS.run] === input.runId &&
    input.ownForkRoles.has(role)
  if (ownFork) return 'skip'
  const containerName = name === '' ? shortId(id) : name
  const mounts = inspectedMounts(rawMounts, containerName)
  if ('unattested' in mounts) return mounts
  const owner = isProtected(id, input.protectedIds) ? 'protected' : 'unprotected'
  return mounts.map(mount => ({ containerId: id, containerName, service, owner, mount }))
}

/** The mounts of `ids` in listing order: each one `cached`, else in `inspected`, else gone from the engine (none). */
function mountsOfRead(
  ids: readonly string[],
  cached: ReadonlyMap<string, ReadContainer>,
  inspected: ReadonlyMap<string, ReadContainer>,
  input: OtherContainerMountsInput,
): OtherContainerMounts {
  const mounts: OtherContainerMount[] = []
  let services: 'attested' | 'claimed' = 'attested'
  for (const id of ids) {
    const container = inspected.get(id) ?? cached.get(id)
    if (container === undefined) continue
    const own = containerMounts(container, input)
    if (own === 'skip') continue
    if ('unattested' in own) return { kind: 'unattested', detail: own.unattested }
    if (own.length > 0 && !inspected.has(id) && container.service !== null) services = 'claimed'
    mounts.push(...own)
  }
  return { kind: 'attested', mounts, services }
}

/** Whether engine id `id` (full, as `ps --no-trunc` lists it) is `ref`, a full or 12-hex short id. */
const isId = (id: string, ref: string): boolean => id === ref || shortId(id) === ref

/** Whether engine id `id` is one of `protectedIds`. */
const isProtected = (id: string, protectedIds: ReadonlySet<string>): boolean =>
  [...protectedIds].some(ref => isId(id, ref))

/** The listed ids but `primary`'s. */
const othersOf = (listed: readonly ListedContainer[], primary: { readonly id: string }): string[] =>
  listed.flatMap(({ id }) => (isId(id, primary.id) ? [] : [id]))

const errDetail = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/** Whether an engine CLI rejection is the engine's own answer that a volume does not exist. */
// @syntactic-regex: wire-grammar OCI engine CLI stderr for an unknown volume name — Docker / Podman
const volumeGone = (err: unknown): boolean => /no such volume/i.test(errDetail(err))

/** Every one of `ids` as one `inspect` answers it, in order; an answer that attests one of them otherwise throws. */
async function inspectBatch(
  exec: DbPlantExecutor,
  ids: readonly string[],
  mountCache: LabForkMountCache,
  signal: AbortSignal,
): Promise<readonly ReadContainer[]> {
  const argv = ['inspect', '--type', 'container', ...ids]
  assertSandboxRuleArgv(argv, 'lab')
  const docs = JSON.parse((await exec.run(argv, signal)).trim()) as unknown
  if (!Array.isArray(docs) || docs.length !== ids.length)
    throw new Error(`inspect answered ${ids.length} containers otherwise`)
  return ids.map((id, at) => {
    const container = readInspected(docs[at], id, mountCache)
    if ('unattested' in container) throw new Error(container.unattested)
    return container
  })
}

/**
 * The mounts of every container, running or stopped, but the fork's live `primary` (which every fork already shares) and this run's
 * own host-stamped forks and their helpers (`dev.kovo.lab=1`, `dev.kovo.run=<runId>`, a `dev.kovo.role` in
 * `ownForkRoles`: a fork sits on its own `--internal` bridge with clones, never a live server; an `S_0` init, a cloned
 * server and an attach proxy mount at most their own `S_0` / clone volume and staged files; one booting or being reaped
 * beside this admission must not refuse the fork). Env and network never matter. A failed `ps` / `inspect`, an id the engine did not answer for (a truncated `ps` id answers its full
 * `Id`), or a mount without an attested source is `unattested` (an abort still rejects).
 *
 * Containers are listed afresh every time; only those `mountCache` does not know are inspected (all of them when `read`
 * is `live`), in one batch ({@link listThenInspect}). A batch the engine rejects ONLY because a container no longer exists (an unrelated container
 * removed between `ps` and `inspect`) falls back once to a fresh `ps`, inspected again in ever smaller batches; any other rejection
 * (daemon error, timeout) is `unattested`. In the fallback a container is skipped only when it is not one of
 * `protectedIds` (the primary and every live server the fork clones), its own `inspect` answers `no such`, and a
 * confirming `ps` no longer lists it (a removed container holds no mount). A protected container
 * missing from the fallback `ps` or vanishing, or one still listed, stays `unattested`.
 */
export async function otherContainerMounts(
  exec: DbPlantExecutor,
  input: OtherContainerMountsInput,
): Promise<OtherContainerMounts> {
  const { primary, protectedIds, mountCache, signal } = input
  let listings = 0
  let cached: ReadonlyMap<string, ReadContainer> = new Map()
  try {
    const { listed, read } = settledListing(
      await listThenInspect({
        list: async () => {
          const now = await listContainers(exec, 'any', signal)
          mountCache.retainListed(now.map(({ id }) => id))
          const lost = [...protectedIds].filter(ref => !now.some(({ id }) => isId(id, ref)))
          if (listings++ > 0 && lost.length > 0)
            throw new Error(`protected container ${lost.join(', ')} is gone`)
          return now
        },
        select: now => {
          const others = othersOf(now, primary)
          cached = readCached(others, input)
          return others.filter(id => !cached.has(id))
        },
        inspect: ids => inspectBatch(exec, ids, mountCache, signal),
        afterRefusal: 'fresh_listing',
        isProtected: id => isProtected(id, protectedIds),
        signal,
      }),
    )
    const inspected = new Map(read.map(container => [container.id, container]))
    return mountsOfRead(othersOf(listed, primary), cached, inspected, input)
  } catch (err) {
    signal.throwIfAborted()
    return { kind: 'unattested', detail: errDetail(err) }
  }
}
