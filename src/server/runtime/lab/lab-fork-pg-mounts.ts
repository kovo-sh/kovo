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
 *     volume (`type=none` + `o=bind`), join the comparison; a volume on any other driver or device is `unattestable`, and
 *     one the engine failed to inspect is `unattested`;
 *   - a mount targeting (inside, at or above) a packaged or attested socket dir refuses whatever its source, and so
 *     does one whose host source is (inside, at or above) a packaged socket dir (a host server's socket bound in);
 *   - a primary/live pair mounted `readOnly` in both containers never shares (neither side can write there).
 *
 * {@link otherContainerMounts} widens the live side to EVERY other container on the engine, stopped ones included
 * (`docker ps --all` + `docker inspect`: a stopped container can start at any time), whatever its env or network: a
 * sidecar on `network_mode: none` serving a live server's socket in a writable volume the primary also mounts reaches
 * that server as surely as the server itself. Containers are listed afresh each time, while the mounts of one already
 * inspected come from the coordinator's `LabForkMountCache` (`lab-fork-mount-cache.ts`). {@link primaryMountDrift} re-inspects the primary itself, so every other
 * check weighs the mounts it holds now. {@link writerFreeVolumes} reads the same facts for the one live mount a fork may
 * share: a named volume the primary holds read-only and nothing on the engine can write.
 *
 * A container can vanish after its mounts were attested, taking its volumes along: {@link hasSharedPgMount} drops a
 * volume the engine answers `no such volume` for only when it came from an unprotected container a fresh `ps --all` no
 * longer lists. A missing volume of the primary, of a protected container or of one still listed is `unattested`.
 */
import { posix } from 'node:path'
import type { DbPlantExecutor } from './db-plant.ts'
import { isSameMount } from './lab-attach-fork-launch.ts'
import type { AttachMount } from './lab-attach-fork-launch.ts'
import { composeServiceOf, labelsOfDoc, standingServiceOf } from './lab-container-lifecycle.ts'
import type { SurveyedContainer } from './lab-container-lifecycle.ts'
import { shortId } from './lab-db-anchor.ts'
import { readEngineList } from './lab-engine-list.ts'
import { canonicalHostPath } from './lab-fork-host-paths.ts'
import type { EngineLocality } from './lab-fork-host-paths.ts'
import type { ImmutableContainerFacts, LabForkMountCache } from './lab-fork-mount-cache.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** PostgreSQL's packaged socket directories (Debian / Alpine images; `PG_ADAPTER.packagedSocketDirs`). */
export const PACKAGED_PG_SOCKET_DIRS: readonly string[] = ['/var/run/postgresql', '/run/postgresql']

/** Whether absolute path `outer` is `inner` or one of its ancestors. */
const covers = (outer: string, inner: string): boolean =>
  outer === '/' || inner === outer || inner.startsWith(`${outer}/`)
const overlaps = (a: string, b: string): boolean => covers(a, b) || covers(b, a)

/** Where a mount's data lives on the host: canonical host paths, or none this engine or driver will ever name. */
type MountSource =
  | { readonly kind: 'host_paths'; readonly paths: readonly string[] }
  | { readonly kind: 'unattestable' }

/** One named volume as the engine inspects it: a local volume's mountpoint and any `Options`, or another driver's. */
type InspectedVolume =
  | { readonly kind: 'local'; readonly mountpoint: string; readonly device: 'none' | HostDevice }
  | { readonly kind: 'unattestable' }
/** The host path a bind-backed local volume (`type=none` + `o=bind`) mounts. */
interface HostDevice {
  readonly path: string
}

/** Inspect volume `name`; an answer that names no driver, or no mountpoint of a local volume, throws. */
export async function inspectVolume(
  exec: DbPlantExecutor,
  name: string,
  signal: AbortSignal,
): Promise<InspectedVolume> {
  const argv = ['volume', 'inspect', '--format', '{{json .}}', '--', name]
  assertSandboxRuleArgv(argv, 'lab')
  const doc = JSON.parse((await exec.run(argv, signal)).trim()) as {
    readonly Driver?: unknown
    readonly Mountpoint?: unknown
    readonly Options?: Readonly<Record<string, unknown>> | null
  }
  if (typeof doc.Driver !== 'string' || doc.Driver === '')
    throw new Error(`volume inspect ${name} named no driver`)
  if (doc.Driver !== 'local') return { kind: 'unattestable' }
  if (typeof doc.Mountpoint !== 'string' || !doc.Mountpoint.startsWith('/'))
    throw new Error(`volume inspect ${name} named no mountpoint`)
  const mountpoint = doc.Mountpoint
  const opts = doc.Options ?? {}
  if (opts.device === undefined) return { kind: 'local', mountpoint, device: 'none' }
  const bind = typeof opts.o === 'string' && opts.o.split(',').includes('bind')
  return bind && typeof opts.device === 'string'
    ? { kind: 'local', mountpoint, device: { path: opts.device } }
    : { kind: 'unattestable' }
}

type SettledLocality = Exclude<EngineLocality, { readonly kind: 'unsettled' }>

/**
 * A mount's host data. On an engine attested to run elsewhere a bind source (or a volume's bind device) is
 * unattestable, while a volume's own mountpoint compares as the engine spells it.
 */
async function mountSource(
  exec: DbPlantExecutor,
  mount: AttachMount,
  locality: SettledLocality,
  signal: AbortSignal,
): Promise<MountSource> {
  const local = locality.kind === 'local'
  if (mount.kind === 'bind')
    return local
      ? { kind: 'host_paths', paths: [canonicalHostPath(mount.source)] }
      : { kind: 'unattestable' }
  const volume = await inspectVolume(exec, mount.name, signal)
  if (volume.kind === 'unattestable') return volume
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
  locality: SettledLocality,
  signal: AbortSignal,
): Promise<MountSource | 'vanished'> {
  try {
    return await mountSource(exec, other.mount, locality, signal)
  } catch (err) {
    signal.throwIfAborted()
    if (other.owner === 'protected' || !volumeGone(err)) throw err
    if ((await listedIds(exec, signal)).includes(other.containerId)) throw err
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
    const live: { readonly at: LiveMount; readonly source: MountSource }[] = []
    for (const at of liveMounts) {
      const source =
        at.kind === 'container'
          ? await otherMountSource(exec, at.from, locality, signal)
          : await mountSource(exec, at.mount, locality, signal)
      if (source !== 'vanished') live.push({ at, source })
    }
    const canonicalDirs = locality.kind === 'local' ? packagedSocketDirs.map(canonicalHostPath) : []
    const hostSocketDirs = [...new Set([...packagedSocketDirs, ...canonicalDirs])]
    for (const mount of primaryMounts) {
      const source = await mountSource(exec, mount, locality, signal)
      const pairs = live.filter(l => writablePair(mount, l.at))
      if (source.kind === 'unattestable') {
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
  const detail = 'another container holds a mount with no attestable host source'
  const holders = containersOf([...unattestable])
  return { kind: 'unattestable', via: 'other_mount', holders, detail }
}

const isServiceMount = (live: LiveMount): boolean =>
  live.kind === 'container' && live.from.service !== null

const containersOf = (mounts: readonly LiveMount[]): SurveyedContainer[] =>
  mounts.flatMap(l => (l.kind === 'container' ? [l.from] : []))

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
  const facts = { name: inspectedName(doc), labels: labelsOfDoc(doc), rawMounts: mounts.items }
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
  const mounts = inspectedMounts(rawMounts, name === '' ? shortId(id) : name)
  if ('unattested' in mounts) return mounts
  const owner = isProtected(id, input.protectedIds) ? 'protected' : 'unprotected'
  return mounts.map(mount => ({ containerId: id, service, owner, mount }))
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

/** Every container id the engine lists, running or stopped (`ps --all --quiet --no-trunc`). */
async function listedIds(exec: DbPlantExecutor, signal: AbortSignal): Promise<string[]> {
  const ps = ['ps', '--all', '--quiet', '--no-trunc']
  assertSandboxRuleArgv(ps, 'lab')
  return (await exec.run(ps, signal))
    .split('\n')
    .map(line => line.trim())
    .filter(id => id !== '')
}

/** Whether engine id `id` (full, as `ps --no-trunc` lists it) is `ref`, a full or 12-hex short id. */
const isId = (id: string, ref: string): boolean => id === ref || shortId(id) === ref

/** Whether engine id `id` is one of `protectedIds`. */
const isProtected = (id: string, protectedIds: ReadonlySet<string>): boolean =>
  [...protectedIds].some(ref => isId(id, ref))

/** The listed ids but `primary`'s. */
const othersOf = (ids: readonly string[], primary: { readonly id: string }): string[] =>
  ids.filter(id => !isId(id, primary.id))

const errDetail = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/**
 * Whether an engine CLI rejection is the engine's own answer that a container no longer exists (Docker `No such
 * container`, Podman `no such container` / `no such object`); a daemon error, timeout or abort never is.
 */
export function containerGone(err: unknown): boolean {
  // @syntactic-regex: wire-grammar OCI engine CLI stderr for an unknown container id — Docker / Podman
  return /no such (container|object)/i.test(errDetail(err))
}

/** Whether an engine CLI rejection is the engine's own answer that a volume does not exist. */
// @syntactic-regex: wire-grammar OCI engine CLI stderr for an unknown volume name — Docker / Podman
const volumeGone = (err: unknown): boolean => /no such volume/i.test(errDetail(err))

/**
 * The mounts of every container, running or stopped, but the fork's live `primary` (which every fork already shares) and this run's
 * own host-stamped forks and their helpers (`dev.kovo.lab=1`, `dev.kovo.run=<runId>`, a `dev.kovo.role` in
 * `ownForkRoles`: a fork sits on its own `--internal` bridge with clones, never a live server; an `S_0` init, a cloned
 * server and an attach proxy mount at most their own `S_0` / clone volume and staged files; one booting or being reaped
 * beside this admission must not refuse the fork). Env and network never matter. A failed `ps` / `inspect`, an id the engine did not answer for (a truncated `ps` id answers its full
 * `Id`), or a mount without an attested source is `unattested` (an abort still rejects).
 *
 * Containers are listed afresh every time; only those `mountCache` does not know are inspected (all of them when `read`
 * is `live`), in one batch. A batch the engine rejects ONLY because a container no longer exists (an unrelated container
 * removed between `ps` and `inspect`) falls back once to a fresh `ps` and per-container `inspect`s; any other rejection
 * (daemon error, timeout) is `unattested`. In the fallback a container is skipped only when it is not one of
 * `protectedIds` (the primary and every live server the fork clones), its own `inspect` answers `no such`, and a
 * confirming `ps` no longer lists it (a removed container holds no mount). A protected container
 * missing from the fallback `ps` or vanishing, or one still listed, stays `unattested`.
 */
export async function otherContainerMounts(
  exec: DbPlantExecutor,
  input: OtherContainerMountsInput,
): Promise<OtherContainerMounts> {
  const { primary, mountCache, signal } = input
  try {
    const listed = await listedIds(exec, signal)
    mountCache.retainListed(listed)
    const others = othersOf(listed, primary)
    const cached = readCached(others, input)
    const unread = others.filter(id => !cached.has(id))
    const inspected = new Map<string, ReadContainer>()
    if (unread.length === 0) return mountsOfRead(others, cached, inspected, input)
    const inspect = ['inspect', '--type', 'container', ...unread]
    assertSandboxRuleArgv(inspect, 'lab')
    let batch: string
    try {
      batch = await exec.run(inspect, signal)
    } catch (err) {
      signal.throwIfAborted()
      if (!containerGone(err)) return { kind: 'unattested', detail: errDetail(err) }
      return await inspectEachLive(exec, input)
    }
    const docs = JSON.parse(batch.trim()) as unknown
    if (!Array.isArray(docs) || docs.length !== unread.length)
      return {
        kind: 'unattested',
        detail: `inspect answered ${unread.length} containers otherwise`,
      }
    for (const [at, id] of unread.entries()) {
      const container = readInspected(docs[at], id, mountCache)
      if ('unattested' in container) return { kind: 'unattested', detail: container.unattested }
      inspected.set(id, container)
    }
    return mountsOfRead(others, cached, inspected, input)
  } catch (err) {
    signal.throwIfAborted()
    return { kind: 'unattested', detail: errDetail(err) }
  }
}

/**
 * The names of the volumes among the primary's `mounts` a fork may mount live, `readonly`: held read-only by every
 * container on the engine, running or stopped ({@link otherContainerMounts}), and by the primary itself. A live writer
 * could serve a unix socket in the volume or change it under the fork. A bind-backed local volume (`o=bind`) is a host
 * bind by another name, and a volume the engine cannot attest is unknown: neither is ever listed. When the engine cannot
 * attest every container's mounts the answer is empty (the caller clones). An abort still rejects.
 */
export async function writerFreeVolumes(
  exec: DbPlantExecutor,
  input: Omit<OtherContainerMountsInput, 'read'> & { readonly mounts: readonly AttachMount[] },
): Promise<ReadonlySet<string>> {
  const { mounts, signal } = input
  const free = new Set<string>()
  const names = new Set(
    mounts.flatMap(m => (m.kind === 'volume' && m.readOnly && m.name !== '' ? [m.name] : [])),
  )
  if (names.size === 0) return free
  // Only the mounts count here, and those a listed container never changes.
  const others = await otherContainerMounts(exec, { ...input, read: 'cached' })
  if (others.kind === 'unattested') {
    console.warn(`[lab] fork clones its read-only volumes: ${others.detail}`)
    return free
  }
  const written = new Set(
    [...mounts, ...others.mounts.map(other => other.mount)].flatMap(m =>
      m.kind === 'volume' && !m.readOnly ? [m.name] : [],
    ),
  )
  for (const name of names) {
    if (written.has(name)) continue
    try {
      const volume = await inspectVolume(exec, name, signal)
      if (volume.kind === 'local' && volume.device === 'none') free.add(name)
    } catch (err) {
      signal.throwIfAborted()
      console.warn(`[lab] fork clones volume ${name}: ${errDetail(err)}`)
    }
  }
  return free
}

/** Whether the live primary still is the one a fork's mounts were read from. */
export type PrimaryMountDrift =
  | { readonly kind: 'held' }
  | {
      readonly kind: 'moved'
      readonly fault: 'fork_primary_drifted' | 'fork_mounts_unattested'
      readonly detail: string
    }

/**
 * How the live primary differs from the one the fork's mounts were read from: the engine must
 * still answer container `primary.id` under `primary.name`, holding every one of `mounts` with the same source, target
 * and access. A stack that removed or recreated its primary (a `:ro` mount turned `rw`) drifted; one the engine failed to
 * inspect is unattested (an abort still rejects). Neither is a standing fact of the target. Mounts the primary holds
 * beyond `mounts` (its FS sentinel, an anonymous image volume) are not drift.
 */
export async function primaryMountDrift(
  exec: DbPlantExecutor,
  input: {
    readonly primary: { readonly name: string; readonly id: string }
    readonly mounts: readonly AttachMount[]
    readonly signal: AbortSignal
  },
): Promise<PrimaryMountDrift> {
  const { primary, signal } = input
  const moved = (
    fault: Extract<PrimaryMountDrift, { kind: 'moved' }>['fault'],
    detail: string,
  ): PrimaryMountDrift => ({ kind: 'moved', fault, detail })
  const argv = ['inspect', '--type', 'container', '--format', '{{json .}}', primary.id]
  assertSandboxRuleArgv(argv, 'lab')
  let doc: Record<string, unknown>
  try {
    doc = asRecord(JSON.parse((await exec.run(argv, signal)).trim()) as unknown)
  } catch (err) {
    signal.throwIfAborted()
    const fault = containerGone(err) ? 'fork_primary_drifted' : 'fork_mounts_unattested'
    return moved(fault, `primary ${primary.name} is unattested: ${errDetail(err)}`)
  }
  if (!isId(asString(doc.Id), primary.id) || inspectedName(doc) !== primary.name)
    return moved('fork_primary_drifted', `primary ${primary.name} was replaced`)
  const mounts = readEngineList(doc.Mounts, '.Mounts')
  if (mounts.kind === 'malformed')
    return moved('fork_mounts_unattested', `primary ${primary.name}: ${mounts.detail}`)
  const inspected = inspectedMounts(mounts.items, primary.name)
  if ('unattested' in inspected) return moved('fork_mounts_unattested', inspected.unattested)
  const onHost = (m: AttachMount): AttachMount =>
    m.kind === 'bind' ? { ...m, source: canonicalHostPath(m.source) } : m
  const held = inspected.map(onHost)
  const drifted = input.mounts
    .map(onHost)
    .find(m => !held.some(h => isSameMount(h, m) && h.readOnly === m.readOnly))
  if (drifted === undefined) return { kind: 'held' }
  const access = drifted.readOnly ? 'read-only' : 'writable'
  const lost = `primary ${primary.name} no longer holds its ${access} mount at ${drifted.target}`
  return moved('fork_primary_drifted', lost)
}

/**
 * {@link otherContainerMounts}' single-pass fallback after a batched `inspect` answered `no such` container: every
 * container the cache does not know inspected on its own, side by side, then one `ps` confirming all that answered
 * `no such` are gone.
 */
async function inspectEachLive(
  exec: DbPlantExecutor,
  input: OtherContainerMountsInput,
): Promise<OtherContainerMounts> {
  const { primary, protectedIds, mountCache, signal } = input
  const listed = await listedIds(exec, signal)
  mountCache.retainListed(listed)
  const lost = [...protectedIds].filter(ref => !listed.some(id => isId(id, ref)))
  if (lost.length > 0)
    return { kind: 'unattested', detail: `protected container ${lost.join(', ')} is gone` }
  const others = othersOf(listed, primary)
  const cached = readCached(others, input)
  const unread = others.filter(id => !cached.has(id))
  const answers = await Promise.allSettled(
    unread.map(async id => {
      const inspect = ['inspect', '--type', 'container', id]
      assertSandboxRuleArgv(inspect, 'lab')
      return exec.run(inspect, signal)
    }),
  )
  signal.throwIfAborted()
  const inspected = new Map<string, ReadContainer>()
  const vanished = new Map<string, string>()
  for (const [at, id] of unread.entries()) {
    const answer = answers[at]
    if (answer.status === 'rejected') {
      const detail = errDetail(answer.reason)
      if (isProtected(id, protectedIds) || !containerGone(answer.reason))
        return { kind: 'unattested', detail: `container ${id}: ${detail}` }
      vanished.set(id, detail)
      continue
    }
    const docs = JSON.parse(answer.value.trim()) as unknown
    if (!Array.isArray(docs) || docs.length !== 1)
      return { kind: 'unattested', detail: `inspect answered container ${id} otherwise` }
    const container = readInspected(docs[0], id, mountCache)
    if ('unattested' in container) return { kind: 'unattested', detail: container.unattested }
    inspected.set(id, container)
  }
  if (vanished.size > 0) {
    const still = new Set(await listedIds(exec, signal))
    for (const [id, detail] of vanished)
      if (still.has(id)) return { kind: 'unattested', detail: `listed container ${id}: ${detail}` }
  }
  return mountsOfRead(others, cached, inspected, input)
}
