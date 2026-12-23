/**
 * Whether a fork primary's mounts could reach a live PostgreSQL server over a unix socket or its data files
 * (`layer: runtime`, read by `lab-fork-pg-route.ts`): the caller refuses such a fork. Mount sources compare as the host
 * stores them, never as spelled:
 *
 *   - a bind source is canonicalized on the host (`.` / `..` / duplicate slashes, then `realpath` of its longest
 *     existing prefix, so a symlink to a live server's directory is that directory), but only on an engine attested to
 *     run on this host (`lab-fork-host-paths.ts`); any other engine's host paths are unattested (shared);
 *   - a named volume is `docker volume inspect`ed: its `Mountpoint`, and the host `device` of a bind-backed local
 *     volume (`type=none` + `o=bind`), join the comparison; a volume on any other driver, or one the engine cannot
 *     attest, fails closed (shared);
 *   - a mount targeting (inside, at or above) a packaged or attested socket dir refuses whatever its source, and so
 *     does one whose host source is (inside, at or above) a packaged socket dir (a host server's socket bound in);
 *   - a primary/live pair mounted `readOnly` in both containers never shares (neither side can write there).
 *
 * {@link otherContainerMounts} widens the live side to EVERY other container on the engine, stopped ones included
 * (`docker ps --all` + `docker inspect`: a stopped container can start at any time), whatever its env or network: a
 * sidecar on `network_mode: none` serving a live server's socket in a writable volume the primary also mounts reaches
 * that server as surely as the server itself. {@link primaryMountDrift} re-inspects the primary itself, so every other
 * check weighs the mounts it holds now. {@link writerFreeVolumes} reads the same facts for the one live mount a fork may
 * share: a named volume the primary holds read-only and nothing on the engine can write.
 *
 * A container can vanish after its mounts were attested, taking its volumes along: {@link hasSharedPgMount} drops a
 * volume the engine answers `no such volume` for only when it came from an unprotected container a fresh `ps --all` no
 * longer lists. A missing volume of the primary, of a protected container or of one still listed rejects (refused).
 */
import { posix } from 'node:path'
import type { DbPlantExecutor } from './db-plant.ts'
import { isSameMount } from './lab-attach-fork-launch.ts'
import type { AttachMount } from './lab-attach-fork-launch.ts'
import { shortId } from './lab-db-anchor.ts'
import { attestEngineLocality, canonicalHostPath } from './lab-fork-host-paths.ts'
import type { EngineLocality } from './lab-fork-host-paths.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** PostgreSQL's packaged socket directories (Debian / Alpine images; `PG_ADAPTER.packagedSocketDirs`). */
export const PACKAGED_PG_SOCKET_DIRS: readonly string[] = ['/var/run/postgresql', '/run/postgresql']

/** Whether absolute path `outer` is `inner` or one of its ancestors. */
const covers = (outer: string, inner: string): boolean =>
  outer === '/' || inner === outer || inner.startsWith(`${outer}/`)
const overlaps = (a: string, b: string): boolean => covers(a, b) || covers(b, a)

/** Where a mount's data lives on the host: canonical host paths, or `unattested` (compares as shared). */
type MountSource =
  | { readonly kind: 'host_paths'; readonly paths: readonly string[] }
  | { readonly kind: 'unattested' }

/** One named volume as the engine inspects it: a local volume's mountpoint and any `Options`, or unattested. */
type InspectedVolume =
  | { readonly kind: 'local'; readonly mountpoint: string; readonly device: 'none' | HostDevice }
  | { readonly kind: 'unattested' }
/** The host path a bind-backed local volume (`type=none` + `o=bind`) mounts. */
interface HostDevice {
  readonly path: string
}

async function inspectVolume(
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
  if (
    doc.Driver !== 'local' ||
    typeof doc.Mountpoint !== 'string' ||
    !doc.Mountpoint.startsWith('/')
  )
    return { kind: 'unattested' }
  const mountpoint = doc.Mountpoint
  const opts = doc.Options ?? {}
  if (opts.device === undefined) return { kind: 'local', mountpoint, device: 'none' }
  const bind = typeof opts.o === 'string' && opts.o.split(',').includes('bind')
  return bind && typeof opts.device === 'string'
    ? { kind: 'local', mountpoint, device: { path: opts.device } }
    : { kind: 'unattested' }
}

/**
 * A mount's host data. On an engine not attested to run on this host a bind source (or a volume's bind device) is
 * unattested, while a volume's own mountpoint compares as the engine spells it.
 */
async function mountSource(
  exec: DbPlantExecutor,
  mount: AttachMount,
  locality: EngineLocality,
  signal: AbortSignal,
): Promise<MountSource> {
  const local = locality.kind === 'local'
  if (mount.kind === 'bind')
    return local
      ? { kind: 'host_paths', paths: [canonicalHostPath(mount.source)] }
      : { kind: 'unattested' }
  const volume = await inspectVolume(exec, mount.name, signal)
  if (volume.kind === 'unattested') return volume
  if (!local)
    return volume.device === 'none'
      ? { kind: 'host_paths', paths: [posix.normalize(volume.mountpoint)] }
      : { kind: 'unattested' }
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
  locality: EngineLocality,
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

/** Whether two mount sources could share host data: an unattested source overlaps everything. */
const sourcesOverlap = (a: MountSource, b: MountSource): boolean =>
  a.kind === 'unattested' ||
  b.kind === 'unattested' ||
  a.paths.some(path => b.paths.some(other => overlaps(path, other)))

/**
 * Whether a fork primary's mounts could reach a live server: a mount targeting (inside, at or above) a packaged or
 * attested socket dir, or a mount whose HOST source (canonical bind path, volume mountpoint or bind-backed volume
 * device; an unattestable one shares everything) is at, inside or above a packaged socket dir (a host server's socket,
 * e.g. `/var/run/postgresql` bound anywhere), whatever its `readOnly` (a unix socket connects through a read-only
 * mount); or a primary/live mount pair sharing data (the same named volume, or overlapping host sources) where either
 * side is writable. A mutually read-only pair (`readOnly` in both containers, e.g. a shared secrets volume) is not
 * shared: neither container can create a socket inode or mutate a file there. `livePgMounts` are always strict: any
 * volume of theirs the engine cannot inspect rejects; `otherMounts` tolerate only a vanished container's removed volume.
 */
export async function hasSharedPgMount(
  exec: DbPlantExecutor,
  input: {
    readonly primaryMounts: readonly AttachMount[]
    readonly livePgMounts: readonly AttachMount[]
    /** Every other container's mounts ({@link otherContainerMounts}). */
    readonly otherMounts: readonly OtherContainerMount[]
    readonly unixSocketDirs: readonly string[]
    readonly signal: AbortSignal
  },
  packagedSocketDirs: readonly string[] = PACKAGED_PG_SOCKET_DIRS,
): Promise<boolean> {
  const socketDirs = [...packagedSocketDirs, ...input.unixSocketDirs]
  const { primaryMounts, livePgMounts, otherMounts, signal } = input
  const liveMounts = [...livePgMounts, ...otherMounts.map(other => other.mount)]
  if (primaryMounts.some(m => socketDirs.some(dir => overlaps(posix.normalize(m.target), dir))))
    return true
  const writablePair = (primary: AttachMount, live: AttachMount): boolean =>
    !primary.readOnly || !live.readOnly
  const sameVolume = (primary: AttachMount, live: AttachMount): boolean =>
    primary.kind === 'volume' && live.kind === 'volume' && primary.name === live.name
  if (primaryMounts.some(p => liveMounts.some(l => sameVolume(p, l) && writablePair(p, l))))
    return true
  if (primaryMounts.length === 0) return false
  const locality = await attestEngineLocality(exec, signal)
  const live: { readonly mount: AttachMount; readonly source: MountSource }[] = []
  for (const mount of livePgMounts)
    live.push({ mount, source: await mountSource(exec, mount, locality, signal) })
  for (const other of otherMounts) {
    const source = await otherMountSource(exec, other, locality, signal)
    if (source !== 'vanished') live.push({ mount: other.mount, source })
  }
  const canonicalDirs = locality.kind === 'local' ? packagedSocketDirs.map(canonicalHostPath) : []
  const hostSocketDirs: MountSource = {
    kind: 'host_paths',
    paths: [...new Set([...packagedSocketDirs, ...canonicalDirs])],
  }
  for (const mount of primaryMounts) {
    const source = await mountSource(exec, mount, locality, signal)
    if (packagedSocketDirs.length > 0 && sourcesOverlap(source, hostSocketDirs)) return true
    if (live.some(l => writablePair(mount, l.mount) && sourcesOverlap(source, l.source)))
      return true
  }
  return false
}

/**
 * {@link hasSharedPgMount} for any cloned-server engine: the caller passes every registered adapter's packaged socket
 * dirs (`lab-fork-pg-route.ts`).
 */
export const hasSharedServerMount = hasSharedPgMount

/** One mount of another container, and whether that container may vanish (`protected`: a live server or the primary). */
export interface OtherContainerMount {
  readonly containerId: string
  readonly owner: 'protected' | 'unprotected'
  readonly mount: AttachMount
}

/** Every other container's mounts, or why the engine could not attest them (the caller refuses the fork). */
export type OtherContainerMounts =
  | { readonly kind: 'attested'; readonly mounts: readonly OtherContainerMount[] }
  | { readonly kind: 'unattested'; readonly detail: string }

interface OtherContainerMountsInput {
  readonly runId: string
  readonly primary: { readonly name: string; readonly id: string }
  /** The role labels this run's own forks and their helper containers carry (`lab-fork-pg-route.ts`). */
  readonly ownForkRoles: ReadonlySet<string>
  /** Engine ids (full or 12-hex short) the fallback never skips as vanished: the primary and every live server. */
  readonly protectedIds: ReadonlySet<string>
  readonly signal: AbortSignal
}

const asRecord = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
const asString = (value: unknown): string => (typeof value === 'string' ? value : '')

/** One inspected container's mounts that own a shared source (a tmpfs owns none), or the first unattestable one. */
function inspectedMounts(
  doc: Record<string, unknown>,
  label: string,
): AttachMount[] | { readonly unattested: string } {
  const mounts: AttachMount[] = []
  for (const raw of Array.isArray(doc.Mounts) ? doc.Mounts : []) {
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

/** One inspected container's mounts, `skip` for this run's own forks, or why it is unattested. */
function containerMounts(
  doc: Record<string, unknown>,
  id: string,
  input: Pick<OtherContainerMountsInput, 'runId' | 'ownForkRoles' | 'protectedIds'>,
): OtherContainerMount[] | 'skip' | { readonly unattested: string } {
  if (asString(doc.Id) !== id)
    return { unattested: `inspect of ${id} answered id ${JSON.stringify(doc.Id)}` }
  const name = inspectedName(doc)
  const labels = asRecord(asRecord(doc.Config).Labels)
  const role = asString(labels[LAB_LABELS.role])
  const ownFork =
    labels[LAB_LABELS.lab] === '1' &&
    labels[LAB_LABELS.run] === input.runId &&
    input.ownForkRoles.has(role)
  if (ownFork) return 'skip'
  const mounts = inspectedMounts(doc, name === '' ? shortId(id) : name)
  if ('unattested' in mounts) return mounts
  const owner = isProtected(id, input.protectedIds) ? 'protected' : 'unprotected'
  return mounts.map(mount => ({ containerId: id, owner, mount }))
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
 * server and an ingress relay mount at most their own `S_0` / clone volume and staged files; one booting or being reaped
 * beside this admission must not refuse the fork). Env and network never matter. A failed `ps` / `inspect`, an id the engine did not answer for (a truncated `ps` id answers its full
 * `Id`), or a mount without an attested source is `unattested` (an abort still rejects).
 *
 * A batched `inspect` the engine rejects ONLY because a container no longer exists (an unrelated container removed
 * between `ps` and `inspect`) falls back once to a fresh `ps` and per-container `inspect`s; any other rejection
 * (daemon error, timeout) is `unattested`. In the fallback a container is skipped only when it is not one of
 * `protectedIds` (the primary and every live server the fork clones), its own `inspect` answers `no such`, and a
 * confirming `ps` no longer lists it (a removed container holds no mount). A protected container
 * missing from the fallback `ps` or vanishing, or one still listed, stays `unattested`.
 */
export async function otherContainerMounts(
  exec: DbPlantExecutor,
  input: OtherContainerMountsInput,
): Promise<OtherContainerMounts> {
  const { primary, signal } = input
  try {
    const others = othersOf(await listedIds(exec, signal), primary)
    if (others.length === 0) return { kind: 'attested', mounts: [] }
    const inspect = ['inspect', '--type', 'container', ...others]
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
    if (!Array.isArray(docs) || docs.length !== others.length)
      return {
        kind: 'unattested',
        detail: `inspect answered ${others.length} containers otherwise`,
      }
    const mounts: OtherContainerMount[] = []
    for (const [at, raw] of docs.entries()) {
      const own = containerMounts(asRecord(raw), others[at], input)
      if (own === 'skip') continue
      if ('unattested' in own) return { kind: 'unattested', detail: own.unattested }
      mounts.push(...own)
    }
    return { kind: 'attested', mounts }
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
  input: OtherContainerMountsInput & { readonly mounts: readonly AttachMount[] },
): Promise<ReadonlySet<string>> {
  const { mounts, signal } = input
  const free = new Set<string>()
  const names = new Set(
    mounts.flatMap(m => (m.kind === 'volume' && m.readOnly && m.name !== '' ? [m.name] : [])),
  )
  if (names.size === 0) return free
  const others = await otherContainerMounts(exec, input)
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

/**
 * How the live primary differs from the one the fork's mounts were read from, or null when it does not: the engine must
 * still answer container `primary.id` under `primary.name`, holding every one of `mounts` with the same source, target
 * and access. A stack that recreated its primary (a `:ro` mount turned `rw`) or an unreadable one is drift (an abort
 * still rejects). Mounts the primary holds beyond `mounts` (its FS sentinel, an anonymous image volume) are not drift.
 */
export async function primaryMountDrift(
  exec: DbPlantExecutor,
  input: {
    readonly primary: { readonly name: string; readonly id: string }
    readonly mounts: readonly AttachMount[]
    readonly signal: AbortSignal
  },
): Promise<string | null> {
  const { primary, signal } = input
  const argv = ['inspect', '--type', 'container', '--format', '{{json .}}', primary.id]
  assertSandboxRuleArgv(argv, 'lab')
  let doc: Record<string, unknown>
  try {
    doc = asRecord(JSON.parse((await exec.run(argv, signal)).trim()) as unknown)
  } catch (err) {
    signal.throwIfAborted()
    return `primary ${primary.name} is unattested: ${errDetail(err)}`
  }
  if (!isId(asString(doc.Id), primary.id) || inspectedName(doc) !== primary.name)
    return `primary ${primary.name} was replaced`
  const inspected = inspectedMounts(doc, primary.name)
  if ('unattested' in inspected) return inspected.unattested
  const onHost = (m: AttachMount): AttachMount =>
    m.kind === 'bind' ? { ...m, source: canonicalHostPath(m.source) } : m
  const held = inspected.map(onHost)
  const drifted = input.mounts
    .map(onHost)
    .find(m => !held.some(h => isSameMount(h, m) && h.readOnly === m.readOnly))
  return drifted === undefined
    ? null
    : `primary ${primary.name} no longer holds its ${drifted.readOnly ? 'read-only' : 'writable'} mount at ${drifted.target}`
}

/** {@link otherContainerMounts}' single-pass fallback after a batched `inspect` answered `no such` container. */
async function inspectEachLive(
  exec: DbPlantExecutor,
  input: OtherContainerMountsInput,
): Promise<OtherContainerMounts> {
  const { primary, protectedIds, signal } = input
  const listed = await listedIds(exec, signal)
  const gone = [...protectedIds].filter(ref => !listed.some(id => isId(id, ref)))
  if (gone.length > 0)
    return { kind: 'unattested', detail: `protected container ${gone.join(', ')} is gone` }
  const mounts: OtherContainerMount[] = []
  for (const id of othersOf(listed, primary)) {
    const inspect = ['inspect', '--type', 'container', id]
    assertSandboxRuleArgv(inspect, 'lab')
    let out: string
    try {
      out = await exec.run(inspect, signal)
    } catch (err) {
      signal.throwIfAborted()
      if (isProtected(id, protectedIds) || !containerGone(err))
        return { kind: 'unattested', detail: `container ${id}: ${errDetail(err)}` }
      if (othersOf(await listedIds(exec, signal), primary).includes(id))
        return { kind: 'unattested', detail: `listed container ${id}: ${errDetail(err)}` }
      continue
    }
    const docs = JSON.parse(out.trim()) as unknown
    if (!Array.isArray(docs) || docs.length !== 1)
      return { kind: 'unattested', detail: `inspect answered container ${id} otherwise` }
    const own = containerMounts(asRecord(docs[0]), id, input)
    if (own === 'skip') continue
    if ('unattested' in own) return { kind: 'unattested', detail: own.unattested }
    mounts.push(...own)
  }
  return { kind: 'attested', mounts }
}
