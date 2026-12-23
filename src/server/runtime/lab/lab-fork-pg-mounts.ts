/**
 * Whether a fork primary's mounts could reach a live PostgreSQL server over a unix socket or its data files
 * (`layer: runtime`, read by `lab-fork-pg-route.ts`): the caller refuses such a fork. Mount sources compare as the host
 * stores them, never as spelled:
 *
 *   - a bind source is canonicalized on the host (`.` / `..` / duplicate slashes, then `realpath` of its longest
 *     existing prefix, so a symlink to a live server's directory is that directory);
 *   - a named volume is `docker volume inspect`ed: its `Mountpoint`, and the host `device` of a bind-backed local
 *     volume (`type=none` + `o=bind`), join the comparison; a volume on any other driver, or one the engine cannot
 *     attest, fails closed (shared);
 *   - a mount targeting (inside, at or above) a packaged or attested socket dir refuses whatever its source, and so
 *     does one whose host source is (inside, at or above) a packaged socket dir (a host server's socket bound in);
 *   - a primary/live pair mounted `readOnly` in both containers never shares (neither side can write there).
 *
 * {@link otherContainerMounts} widens the live side to EVERY other running container on the engine (`docker ps` +
 * `docker inspect`), whatever its env or network: a sidecar on `network_mode: none` serving a live server's socket in a
 * writable volume the primary also mounts reaches that server as surely as the server itself.
 */
import { realpathSync } from 'node:fs'
import { posix } from 'node:path'
import type { DbPlantExecutor } from './db-plant.ts'
import type { AttachMount } from './lab-attach-fork-launch.ts'
import { shortId } from './lab-db-anchor.ts'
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

/** The host's canonical spelling of an absolute path: the `realpath` of its longest existing prefix, then the rest. */
function canonicalHostPath(path: string): string {
  if (!posix.isAbsolute(path)) return '/'
  const rest: string[] = []
  let at = posix.normalize(path)
  while (at.length > 1 && at.endsWith('/')) at = at.slice(0, -1)
  for (;;) {
    try {
      const real = realpathSync(at)
      return rest.length === 0 ? real : posix.join(real, ...rest.reverse())
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code
      if (code !== 'ENOENT' && code !== 'EACCES' && code !== 'ENOTDIR') throw err
      if (at === '/') return posix.join('/', ...rest.reverse())
      rest.push(posix.basename(at))
      at = posix.dirname(at)
    }
  }
}

/** One named volume's host data: its mountpoint, plus the device of a bind-backed local volume. */
async function volumeSource(
  exec: DbPlantExecutor,
  name: string,
  signal: AbortSignal,
): Promise<MountSource> {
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
  const paths = [canonicalHostPath(doc.Mountpoint)]
  const opts = doc.Options ?? {}
  const device = opts.device
  if (device !== undefined) {
    const bind = typeof opts.o === 'string' && opts.o.split(',').includes('bind')
    if (!bind || typeof device !== 'string') return { kind: 'unattested' }
    paths.push(canonicalHostPath(device))
  }
  return { kind: 'host_paths', paths }
}

async function mountSource(
  exec: DbPlantExecutor,
  mount: AttachMount,
  signal: AbortSignal,
): Promise<MountSource> {
  return mount.kind === 'volume'
    ? volumeSource(exec, mount.name, signal)
    : { kind: 'host_paths', paths: [canonicalHostPath(mount.source)] }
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
 * shared: neither container can create a socket inode or mutate a file there.
 */
export async function hasSharedPgMount(
  exec: DbPlantExecutor,
  input: {
    readonly primaryMounts: readonly AttachMount[]
    readonly livePgMounts: readonly AttachMount[]
    readonly unixSocketDirs: readonly string[]
    readonly signal: AbortSignal
  },
  packagedSocketDirs: readonly string[] = PACKAGED_PG_SOCKET_DIRS,
): Promise<boolean> {
  const socketDirs = [...packagedSocketDirs, ...input.unixSocketDirs]
  const { primaryMounts, livePgMounts, signal } = input
  if (primaryMounts.some(m => socketDirs.some(dir => overlaps(posix.normalize(m.target), dir))))
    return true
  const writablePair = (primary: AttachMount, live: AttachMount): boolean =>
    !primary.readOnly || !live.readOnly
  const sameVolume = (primary: AttachMount, live: AttachMount): boolean =>
    primary.kind === 'volume' && live.kind === 'volume' && primary.name === live.name
  if (primaryMounts.some(p => livePgMounts.some(l => sameVolume(p, l) && writablePair(p, l))))
    return true
  if (primaryMounts.length === 0) return false
  const live: { readonly mount: AttachMount; readonly source: MountSource }[] = []
  for (const mount of livePgMounts)
    live.push({ mount, source: await mountSource(exec, mount, signal) })
  const hostSocketDirs: MountSource = {
    kind: 'host_paths',
    paths: [...new Set([...packagedSocketDirs, ...packagedSocketDirs.map(canonicalHostPath)])],
  }
  for (const mount of primaryMounts) {
    const source = await mountSource(exec, mount, signal)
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

/** Every other running container's mounts, or why the engine could not attest them (the caller refuses the fork). */
export type OtherContainerMounts =
  | { readonly kind: 'attested'; readonly mounts: readonly AttachMount[] }
  | { readonly kind: 'unattested'; readonly detail: string }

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

/** One inspected container's mounts, `skip` for the primary or this run's own forks, or why it is unattested. */
function containerMounts(
  doc: Record<string, unknown>,
  id: string,
  input: { readonly runId: string; readonly primary: { readonly name: string } },
): AttachMount[] | 'skip' | { readonly unattested: string } {
  if (asString(doc.Id) !== id)
    return { unattested: `inspect of ${id} answered id ${JSON.stringify(doc.Id)}` }
  const rawName = asString(doc.Name)
  const name = rawName.startsWith('/') ? rawName.slice(1) : rawName
  if (name === input.primary.name) return 'skip'
  const labels = asRecord(asRecord(doc.Config).Labels)
  const ownFork =
    labels[LAB_LABELS.lab] === '1' &&
    labels[LAB_LABELS.run] === input.runId &&
    labels[LAB_LABELS.role] === 'fork'
  if (ownFork) return 'skip'
  return inspectedMounts(doc, name === '' ? shortId(id) : name)
}

/** Every running container id the engine lists (`ps --quiet --no-trunc`). */
async function runningIds(exec: DbPlantExecutor, signal: AbortSignal): Promise<string[]> {
  const ps = ['ps', '--quiet', '--no-trunc']
  assertSandboxRuleArgv(ps, 'lab')
  return (await exec.run(ps, signal))
    .split('\n')
    .map(line => line.trim())
    .filter(id => id !== '')
}

/** Whether engine id `id` (full, as `ps --no-trunc` lists it) is `ref`, a full or 12-hex short id. */
const isId = (id: string, ref: string): boolean => id === ref || shortId(id) === ref

/** The listed ids but `primary`'s. */
const othersOf = (ids: readonly string[], primary: { readonly id: string }): string[] =>
  ids.filter(id => !isId(id, primary.id))

const errDetail = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/**
 * Whether an engine CLI rejection is the engine's own answer that a container no longer exists (Docker `No such
 * container`, Podman `no such container` / `no such object`); a daemon error, timeout or abort never is.
 */
// @syntactic-regex: wire-grammar OCI engine CLI stderr for an unknown container id — Docker / Podman
const vanished = (err: unknown): boolean => /no such (container|object)/i.test(errDetail(err))

/**
 * The mounts of every running container but the fork's live `primary` (which every fork already shares) and this run's
 * own host-stamped forks (`dev.kovo.lab=1`, `dev.kovo.run=<runId>`, `dev.kovo.role=fork`: each sits on its own
 * `--internal` bridge with clones, never a live server, and mounts the primary's mounts verbatim). Env and network
 * never matter. A failed `ps` / `inspect`, an id the engine did not answer for (a truncated `ps` id answers its full
 * `Id`), or a mount without an attested source is `unattested` (an abort still rejects).
 *
 * A batched `inspect` the engine rejects ONLY because a container no longer exists (an unrelated container exiting
 * between `ps` and `inspect`) falls back once to a fresh `ps` and per-container `inspect`s; any other rejection
 * (daemon error, timeout) is `unattested`. In the fallback a container is skipped only when it is not one of
 * `protectedIds` (the primary and every live server the fork clones), its own `inspect` answers `no such`, and a
 * confirming `ps` no longer lists it (an exited container holds no live socket or mount). A protected container
 * missing from the fallback `ps` or vanishing, or one still running, stays `unattested`.
 */
export async function otherContainerMounts(
  exec: DbPlantExecutor,
  input: {
    readonly runId: string
    readonly primary: { readonly name: string; readonly id: string }
    /** Engine ids (full or 12-hex short) the fallback never skips as vanished: the primary and every live server. */
    readonly protectedIds: ReadonlySet<string>
    readonly signal: AbortSignal
  },
): Promise<OtherContainerMounts> {
  const { primary, signal } = input
  try {
    const others = othersOf(await runningIds(exec, signal), primary)
    if (others.length === 0) return { kind: 'attested', mounts: [] }
    const inspect = ['inspect', '--type', 'container', ...others]
    assertSandboxRuleArgv(inspect, 'lab')
    let batch: string
    try {
      batch = await exec.run(inspect, signal)
    } catch (err) {
      signal.throwIfAborted()
      if (!vanished(err)) return { kind: 'unattested', detail: errDetail(err) }
      return await inspectEachLive(exec, input)
    }
    const docs = JSON.parse(batch.trim()) as unknown
    if (!Array.isArray(docs) || docs.length !== others.length)
      return {
        kind: 'unattested',
        detail: `inspect answered ${others.length} containers otherwise`,
      }
    const mounts: AttachMount[] = []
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

/** {@link otherContainerMounts}' single-pass fallback after a batched `inspect` answered `no such` container. */
async function inspectEachLive(
  exec: DbPlantExecutor,
  input: Parameters<typeof otherContainerMounts>[1],
): Promise<OtherContainerMounts> {
  const { primary, protectedIds, signal } = input
  const listed = await runningIds(exec, signal)
  const gone = [...protectedIds].filter(ref => !listed.some(id => isId(id, ref)))
  if (gone.length > 0)
    return { kind: 'unattested', detail: `protected container ${gone.join(', ')} is not running` }
  const isProtected = (id: string): boolean => [...protectedIds].some(ref => isId(id, ref))
  const mounts: AttachMount[] = []
  for (const id of othersOf(listed, primary)) {
    const inspect = ['inspect', '--type', 'container', id]
    assertSandboxRuleArgv(inspect, 'lab')
    let out: string
    try {
      out = await exec.run(inspect, signal)
    } catch (err) {
      signal.throwIfAborted()
      if (isProtected(id) || !vanished(err))
        return { kind: 'unattested', detail: `container ${id}: ${errDetail(err)}` }
      if (othersOf(await runningIds(exec, signal), primary).includes(id))
        return { kind: 'unattested', detail: `running container ${id}: ${errDetail(err)}` }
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
