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
 *   - a mount targeting (inside, at or above) a packaged or attested socket dir refuses whatever its source;
 *   - a primary/live pair mounted `readOnly` in both containers never shares (neither side can write there).
 */
import { realpathSync } from 'node:fs'
import { posix } from 'node:path'
import type { DbPlantExecutor } from './db-plant.ts'
import type { AttachMount } from './lab-attach-fork-launch.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** PostgreSQL's packaged socket directories (Debian / Alpine images). */
const PACKAGED_PG_SOCKET_DIRS = ['/var/run/postgresql', '/run/postgresql']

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
 * attested socket dir (whatever its `readOnly`), or a primary/live mount pair sharing data (the same named volume, or a
 * host source — canonical bind path, volume mountpoint or bind-backed volume device — overlapping; an unattestable
 * source overlaps everything) where either side is writable. A mutually read-only pair (`readOnly` in both
 * containers, e.g. a shared secrets volume) is not shared: neither container can create a socket inode or mutate a file
 * there.
 */
export async function hasSharedPgMount(
  exec: DbPlantExecutor,
  input: {
    readonly primaryMounts: readonly AttachMount[]
    readonly livePgMounts: readonly AttachMount[]
    readonly unixSocketDirs: readonly string[]
    readonly signal: AbortSignal
  },
): Promise<boolean> {
  const socketDirs = [...PACKAGED_PG_SOCKET_DIRS, ...input.unixSocketDirs]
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
  for (const mount of primaryMounts) {
    const source = await mountSource(exec, mount, signal)
    if (live.some(l => writablePair(mount, l.mount) && sourcesOverlap(source, l.source)))
      return true
  }
  return false
}
