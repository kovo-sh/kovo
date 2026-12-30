/**
 * Which SQLite files of a container are databases of its app (`layer: runtime`): the one rule of the live labs
 * (`lab-db-discovery.ts`) and of the lab copy gate (`lab-copy-gate/sqlite-files.ts`). Both read archives of the container. A leaf
 * module: the gate runs with nothing installed beside it.
 *
 *   - a file the container's settings name, wherever it is (a setting only ever adds a place to look: it leaves no other file out);
 *   - a file below one of the folders the app keeps state in ({@link sqliteRootsOf}), on that folder's own filesystem, unless a
 *     folder of installed packages, of version control or of the system holds it, or Kovo made it itself.
 *
 * Any other SQLite file, whole or damaged, is no data of the app: a fixture in its image, for one.
 */
import { posix } from 'node:path'
import { isLabUniverseScratchFile } from './lab-universe-scratch-file.ts'

/** One container mount (`inspect .Mounts`): its in-container destination and whether the container may write it. */
export interface ContainerMount {
  readonly destination: string
  readonly writable: boolean
}

/** The RAM-backed filesystems of a container that `.Mounts` never lists. */
export interface ContainerRamMounts {
  /** In-container targets of `HostConfig.Tmpfs` (`--tmpfs`). */
  readonly tmpfs: readonly string[]
  /** Whether the engine mounted `/dev/shm`: every IPC mode but `none` does. */
  readonly shm: 'mounted' | 'absent'
}

/** Where a container can keep files, as the engine describes it. */
export interface ContainerPlaces {
  readonly workdir: string
  readonly mounts: readonly ContainerMount[]
  readonly ram: ContainerRamMounts
}

/** File extensions a SQLite database file carries (`sqlite` / `sqlite3` engine tokens, plus the common `db`). */
export const SQLITE_FILE_EXTENSIONS: readonly string[] = ['db', 'sqlite', 'sqlite3']

/** A folder no search goes into, as the test of `find` that says so: a folder of this name, or one whose whole path fits. */
export interface PrunedTree {
  readonly test: '-name' | '-path'
  /** For `-path`, a `*` in front stands for any path. */
  readonly pattern: string
}
const named = (pattern: string): PrunedTree => ({ test: '-name', pattern })
const at = (pattern: string): PrunedTree => ({ test: '-path', pattern })
/**
 * Where package managers install third-party packages (npm, Python, Bundler) and version control keeps its own: files there ship
 * with a dependency, never runtime data. Then the virtual kernel filesystems and the OS image directories, matched exactly (a
 * root below one, e.g. a workdir `/usr/src/app`, is still searched; only the directory itself is pruned).
 */
export const PRUNED_TREES: readonly PrunedTree[] = [
  ...[named('node_modules'), named('site-packages'), named('dist-packages'), named('.git')],
  at('*/vendor/bundle'),
  ...[at('/proc'), at('/sys'), at('/dev'), at('/usr'), at('/lib')],
]
const fits = ({ test, pattern }: PrunedTree, path: string): boolean => {
  if (test === '-name') return posix.basename(path) === pattern
  return pattern.startsWith('*') ? path.endsWith(pattern.slice(1)) : path === pattern
}

const SHM_DIR = '/dev/shm'

/**
 * The folders an app keeps state in (sorted): the container's writable mounts, its tmpfs targets and its working directory
 * (unless `/`), plus `/dev/shm` beside any of them (every container has one, so alone it is no sign of state).
 */
export function sqliteRootsOf({ workdir, mounts, ram }: ContainerPlaces): readonly string[] {
  const roots = new Set<string>()
  for (const m of mounts)
    if (m.writable && m.destination.startsWith('/')) roots.add(posix.resolve(m.destination))
  for (const target of ram.tmpfs) if (target.startsWith('/')) roots.add(posix.resolve(target))
  // An image may name it with a slash at its end, and every folder is compared without one.
  roots.add(posix.resolve('/', workdir))
  roots.delete('/')
  if (roots.size > 0 && ram.shm === 'mounted') roots.add(SHM_DIR)
  return [...roots].sort()
}

/** An env value naming a SQLite file by URL scheme (`file:`, or one that starts with `sqlite`), resolved against the workdir. */
function sqliteUrlFile(value: string, workdir: string): string | null {
  // @syntactic-regex: rfc RFC 8089 / RFC 3986 scheme + hier-part of a SQLite file URL — not a semantic classifier.
  const match = /^(?:sqlite[a-z0-9+.-]*|file):(?:\/\/)?([^?#]+)/.exec(value.trim())
  const path = match?.[1]
  return path === undefined || path.length === 0 ? null : posix.resolve(workdir, path)
}

/** The SQLite engine token: the scheme of a SQLite DSN, and the bare driver value apps name it by. */
const isSqliteToken = (value: string): boolean => {
  const token = value.trim().toLowerCase()
  return token === 'sqlite' || token === 'sqlite3'
}

/** A bare absolute filesystem path (not a URL, not a `:`-joined path list). */
const bareAbsolutePath = (value: string): string | null =>
  value.startsWith('/') && value.length > 1 && !value.includes(':') && value.trim() === value
    ? posix.normalize(value)
    : null

/**
 * SQLite files a container's env names, each with the key that does: every SQLite / `file:` URL, plus bare absolute paths when
 * the env declares the SQLite engine (a value that is the bare engine token) or the path carries a SQLite file extension.
 * Over-approximation is safe: only a file that is a SQLite database counts.
 */
export function sqliteFilesNamedIn(
  env: ReadonlyMap<string, string>,
  workdir: string,
): ReadonlyMap<string, string> {
  const declared = [...env.values()].some(isSqliteToken)
  const files = new Map<string, string>()
  for (const [key, value] of env) {
    const url = sqliteUrlFile(value, workdir)
    const bare = url === null ? bareAbsolutePath(value) : null
    const ext = bare === null ? '' : posix.extname(bare).slice(1)
    if (url !== null) files.set(url, key)
    else if (bare !== null && (declared || SQLITE_FILE_EXTENSIONS.includes(ext.toLowerCase())))
      files.set(bare, key)
  }
  return files
}

/** What is plain at the start and the end of a name with an unexpanded placeholder in it. `$NAME` has no sign at its end. */
const PLACEHOLDER =
  // @syntactic-regex: wire-grammar a file name with a `%name%`, `${NAME}` or `$NAME` in it
  /^([\p{L}\p{N} ._~+-]*)(?:[^\p{L}\p{N} ._~+-].*)?(?:\$\w+|[^\p{L}\p{N} ._~+-])([\p{L}\p{N} ._~+-]*)$/u

/**
 * Whether `file` can be the one that a setting means by `path`, though nothing is there: `file` ends like it. A part of `path` with a
 * placeholder in it stands for any folders, or for any file name that starts and ends like it.
 */
export function isMeantBy(path: string, file: string): boolean {
  const parts = file.split('/').reverse()
  for (const [at, part] of path.slice(1).split('/').reverse().entries()) {
    const own = parts[at] ?? ''
    if (part === own) continue
    const open = PLACEHOLDER.exec(part)
    if (open === null) return false
    if (at > 0) return true
    const [, start = '', end = ''] = open
    const isLongEnough = own.length >= start.length + end.length
    if (end === '' || !isLongEnough || !own.startsWith(start) || !own.endsWith(end)) return false
  }
  return true
}

const isAtOrUnder = (path: string, folder: string): boolean =>
  path === folder || path.startsWith(`${folder}/`)

/** The deepest mount that holds `path`, null when it is one of the container's own files. */
export function mountHolding(path: string, { mounts, ram }: ContainerPlaces): string | null {
  let deepest: string | null = null
  for (const target of [...mounts.map(m => m.destination), ...ram.tmpfs])
    if (isAtOrUnder(path, target) && target.length > (deepest?.length ?? 0)) deepest = target
  return deepest
}

/** Whether the container keeps what is at `path` in memory, where the engine shows an empty folder. */
export function isInMemory(path: string, places: ContainerPlaces): boolean {
  const mount = mountHolding(path, places)
  return mount === null ? isAtOrUnder(path, SHM_DIR) : places.ram.tmpfs.includes(mount)
}

/** Whether a search from `root` leaves out what is at `path`, or a folder from its root down to it. */
function isPruned(path: string, root: string): boolean {
  for (let folder = path; ; folder = posix.dirname(folder)) {
    if (PRUNED_TREES.some(tree => fits(tree, folder))) return true
    if (folder === root) return false
  }
}

/** Whether `path` is a database of the app when it is a SQLite file, though no setting names it. */
export function isSearched(path: string, places: ContainerPlaces): boolean {
  const reaches = (root: string): boolean =>
    isAtOrUnder(path, root) &&
    mountHolding(path, places) === mountHolding(root, places) &&
    !isPruned(path, root)
  return !isLabUniverseScratchFile(path) && sqliteRootsOf(places).some(reaches)
}
