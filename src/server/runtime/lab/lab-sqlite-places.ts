/**
 * Which SQLite files of a container are databases of its app (`layer: runtime`): the one rule of the live labs
 * (`lab-db-discovery.ts`) and of the lab copy gate (`lab-copy-gate/sqlite-files.ts`). Both read archives of the container. A leaf
 * module: the gate runs with nothing installed beside it.
 *
 *   - a file the container's settings name, wherever it is;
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
const SQLITE_FILE_EXTENSIONS: readonly string[] = ['db', 'sqlite', 'sqlite3']

/** A folder no search goes into: one of this name, or one whose whole path fits (a `*` in front stands for any path). */
interface PrunedTree {
  readonly test: 'name' | 'path'
  readonly pattern: string
}
const named = (pattern: string): PrunedTree => ({ test: 'name', pattern })
const at = (pattern: string): PrunedTree => ({ test: 'path', pattern })
/**
 * Where package managers install third-party packages (npm, Python, Bundler) and version control keeps its own: files there ship
 * with a dependency, never runtime data. Then the virtual kernel filesystems and the OS image directories, matched exactly (a
 * root below one, e.g. a workdir `/usr/src/app`, is still searched; only the directory itself is pruned).
 */
const PRUNED_TREES: readonly PrunedTree[] = [
  ...[named('node_modules'), named('site-packages'), named('dist-packages'), named('.git')],
  at('*/vendor/bundle'),
  ...[at('/proc'), at('/sys'), at('/dev'), at('/usr'), at('/lib')],
]
const fits = ({ test, pattern }: PrunedTree, path: string): boolean => {
  if (test === 'name') return posix.basename(path) === pattern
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

/** Whether a plain file name holds `char`. Any other one ends a scheme or an option, or belongs to a placeholder. */
const isPlain = (char: string): boolean =>
  char > '\u007f' ||
  '._-+~'.includes(char) ||
  char.toLowerCase() !== char.toUpperCase() ||
  isDigit(char)
const isDigit = (char: string): boolean => char >= '0' && char <= '9'

/** Whether the last part of a setting is the file name `base`, whatever scheme is before it or placeholder in it. */
function namesFile(last: string, base: string): boolean {
  if (last === base) return true
  const isSign = (at: number): boolean => !isPlain(last.charAt(at))
  if (last.endsWith(base) && isSign(last.length - base.length - 1)) return true
  let first = 0
  while (first < last.length && !isSign(first)) first += 1
  if (first === last.length) return false
  let end = last.length
  while (!isSign(end - 1)) end -= 1
  // `$NAME` has no sign at its end: it goes on for as long as a name can.
  if (last[end - 1] === '$')
    while (end < last.length && !'.-+~'.includes(last.charAt(end))) end += 1
  const [start, rest] = [last.slice(0, first), last.slice(end)]
  const isLongEnough = base.length >= start.length + rest.length
  return rest !== '' && isLongEnough && base.startsWith(start) && base.endsWith(rest)
}

/** How many path parts a setting and `file` have in common at their ends; 0 when it does not name this file. */
export function literalEndOf(setting: string, file: string): number {
  // @syntactic-regex: rfc RFC 3986 — where the query or the fragment of a URL starts
  const [path = ''] = setting.trim().split(/[?#]/)
  const scheme = path.indexOf(':')
  const isScheme = scheme > 0 && [...path.slice(0, scheme)].every(isPlain)
  const parted = path
    .slice(isScheme ? scheme + 1 : 0)
    .split('/')
    .reverse()
  const parts = file.split('/').reverse()
  if (!namesFile(parted[0] ?? '', parts[0] ?? '')) return 0
  const differs = parts.findIndex((part, at) => at > 0 && part !== parted[at])
  return differs < 0 ? parts.length : differs
}

/**
 * The databases among the SQLite files found in a container: the one there is, or of several those that its env names, each
 * setting the ones with the longest end in common with it. All of them when no setting names any. A single word names no file.
 */
export function chosenSqlite(
  files: readonly string[],
  env: ReadonlyMap<string, string>,
): readonly string[] {
  if (files.length < 2) return files
  const chosen = new Set<string>()
  for (const value of env.values()) {
    if (![...'/:.'].some(sign => value.includes(sign))) continue
    const ends = files.map(file => literalEndOf(value, file))
    const longest = Math.max(...ends)
    if (longest > 0)
      for (const [at, file] of files.entries()) if (ends[at] === longest) chosen.add(file)
  }
  return chosen.size === 0 ? files : files.filter(file => chosen.has(file))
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
