/**
 * Lab SQLite discovery primitives (`layer: runtime`, `lab-db-plant-startup.ts` sibling), engine- and app-neutral:
 *   - `discoverSqliteFiles`: SQLite files inside a container's writable mounts and working directory, listed by ONE
 *     structurally bounded `find` exec (`-xdev`: each root's own filesystem only, never `/`), pruning installed
 *     package-manager dependency trees (third-party package files, never the app's runtime data), VCS metadata and
 *     the kernel / OS image directories. A file is a candidate by its SQLite extension or, extension or not, by its
 *     physical 16-byte SQLite 3 header read by POSIX `od` in the same `find` (`-exec od ... {} ;`). When that `find`
 *     fails (a directory the container's own user cannot search: `EACCES`), it re-runs once pruning exactly the
 *     directories that user has no search permission on (POSIX `id` + `find -user/-group/-perm`), and each pruned
 *     directory is OS-attested unsearchable by its own failing `ls -d <dir>/.` before it is excluded: no process of
 *     that user can open any file below it. Any other gap (non-numeric ids, the root user, a directory the model
 *     prunes but the OS still lets that user search) keeps the discovery `failed` (fail closed);
 *   - `sqliteCandidateFiles`: drops a candidate whose first 16 bytes are readable and are not the SQLite 3 file header
 *     (`SQLite format 3\0`), read by POSIX `od` in the app container; an unreadable header keeps the file (fail closed);
 *   - `resolveSqlitePaths`: env-named SQLite paths, where a path with an unexpanded config placeholder segment
 *     (`%name%`, `${NAME}`, `$NAME`) is resolved to the discovered files ending with its literal tail;
 *   - `resolveSqliteClient`: the first SQLite client rung (`db-plant-sqlite-client.ts`) whose own no-op probe exits 0
 *     for one file, with a typed per-rung reason code (`available` / `absent`) for every rung it tried.
 */
import { posix } from 'node:path'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import {
  helperUserOf,
  SQLITE_CLIENT_RUNGS,
  type SqliteClient,
  sqliteClientProbeArgv,
  type SqliteClientRung,
} from './db-plant-sqlite-client.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/** One container mount (`inspect .Mounts`): its in-container destination and whether the container may write it. */
export interface ContainerMount {
  readonly destination: string
  readonly writable: boolean
}

/** `inspect {{json .Mounts}}` (null / absent: the engine rendered no mounts). Throws on any other shape. */
export function parseMounts(raw: unknown): ContainerMount[] {
  if (raw === null || raw === undefined) return []
  if (!Array.isArray(raw)) throw new Error('container engine: .Mounts is not an array')
  return raw.map(m => {
    const mount = m as { Destination?: unknown; RW?: unknown } | null
    if (typeof mount?.Destination !== 'string' || typeof mount.RW !== 'boolean')
      throw new Error('container engine: a .Mounts entry has no Destination / RW')
    return { destination: mount.Destination, writable: mount.RW }
  })
}

/** File extensions a SQLite database file carries (`sqlite` / `sqlite3` engine tokens, plus the common `db`). */
export const SQLITE_FILE_EXTENSIONS: readonly string[] = ['db', 'sqlite', 'sqlite3']

/**
 * Directory names under which package managers install third-party packages (npm `node_modules`, Python
 * `site-packages` / `dist-packages`, Bundler `vendor/bundle`): files there ship with a dependency, never runtime data.
 */
const DEPENDENCY_TREE_NAMES: readonly string[] = [
  'node_modules',
  'site-packages',
  'dist-packages',
  '.git',
]
/**
 * Pruned paths: Bundler's dependency tree, plus the virtual kernel filesystems and the OS image directories, matched
 * exactly (a root below one, e.g. a workdir `/usr/src/app`, is still walked; only the directory itself is pruned).
 */
const DEPENDENCY_TREE_PATHS: readonly string[] = [
  '*/vendor/bundle',
  '/proc',
  '/sys',
  '/dev',
  '/usr',
  '/lib',
]

/** `find` tail printing every regular file of >= 16 bytes, each followed by `od`'s hex dump of its first 16 bytes. */
const HEADER_DUMP: readonly string[] = [
  ...['-type', 'f', '-size', '+15c', '-print'],
  ...['-exec', 'od', '-A', 'n', '-t', 'x1', '-N', '16', '{}', ';'],
]

export type SqliteDiscovery =
  | {
      readonly kind: 'files'
      readonly files: readonly string[]
      /** Directories OS-attested unsearchable by the container's own user, pruned from the listing (sorted). */
      readonly unsearchable: readonly string[]
    }
  | { readonly kind: 'no_roots' }
  | { readonly kind: 'failed'; readonly detail: string }

/**
 * SQLite files under the container's writable mounts and its working directory (unless `/`), listed by ONE
 * `exec <ctr> find <roots> -xdev ( <pruned trees> ) -prune -o -type f ( -name *.db -o ... ) -print -o <header dump>`
 * (no shell, roots are absolute normalized paths): every SQLite-extension file, plus every other regular file whose
 * first 16 bytes are the SQLite 3 header (`headerListedFiles`).
 */
export async function discoverSqliteFiles(
  meta: {
    readonly id: string
    readonly workdir: string
    readonly mounts: readonly ContainerMount[]
  },
  exec: DbPlantExecutor,
  signal: AbortSignal,
): Promise<SqliteDiscovery> {
  const roots = new Set<string>()
  for (const m of meta.mounts)
    if (m.writable && m.destination.startsWith('/')) roots.add(posix.normalize(m.destination))
  if (meta.workdir !== '/') roots.add(posix.normalize(meta.workdir))
  roots.delete('/')
  if (roots.size === 0) return { kind: 'no_roots' }
  const names = SQLITE_FILE_EXTENSIONS.flatMap((ext, i) => [
    ...(i === 0 ? [] : ['-o']),
    '-name',
    `*.${ext}`,
  ])
  const pruned = [
    ...DEPENDENCY_TREE_NAMES.map(name => ['-name', name]),
    ...DEPENDENCY_TREE_PATHS.map(path => ['-path', path]),
  ].flatMap((test, i) => [...(i === 0 ? [] : ['-o']), ...test])
  const find = (unsearchable: readonly string[], tail: readonly string[]): string[] => [
    'exec',
    meta.id,
    'find',
    ...[...roots].sort(),
    '-xdev',
    '(',
    ...pruned,
    ')',
    '-prune',
    '-o',
    ...(unsearchable.length === 0 ? [] : ['-type', 'd', '(', ...unsearchable, ')', '-prune', '-o']),
    ...tail,
  ]
  const listFiles = ['-type', 'f', '(', ...names, ')', '-print', '-o', ...HEADER_DUMP]
  let first: string
  try {
    first = await runAdmitted(exec, find([], listFiles), signal)
  } catch (err) {
    signal.throwIfAborted()
    return unsearchablePruned(meta.id, errText(err), find, listFiles, exec, signal)
  }
  return { kind: 'files', files: headerListedFiles(first), unsearchable: [] }
}

const runAdmitted = (
  exec: DbPlantExecutor,
  argv: string[],
  signal: AbortSignal,
): Promise<string> => {
  assertSandboxRuleArgv(argv, 'lab')
  return exec.run(argv, signal)
}

/** Distinct normalized absolute paths of a `find -print` listing (sorted). */
const pathsOf = (out: string): string[] =>
  [...new Set(out.split('\n').filter(f => f.startsWith('/') && f === posix.normalize(f)))].sort()

const hasSqliteExtension = (file: string): boolean =>
  SQLITE_FILE_EXTENSIONS.includes(posix.extname(file).slice(1).toLowerCase())

/**
 * The files of a `discoverSqliteFiles` listing (sorted, distinct): a path line (absolute) is followed by its `od`
 * hex-dump line(s) when it went through the header dump. A SQLite-extension path is kept as listed (its header is
 * checked by `sqliteCandidateFiles`); any other path only when its dumped header is the SQLite 3 header (an `od`
 * failure dumps nothing: the file is not shown to be SQLite).
 */
function headerListedFiles(out: string): string[] {
  const kept: string[] = []
  let path: string | null = null
  let dump = ''
  const flush = (): void => {
    if (path !== null && (hasSqliteExtension(path) || sqliteHeaderOf(dump) === 'sqlite'))
      kept.push(path)
  }
  for (const line of out.split('\n')) {
    if (line.startsWith('/')) {
      flush()
      path = line
      dump = ''
    } else dump += `${line}\n`
  }
  flush()
  return pathsOf(kept.join('\n'))
}

/** A decimal id as `id` prints it (`id -u` / `id -G`), else null. */
const numericId = (token: string): string | null =>
  token.length > 0 && [...token].every(ch => ch >= '0' && ch <= '9') ? token : null

/**
 * The `find` expression of a directory the user `uid` (groups `gids`) has no search (`x`) permission on, by POSIX
 * permission classes: the owner class for its own files, the group class for a file of one of its groups, else other.
 */
function unsearchableBy(uid: string, gids: readonly string[]): string[] {
  const inGroup = ['(', ...gids.flatMap((g, i) => [...(i === 0 ? [] : ['-o']), '-group', g]), ')']
  return [
    ...['(', '-user', uid, '!', '-perm', '-100', ')'],
    ...['-o', '(', '!', '-user', uid, ...inGroup, '!', '-perm', '-010', ')'],
    ...['-o', '(', '!', '-user', uid, '!', ...inGroup, '!', '-perm', '-001', ')'],
  ]
}

/**
 * The failed listing's one retry (module doc): the container user's ids, a listing pruning every directory that user
 * cannot search, and the pruned directories themselves, each attested unsearchable by its own failing `ls -d <dir>/.`.
 * Any step that does not hold returns the original failure.
 */
async function unsearchablePruned(
  container: string,
  detail: string,
  find: (unsearchable: readonly string[], tail: readonly string[]) => string[],
  listFiles: readonly string[],
  exec: DbPlantExecutor,
  signal: AbortSignal,
): Promise<SqliteDiscovery> {
  const failed: SqliteDiscovery = { kind: 'failed', detail }
  try {
    const uid = numericId((await runAdmitted(exec, ['exec', container, 'id', '-u'], signal)).trim())
    const groups = (await runAdmitted(exec, ['exec', container, 'id', '-G'], signal))
      .trim()
      .split(' ')
    const gids = groups.map(numericId).filter((g): g is string => g !== null)
    // The root user searches every directory: its failure is no permission gap.
    if (uid === null || uid === '0' || gids.length === 0 || gids.length !== groups.length)
      return failed
    const unsearchable = unsearchableBy(uid, gids)
    const files = headerListedFiles(await runAdmitted(exec, find(unsearchable, listFiles), signal))
    const listDirs = ['-type', 'd', '(', ...unsearchable, ')', '-prune', '-print']
    const dirs = pathsOf(await runAdmitted(exec, find([], listDirs), signal))
    const searchable = (dir: string): Promise<boolean> =>
      runAdmitted(exec, ['exec', container, 'ls', '-d', '--', `${dir}/.`], signal).then(
        () => true,
        () => (signal.throwIfAborted(), false),
      )
    // Positive control: `ls` itself runs (the root directory is searchable by every user), so a failing `ls` below
    // is the OS refusing the search, never a missing tool.
    if (!(await searchable(''))) return failed
    for (const dir of dirs) if (await searchable(dir)) return failed
    return { kind: 'files', files, unsearchable: dirs }
  } catch (err) {
    signal.throwIfAborted()
    return { kind: 'failed', detail: `${detail}; unsearchable-directory retry: ${errText(err)}` }
  }
}

/** The 16-byte header every SQLite 3 database file starts with (`SQLite format 3` + NUL), as lowercase hex bytes. */
const SQLITE_HEADER_HEX = [...Buffer.from('SQLite format 3\0', 'latin1')].map(b =>
  b.toString(16).padStart(2, '0'),
)

/**
 * What a file's first 16 bytes say: the SQLite 3 header, an empty file (SQLite opens it as an empty database),
 * readable bytes of another format, or no readable header (`od` absent, file missing / unreadable).
 */
export type SqliteHeader = 'sqlite' | 'empty' | 'foreign' | 'unreadable'

/** Classifies `od -A n -t x1 -N 16` output (whitespace-separated hex bytes) against the SQLite 3 header. */
export function sqliteHeaderOf(odOut: string): SqliteHeader {
  const bytes = odOut
    .replaceAll('\n', ' ')
    .split(' ')
    .filter(t => t.length > 0)
    .map(t => t.toLowerCase())
  if (bytes.length === 0) return 'empty'
  if (!bytes.every(b => b.length === 2 && [...b].every(c => '0123456789abcdef'.includes(c))))
    return 'unreadable'
  return bytes.length === SQLITE_HEADER_HEX.length &&
    bytes.every((b, i) => b === SQLITE_HEADER_HEX[i])
    ? 'sqlite'
    : 'foreign'
}

/**
 * The SQLite candidates of `container` worth introspecting: every file except one whose header was read and is not
 * the SQLite 3 header (it cannot hold a SQLite table, so it is never a database to verify). One POSIX
 * `exec <ctr> od -A n -t x1 -N 16 <file>` per file (no SQLite client needed); a file whose header cannot be read stays
 * a candidate, so a genuine database that fails introspection still lands in `unreachable` (fail closed).
 */
export async function sqliteCandidateFiles(
  container: string,
  files: readonly string[],
  exec: DbPlantExecutor,
  signal: AbortSignal,
): Promise<string[]> {
  const kept: string[] = []
  for (const file of files) {
    const argv = ['exec', container, 'od', '-A', 'n', '-t', 'x1', '-N', '16', file]
    assertSandboxRuleArgv(argv, 'lab')
    let header: SqliteHeader
    try {
      header = sqliteHeaderOf(await exec.run(argv, signal))
    } catch {
      signal.throwIfAborted()
      header = 'unreadable'
    }
    if (header !== 'foreign') kept.push(file)
  }
  return kept
}

/** A path segment an app config expands at runtime (`%name%`, `${NAME}`, `$NAME`): not a literal directory. */
const isPlaceholderSegment = (segment: string): boolean =>
  (segment.length > 2 && segment.startsWith('%') && segment.endsWith('%')) ||
  segment.startsWith('$')

/**
 * The SQLite files to introspect: every literal env-named path, every discovered file, and each placeholder path
 * resolved to the discovered files ending with its literal tail (the segments after its last placeholder). A
 * placeholder path no discovered file resolves is reported, never opened as a literal path.
 */
export function resolveSqlitePaths(
  named: readonly string[],
  discovered: readonly string[],
): { files: string[]; unresolved: string[] } {
  const files = new Set<string>(discovered)
  const unresolved: string[] = []
  for (const path of named) {
    const segments = path.split('/')
    const last = segments.findLastIndex(isPlaceholderSegment)
    if (last === -1) {
      files.add(path)
      continue
    }
    const tail = `/${segments.slice(last + 1).join('/')}`
    const hits = tail === '/' ? [] : discovered.filter(f => f.endsWith(tail))
    if (hits.length === 0) unresolved.push(path)
    for (const hit of hits) files.add(hit)
  }
  return { files: [...files].sort(), unresolved }
}

/** One ladder rung's probe verdict: the client loaded, or the probe exec failed (its error text, verbatim). */
export type SqliteClientProbe =
  | { readonly rung: SqliteClientRung; readonly code: 'available' }
  | { readonly rung: SqliteClientRung; readonly code: 'absent'; readonly detail: string }

/** The ladder's verdict for one SQLite file: the first available client, or `no_sqlite_client` after every rung. */
export type SqliteClientResolution =
  | {
      readonly kind: 'client'
      readonly client: SqliteClient
      readonly probes: readonly SqliteClientProbe[]
    }
  | { readonly kind: 'no_sqlite_client'; readonly probes: readonly SqliteClientProbe[] }

/**
 * Probes the ladder in order for `conn` and stops at the first rung whose probe exits 0: a client is admitted only
 * on its own successful run (no error-text classification). The helper rung is admitted only when its probe names
 * the file's numeric owner, which becomes the helper's run-as identity.
 */
export async function resolveSqliteClient(
  conn: Extract<DbConnection, { engine: 'sqlite' }>,
  exec: DbPlantExecutor,
  signal: AbortSignal,
): Promise<SqliteClientResolution> {
  const probes: SqliteClientProbe[] = []
  for (const rung of SQLITE_CLIENT_RUNGS) {
    const argv = sqliteClientProbeArgv(conn, rung)
    assertSandboxRuleArgv(argv, 'lab')
    let out: string
    try {
      out = await exec.run(argv, signal)
    } catch (err) {
      signal.throwIfAborted()
      probes.push({ rung, code: 'absent', detail: errText(err) })
      continue
    }
    const client = clientOf(rung, out)
    if (client === null) {
      probes.push({
        rung,
        code: 'absent',
        detail: `probe printed no numeric owner (${out.trim()})`,
      })
      continue
    }
    probes.push({ rung, code: 'available' })
    return { kind: 'client', client, probes }
  }
  return { kind: 'no_sqlite_client', probes }
}

function clientOf(rung: SqliteClientRung, probeOut: string): SqliteClient | null {
  if (rung !== 'helper_container') return { kind: rung }
  const user = helperUserOf(probeOut)
  return user === null ? null : { kind: rung, user }
}

/** One-line diagnostic of a resolution: its code, then every probed rung's code (and an absent rung's error). */
export function describeSqliteClientResolution(resolution: SqliteClientResolution): string {
  const head =
    resolution.kind === 'client' ? `client ${resolution.client.kind}` : 'no_sqlite_client'
  const probes = resolution.probes.map(p =>
    p.code === 'available' ? `${p.rung}: available` : `${p.rung}: absent (${p.detail})`,
  )
  return `${head} [${probes.join('; ')}]`
}
