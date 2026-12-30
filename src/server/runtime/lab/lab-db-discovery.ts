/**
 * Lab SQLite discovery primitives (`layer: runtime`, `lab-db-plant-startup.ts` sibling), engine- and app-neutral:
 *   - `discoverSqliteFiles`: SQLite files inside a container's writable mounts, tmpfs and working directory, listed by ONE
 *     structurally bounded `find` exec (`-xdev`: each root's own filesystem only, never `/`), pruning installed
 *     package-manager dependency trees (third-party package files, never the app's runtime data), VCS metadata and
 *     the kernel / OS image directories. A file is a candidate by its SQLite extension or, extension or not, by its
 *     physical 16-byte SQLite 3 header read in the same `find` by batched POSIX `head` (`-exec head -c 16 -v {} +`),
 *     or, when that listing fails and its retry below fails too (a minimal `head`), by one `od` per file. When a `find`
 *     fails (a directory the container's own user cannot search: `EACCES`), it re-runs once pruning exactly the
 *     directories that user has no search permission on (POSIX `id` + `find -user/-group/-perm`), and each pruned
 *     directory is OS-attested unsearchable by its own failing `ls -d <dir>/.` before it is excluded: no process of
 *     that user can open any file below it. Any other gap (non-numeric ids, the root user, a directory the model
 *     prunes but the OS still lets that user search) keeps the discovery `failed` (fail closed);
 *   - `sqliteCandidateFiles`: drops a candidate the container's own POSIX `test` attests exists and is no regular file
 *     (a directory, socket, FIFO or device an env value names), and one whose first 16 bytes are readable and are not the SQLite 3 file header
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
  SQLITE_HELPER_PROBE_USER,
  type SqliteClient,
  sqliteClientProbeArgv,
  type SqliteClientRung,
} from './db-plant-sqlite-client.ts'
import {
  type ContainerMount,
  type ContainerPlaces,
  type ContainerRamMounts,
  PRUNED_TREES,
  SQLITE_FILE_EXTENSIONS,
  sqliteRootsOf,
} from './lab-sqlite-places.ts'
import { isLabUniverseScratchFile } from './lab-universe-scratch-file.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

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

/** `inspect` `.HostConfig.Tmpfs` (null / absent: none) and `.HostConfig.IpcMode`. Throws on any other `Tmpfs` shape. */
export function parseRamMounts(tmpfs: unknown, ipcMode: unknown): ContainerRamMounts {
  const shm = ipcMode === 'none' ? 'absent' : 'mounted'
  if (tmpfs === null || tmpfs === undefined) return { tmpfs: [], shm }
  if (typeof tmpfs !== 'object' || Array.isArray(tmpfs))
    throw new Error('container engine: .HostConfig.Tmpfs is not an object')
  return { tmpfs: Object.keys(tmpfs), shm }
}

/**
 * `find` tail batching every regular file of >= 16 bytes into a handful of `head -c 16 -v` runs: each file's
 * `==> <path> <==` header line followed by its first 16 bytes (`headerListedFiles`).
 */
const HEAD_HEADER_DUMP: readonly string[] = [
  ...['-type', 'f', '-size', '+15c'],
  ...['-exec', 'head', '-c', '16', '-v', '{}', '+'],
]
/** Minimal-container tail (a `head` without `-c` / `-v`): one `od` hex dump of the first 16 bytes per file path. */
const OD_HEADER_DUMP: readonly string[] = [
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
 * SQLite files under the folders the container keeps state in (`sqliteRootsOf`), listed by ONE
 * `exec <ctr> find <roots> -xdev ( <pruned trees> ) -prune -o -type f ( -name *.db -o ... ) -print -o <header dump>`
 * (no shell, roots are absolute normalized paths): every SQLite-extension file, plus every other regular file whose
 * first 16 bytes are the SQLite 3 header (`headerListedFiles`).
 */
export async function discoverSqliteFiles(
  meta: ContainerPlaces & { readonly id: string },
  exec: DbPlantExecutor,
  signal: AbortSignal,
): Promise<SqliteDiscovery> {
  const sortedRoots = sqliteRootsOf(meta)
  if (sortedRoots.length === 0) return { kind: 'no_roots' }
  const names = SQLITE_FILE_EXTENSIONS.flatMap((ext, i) => [
    ...(i === 0 ? [] : ['-o']),
    '-name',
    `*.${ext}`,
  ])
  const pruned = PRUNED_TREES.flatMap(({ test, pattern }, i) => [
    ...(i === 0 ? [] : ['-o']),
    test,
    pattern,
  ])
  const find = (unsearchable: readonly string[], tail: readonly string[]): string[] => [
    'exec',
    meta.id,
    'find',
    ...sortedRoots,
    '-xdev',
    '(',
    ...pruned,
    ')',
    '-prune',
    '-o',
    ...(unsearchable.length === 0 ? [] : ['-type', 'd', '(', ...unsearchable, ')', '-prune', '-o']),
    ...tail,
  ]
  const parse = (out: string): string[] => headerListedFiles(out, sortedRoots)
  const discoverWithTail = async (dump: readonly string[]): Promise<SqliteDiscovery> => {
    const listFiles = ['-type', 'f', '(', ...names, ')', '-print', '-o', ...dump]
    let first: string
    try {
      first = await runAdmitted(exec, find([], listFiles), signal)
    } catch (err) {
      signal.throwIfAborted()
      return unsearchablePruned(meta.id, errText(err), find, listFiles, parse, exec, signal)
    }
    return { kind: 'files', files: parse(first), unsearchable: [] }
  }
  const batched = await discoverWithTail(HEAD_HEADER_DUMP)
  if (batched.kind !== 'failed') return batched
  // A `head` without `-c` / `-v` (minimal container userland): the same listing with one POSIX `od` per file. When
  // that fails too, the failure keeps both diagnostics verbatim (fail closed).
  const legacy = await discoverWithTail(OD_HEADER_DUMP)
  return legacy.kind === 'failed'
    ? { kind: 'failed', detail: `${batched.detail}; od header fallback: ${legacy.detail}` }
    : legacy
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

/** A path as `find` prints it: absolute, normalized, one line. */
const isListedPath = (path: string): boolean =>
  path.startsWith('/') && !path.includes('\n') && path === posix.normalize(path)

const HEAD_OPEN = '==> '
const HEAD_CLOSE = ' <==\n'
/** The exact 16-byte SQLite 3 header (`SQLite format 3` + NUL): ASCII, so it decodes to exactly 16 characters. */
const SQLITE_MAGIC = 'SQLite format 3\0'

/** The `==> <path> <==` header lines of `head -v` output: each header's start, its end and the file path it names. */
function headSections(out: string): { open: number; end: number; path: string }[] {
  const sections: { open: number; end: number; path: string }[] = []
  let from = 0
  for (let close = out.indexOf(HEAD_CLOSE); close !== -1; close = out.indexOf(HEAD_CLOSE, from)) {
    // The latest opener before the closer: a path never holds a newline, so the header is one line.
    const open = out.lastIndexOf(HEAD_OPEN, close - HEAD_OPEN.length)
    const path = open >= from ? out.slice(open + HEAD_OPEN.length, close) : ''
    if (path.length > 0 && isListedPath(path)) {
      sections.push({ open, end: close + HEAD_CLOSE.length, path })
      from = close + HEAD_CLOSE.length
    } else from = close + 1
  }
  return sections
}

/**
 * The `find -print` text after a non-SQLite `head` body. Within one `head` run the body is <= 16 bytes followed by
 * the newline before the next header; only the last body of a `head` run can be directly followed (no newline) by a
 * `-print` path line of a SQLite-extension file under a discovery root. That glued line starts at the latest such
 * position within the 16-byte window; a body too short to hold one (<= 16 characters plus a separator) is all file
 * bytes, so text inside a file never lists a path.
 */
function afterForeignBody(body: string, roots: readonly string[]): string {
  const window = SQLITE_MAGIC.length
  if (body.length <= window || (body.length === window + 1 && body.endsWith('\n'))) return ''
  const underRoot = (path: string): boolean =>
    roots.some(r => path === r || path.startsWith(`${r}/`))
  for (let i = Math.min(window, body.length - 1); i >= 0; i--) {
    if (body[i] !== '/') continue
    const nl = body.indexOf('\n', i)
    const line = body.slice(i, nl === -1 ? body.length : nl)
    if (hasSqliteExtension(line) && isListedPath(line) && underRoot(line)) return body.slice(i)
  }
  const nl = body.indexOf('\n', window)
  return nl === -1 ? '' : body.slice(nl + 1)
}

/**
 * The files of a `discoverSqliteFiles` listing (sorted, distinct). `find -print` path lines (absolute) are followed
 * by their `od` hex-dump line(s) under the `od` tail; under the `head` tail each `==> <path> <==` header is followed
 * by that file's first 16 bytes. A SQLite-extension path line is kept as listed (its header is checked by
 * `sqliteCandidateFiles`); any other file only when its dumped header is exactly the SQLite 3 header (an `od` / `head`
 * failure dumps nothing: the file is not shown to be SQLite). A header-like text inside a file's 16 bytes can never
 * be followed by the 16-byte SQLite header, so file contents never add a file. Kovo's own `S_0`
 * copies (`isLabUniverseScratchFile`; an interrupted run orphans them) are never the app's database.
 */
function headerListedFiles(out: string, roots: readonly string[]): string[] {
  const kept: string[] = []
  const sections = headSections(out)
  listedLines(out.slice(0, sections[0]?.open ?? out.length), kept)
  sections.forEach((section, k) => {
    const body = out.slice(section.end, sections[k + 1]?.open ?? out.length)
    if (body.startsWith(SQLITE_MAGIC)) {
      kept.push(section.path)
      listedLines(body.slice(SQLITE_MAGIC.length), kept)
    } else listedLines(afterForeignBody(body, roots), kept)
  })
  return pathsOf(kept.join('\n')).filter(file => !isLabUniverseScratchFile(file))
}

/** `find -print` path lines, each optionally followed by its `od` hex-dump line(s), appended to `kept`. */
function listedLines(text: string, kept: string[]): void {
  let path: string | null = null
  let dump = ''
  const flush = (): void => {
    if (path !== null && (hasSqliteExtension(path) || sqliteHeaderOf(dump) === 'sqlite'))
      kept.push(path)
  }
  for (const line of text.split('\n')) {
    if (line.startsWith('/')) {
      flush()
      path = line
      dump = ''
    } else dump += `${line}\n`
  }
  flush()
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
  parse: (out: string) => string[],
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
    const files = parse(await runAdmitted(exec, find(unsearchable, listFiles), signal))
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
 * Whether `file` exists in the container and is not a regular file (symlinks followed): both `test ! -f` and `test -e`
 * must exit 0. Only successes count, so a missing `test` binary, a failed exec, a missing path and a dangling symlink
 * all read as "not shown" and keep the candidate.
 */
async function attestedNonRegular(
  container: string,
  file: string,
  exec: DbPlantExecutor,
  signal: AbortSignal,
): Promise<boolean> {
  try {
    await runAdmitted(exec, ['exec', container, 'test', '!', '-f', file], signal)
    await runAdmitted(exec, ['exec', container, 'test', '-e', file], signal)
    return true
  } catch {
    signal.throwIfAborted()
    return false
  }
}

/** The `EISDIR` text of an `od` that was given a directory, looked for outside the path the error quotes. */
const isDirectoryError = (err: unknown, file: string): boolean =>
  errText(err).replaceAll(file, '').includes('Is a directory')

/**
 * The SQLite candidates of `container` worth introspecting: every file except one attested to be no regular file
 * (checked first: `od` would block on a FIFO) and one whose header was read and is not the SQLite 3 header
 * (neither can hold a SQLite table, so it is never a database to verify). One POSIX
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
    if (await attestedNonRegular(container, file, exec, signal)) continue
    const argv = ['exec', container, 'od', '-A', 'n', '-t', 'x1', '-N', '16', file]
    assertSandboxRuleArgv(argv, 'lab')
    let header: SqliteHeader
    try {
      header = sqliteHeaderOf(await exec.run(argv, signal))
    } catch (err) {
      signal.throwIfAborted()
      // A container without `test` still names a directory through `od` itself.
      header = isDirectoryError(err, file) ? 'foreign' : 'unreadable'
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
 * the file's numeric owner, which becomes the helper's run-as identity; a helper probe that fails as `nobody` is tried
 * once more as the container's own user (`helperAsContainerUser`).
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
      const detail = errText(err)
      const retried: HelperRetry =
        rung === 'helper_container'
          ? await helperAsContainerUser(conn, detail, exec, signal)
          : { kind: 'absent', detail }
      if (retried.kind === 'absent') {
        probes.push({ rung, code: 'absent', detail: retried.detail })
        continue
      }
      probes.push({ rung, code: 'available' })
      return { kind: 'client', client: retried.client, probes }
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

type HelperRetry =
  | { readonly kind: 'client'; readonly client: SqliteClient }
  | { readonly kind: 'absent'; readonly detail: string }

/**
 * The failed helper probe's one retry, as the container's configured user (`Config.User`): a data directory only its
 * owner may search (`0700`) refuses `nobody` but not the app's own user. The helper then runs as the file's owner,
 * unless that is another uid, which could not search the directory the retry just did. A user that is not a numeric
 * `uid:gid`, or is root, keeps the original failure (`detail`).
 */
async function helperAsContainerUser(
  conn: Extract<DbConnection, { engine: 'sqlite' }>,
  detail: string,
  exec: DbPlantExecutor,
  signal: AbortSignal,
): Promise<HelperRetry> {
  try {
    const inspect = ['inspect', '--type', 'container', '--format', '{{.Config.User}}']
    const containerUser = helperUserOf(
      await runAdmitted(exec, [...inspect, conn.container], signal),
    )
    if (containerUser === null || containerUser === SQLITE_HELPER_PROBE_USER)
      return { kind: 'absent', detail }
    const probe = sqliteClientProbeArgv(conn, 'helper_container', containerUser)
    const out = await runAdmitted(exec, probe, signal)
    const owner = helperUserOf(out)
    if (owner === null) throw new Error(`probe printed no numeric owner (${out.trim()})`)
    const sameUid = owner.split(':')[0] === containerUser.split(':')[0]
    const user = sameUid && owner !== SQLITE_HELPER_PROBE_USER ? owner : containerUser
    return { kind: 'client', client: { kind: 'helper_container', user } }
  } catch (err) {
    signal.throwIfAborted()
    return { kind: 'absent', detail: `${detail}; container-user retry: ${errText(err)}` }
  }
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
