/**
 * Lab SQLite discovery primitives (`layer: runtime`, `lab-db-plant-startup.ts` sibling), engine- and app-neutral:
 *   - `findSqlite`: the SQLite files of a container, known by the 16 bytes each one starts with. Those are read by the
 *     container's own `find` and `head`, or, when its image ships none (`SqliteSearch`), from outside, in the archives the engine
 *     hands out (`lab-sqlite-archive.ts`). One rule says which file is data of the app (`lab-sqlite-places.ts`). Only what is
 *     on the disk is a fact: a setting is a place to look, and one that fits no file is a note, never a database;
 *   - `resolveSqliteClient`: the first SQLite client rung (`db-plant-sqlite-client.ts`) whose own no-op probe exits 0
 *     for one file, with a typed per-rung reason code (`available` / `absent`) for every rung it tried.
 */
import { posix } from 'node:path'
import { assertNever } from '../../../shared/run-status.ts'
import { belowTop, SQLITE_MAGIC } from '../lab-copy-gate/tar-files.ts'
import { EngineArgvExitError } from './container-engine-runner.ts'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import {
  helperUserOf,
  SQLITE_CLIENT_RUNGS,
  SQLITE_HELPER_PROBE_USER,
  type SqliteClient,
  sqliteClientProbeArgv,
  type SqliteClientRung,
} from './db-plant-sqlite-client.ts'
import { folderOnDisk, namedFile } from './lab-sqlite-archive.ts'
import {
  type ContainerMount,
  type ContainerPlaces,
  type ContainerRamMounts,
  isInMemory,
  isMeantBy,
  isSearched,
  PRUNED_TREES,
  SQLITE_FILE_EXTENSIONS,
  sqliteFilesNamedIn,
  sqliteRootsOf,
} from './lab-sqlite-places.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/** The entries of `inspect {{json .Mounts}}` (null / absent: the engine rendered none). Throws on any other shape. */
function mountEntries(raw: unknown): readonly unknown[] {
  if (raw === null || raw === undefined) return []
  if (!Array.isArray(raw)) throw new Error('container engine: .Mounts is not an array')
  return raw
}

export function parseMounts(raw: unknown): ContainerMount[] {
  return mountEntries(raw).map(m => {
    const mount = m as { Destination?: unknown; RW?: unknown } | null
    if (typeof mount?.Destination !== 'string' || typeof mount.RW !== 'boolean')
      throw new Error('container engine: a .Mounts entry has no Destination / RW')
    return { destination: mount.Destination, writable: mount.RW }
  })
}

/**
 * What a container keeps in memory: `inspect` `.HostConfig.Tmpfs` (null / absent: none), the `.Mounts` entries of type `tmpfs`,
 * and `/dev/shm` by `.HostConfig.IpcMode`. Throws on any other `Tmpfs` shape.
 */
export function parseRamMounts(
  tmpfs: unknown,
  ipcMode: unknown,
  mounts: unknown,
): ContainerRamMounts {
  if (tmpfs !== null && tmpfs !== undefined && (typeof tmpfs !== 'object' || Array.isArray(tmpfs)))
    throw new Error('container engine: .HostConfig.Tmpfs is not an object')
  const isInMemory = (mount: unknown): boolean =>
    (mount as { Type?: unknown } | null)?.Type === 'tmpfs'
  const mounted = parseMounts(mountEntries(mounts).filter(isInMemory))
  const targets = [...Object.keys(tmpfs ?? {}), ...mounted.map(mount => mount.destination)]
  return {
    tmpfs: targets.map(target => posix.resolve('/', target)),
    shm: ipcMode === 'none' ? 'absent' : 'mounted',
  }
}

/** The SQLite databases of a container's app, and what could not be read or did not fit. */
export interface FoundSqlite {
  readonly files: readonly string[]
  /** Reads that failed: a database may be there. */
  readonly unread: readonly string[]
  /** Settings that name a file which is not there, and that no file found fits: the app may still make it. */
  readonly awaited: readonly string[]
  /** For the log only; none of them holds a value of the env. */
  readonly notes: readonly string[]
}

/** The engine's own answer that a container has nothing at a path. */
const isNoSuchFile = (err: unknown): boolean =>
  // @syntactic-regex: wire-grammar OCI engine CLI stderr for an unknown path in a container — Docker / Podman
  !isNotStarted(err) &&
  /could not find the file|no such file or directory|not a directory/i.test(errText(err))

/** Whether the engine could not start the program of an `exec`: there is none of that name (127), or it does not run (126). */
const isNotStarted = (err: unknown): boolean =>
  err instanceof EngineArgvExitError && (err.exitCode === 127 || err.exitCode === 126)

const runAdmitted = async (
  exec: DbPlantExecutor,
  argv: string[],
  signal: AbortSignal,
): Promise<string> => {
  assertSandboxRuleArgv(argv, 'lab')
  return exec.run(argv, signal)
}

/** The end of a `find` that has `head` print the first 16 bytes of files, many at once (`+`) or one by one (`;`). */
const firstBytes = (each: '+' | ';'): string[] => [
  ...['-type', 'f', '-size', '+15c', '-exec', 'head', '-c', '16', '-v', '{}', each],
]
/**
 * The SQLite files of a `head -v` listing: `==> <path> <==`, then what the file starts with. The 16 bytes of a file never hold the
 * end of such a line and a whole SQLite header, so nothing that is in a file adds one.
 */
const sqliteListedIn = (listing: string): string[] =>
  listing
    .split(` <==\n${SQLITE_MAGIC.toString('latin1')}`)
    .slice(0, -1)
    .map(before => before.slice(before.lastIndexOf('==> ') + 4))

/** The absolute paths that a program prints, one a line. */
const linesOf = (output: string): string[] =>
  output.split('\n').filter(line => line.startsWith('/'))

/** What a container's own programs say of its SQLite files. */
type SqliteSearch =
  | {
      readonly kind: 'listed'
      readonly files: readonly string[]
      /** Files with a SQLite extension that the container's own user may not read. */
      readonly unreadable: readonly string[]
      /** Folders that user may not search, as the OS attests: no process of the app opens a file below one. */
      readonly unsearchable: readonly string[]
    }
  | { readonly kind: 'lacks'; readonly program: 'find' | 'head' }
  | { readonly kind: 'failed'; readonly detail: string }

/**
 * Lists the SQLite files below `roots` by one `find` with `-xdev`: each folder's own filesystem only. When that fails, one
 * question tells an image without the programs from a container whose user may not open everything. For the latter it runs
 * again past the folders that user has no search permission on (POSIX `id` and `find -perm`), each attested by its own failing
 * `ls -d <dir>/.`, and at last with one `head` per file, so that one file nobody may read hides no other.
 */
async function searchInside(
  container: string,
  roots: readonly string[],
  exec: DbPlantExecutor,
  signal: AbortSignal,
): Promise<SqliteSearch> {
  const inside = (...argv: string[]): Promise<string> =>
    runAdmitted(exec, ['exec', container, ...argv], signal)
  const anyOf = (tests: readonly (readonly string[])[]): string[] => [
    ...['(', ...tests.flatMap((test, i) => (i === 0 ? test : ['-o', ...test])), ')'],
  ]
  const pruned = anyOf(PRUNED_TREES.map(({ test, pattern }) => [test, pattern]))
  const find = (...rest: string[]): Promise<string> =>
    inside('find', ...roots, '-xdev', ...pruned, '-prune', '-o', ...rest)
  const isSearchable = (dir: string): Promise<boolean> =>
    inside('ls', '-d', '--', `${dir}/.`).then(
      () => true,
      () => (signal.throwIfAborted(), false),
    )

  const errors: string[] = []
  const failed = (err: unknown): void => {
    signal.throwIfAborted()
    errors.push(errText(err))
  }
  try {
    const files = sqliteListedIn(await find(...firstBytes('+')))
    return { kind: 'listed', files, unreadable: [], unsearchable: [] }
  } catch (err) {
    failed(err)
    if (isNotStarted(err)) return { kind: 'lacks', program: 'find' }
  }
  try {
    // `find` ends well here whether or not there is a `head` that prints first bytes.
    const answer = await inside('find', '/dev/null', '-exec', 'head', '-c', '16', '-v', '{}', ';')
    if (!answer.includes('==> /dev/null <==')) return { kind: 'lacks', program: 'head' }
    const denied = await unsearchableBy(inside)
    const past = denied === null ? [] : ['-type', 'd', ...denied, '-prune', '-o']
    for (const each of denied === null ? ([';'] as const) : (['+', ';'] as const)) {
      let files: string[]
      try {
        files = sqliteListedIn(await find(...past, ...firstBytes(each)))
      } catch (err) {
        failed(err)
        continue
      }
      const pathsOf = async (...rest: string[]): Promise<string[]> => linesOf(await find(...rest))
      const unsearchable =
        denied === null ? [] : await pathsOf('-type', 'd', ...denied, '-prune', '-print')
      // `ls` itself has to run (every user may search the root folder) for its failure to be the OS that refuses.
      let isAttested = unsearchable.length === 0 || (await isSearchable(''))
      for (const dir of unsearchable) isAttested &&= !(await isSearchable(dir))
      if (!isAttested) break
      const named = anyOf(SQLITE_FILE_EXTENSIONS.map(extension => ['-name', `*.${extension}`]))
      const isDenied = ['!', '-exec', 'test', '-r', '{}', ';', '-print']
      const unreadable =
        each === '+' ? [] : await pathsOf(...past, '-type', 'f', ...named, ...isDenied)
      return { kind: 'listed', files, unreadable, unsearchable }
    }
  } catch (err) {
    failed(err)
  }
  return { kind: 'failed', detail: errors.join('; ') }
}

/**
 * The `find` test of a folder that the container's user has no search (`x`) permission on, by POSIX permission classes: the owner
 * class for its own, the group class for one of its groups, else other. Null for root, whom no permission stops.
 */
async function unsearchableBy(
  inside: (...argv: string[]) => Promise<string>,
): Promise<string[] | null> {
  const uid = (await inside('id', '-u')).trim()
  const gids = (await inside('id', '-G')).trim().split(' ')
  // @syntactic-regex: wire-grammar decimal ids of POSIX `id` — a word there would be a test of `find`
  if (uid === '0' || ![uid, ...gids].every(id => /^\d+$/.test(id))) return null
  const inGroup = ['(', ...gids.flatMap((gid, i) => [...(i ? ['-o'] : []), '-group', gid]), ')']
  return [
    ...['(', '-user', uid, '!', '-perm', '-100'],
    ...['-o', '!', '-user', uid, ...inGroup, '!', '-perm', '-010'],
    ...['-o', '!', '-user', uid, '!', ...inGroup, '!', '-perm', '-001', ')'],
  ]
}

/** The databases of the app in the container `meta`, by its own programs or, when it has none, from archives of its folders. */
export async function findSqlite(
  meta: ContainerPlaces & { readonly id: string; readonly env: ReadonlyMap<string, string> },
  exec: DbPlantExecutor,
  signal: AbortSignal,
): Promise<FoundSqlite> {
  const found = new Set<string>()
  const unread: string[] = []
  const awaited: string[] = []
  const notes: string[] = []
  /** The SQLite files that the output of `argv` names, or why it was not read. */
  const read = async (
    argv: string[],
    parse: (output: string) => string[] = listing => JSON.parse(listing) as string[],
  ): Promise<readonly string[] | Error> => {
    try {
      return parse(await runAdmitted(exec, argv, signal))
    } catch (err) {
      signal.throwIfAborted()
      return err instanceof Error ? err : new Error(String(err))
    }
  }
  const take = (paths: readonly string[]): void => {
    for (const path of paths) if (isSearched(path, meta)) found.add(path)
  }

  /** Files to ask for one by one, each with what to call it in the log. */
  const asked = new Map<string, string>()
  const roots = sqliteRootsOf(meta)
  const search: SqliteSearch =
    roots.length > 0
      ? await searchInside(meta.id, roots, exec, signal)
      : { kind: 'listed', files: [], unreadable: [], unsearchable: [] }
  switch (search.kind) {
    case 'listed':
      take(search.files)
      for (const path of search.unreadable)
        if (isSearched(path, meta)) asked.set(path, `unreadable ${path}`)
      notes.push(...search.unsearchable.map(dir => `unsearchable ${dir}`))
      break
    case 'failed':
      unread.push(search.detail)
      break
    case 'lacks': {
      notes.push(`the image has no usable ${search.program}: read from outside`)
      const inMemory = roots.filter(root => isInMemory(root, meta))
      if (inMemory.length > 0) notes.push(`in memory, not looked at: ${inMemory.join(' ')}`)
      const onDisk = roots.filter(root => !inMemory.includes(root))
      // The archive of a folder holds what is mounted below it, too.
      const outermost = onDisk.filter(root => !onDisk.some(over => root.startsWith(`${over}/`)))
      const readRoot = async (root: string): Promise<void> => {
        const files = await read(folderOnDisk(meta.id, root))
        if (files instanceof Error) unread.push(`${root}: ${files.message}`)
        else take(files.map(file => `${root}${belowTop(file)}`))
      }
      await Promise.all(outermost.map(readRoot))
      break
    }
    default:
      return assertNever(search)
  }

  const searched = [...found]
  for (const [path, key] of sqliteFilesNamedIn(meta.env, meta.workdir)) asked.set(path, key)
  for (const [path, who] of asked) {
    const isMeant = searched.some(file => isMeantBy(path, file))
    if (path === '/' || found.has(path)) continue
    let files: readonly string[] | Error
    if (!isInMemory(path, meta)) files = await read(namedFile(meta.id, path))
    else if (search.kind === 'lacks') files = new Error('a file in memory, not looked at')
    else {
      const itself = ['find', '-L', path, '-prune', ...firstBytes('+')]
      files = await read(['exec', meta.id, ...itself], sqliteListedIn)
    }
    if (!(files instanceof Error)) {
      if (files.length === 0) {
        if (!isMeant) notes.push(`${who} is no SQLite file`)
        continue
      }
      // One file that is also reached by a link is one database.
      const real = await read(['exec', meta.id, 'readlink', '-f', path], linesOf)
      if (real instanceof Error || !real.some(file => found.has(file))) found.add(path)
    } else if (!isNoSuchFile(files)) unread.push(`${who}: ${files.message}`)
    else if (!isMeant) awaited.push(`${who} names no SQLite file that is there`)
  }
  return { files: [...found].sort(), unread, awaited, notes }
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
