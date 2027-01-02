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
import { err as failure, isErr, isOk, tryResultAsync, type Result } from '../../core/fx/result.ts'
import { belowTop } from '../lab-copy-gate/tar-files.ts'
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
  folderOnDisk,
  headsFound,
  namedFile,
  type SqliteFileQuery,
  type SqliteListing,
} from './lab-sqlite-archive.ts'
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
  /** Places that were not read, or that a setting leaves open: a database may be there. */
  readonly unread: readonly string[]
  /** Settings whose literal path has no file, and that no file found fits: the app may still make it. */
  readonly awaited: readonly string[]
  /** For the log only; none of them holds a value of the env. */
  readonly notes: readonly string[]
}

/**
 * What a search that listed nothing says: the image has no such program or it does not run (`not_started`), nothing is at the path
 * (`no_file`), the search was refused (`refused`), or nothing at all, since it came to no end of its own (`no_answer`).
 */
interface NotListed {
  readonly says: 'not_started' | 'no_file' | 'refused' | 'no_answer'
  readonly detail: string
}

function notListed(failed: Extract<SqliteListing, { readonly ok: false }>['error']): NotListed {
  const detail = failed.message
  switch (failed.kind) {
    case 'killed':
    case 'cut_output':
      return { says: 'no_answer', detail }
    case 'exited':
      if (failed.code === 127 || failed.code === 126) return { says: 'not_started', detail }
      // The file that is missing is the socket of the engine.
      // @syntactic-regex: wire-grammar Go `net.OpError` of an engine CLI that reaches no engine — Docker / Podman
      if (/: connect: /.test(detail)) return { says: 'no_answer', detail }
      // @syntactic-regex: wire-grammar OCI engine CLI stderr for an unknown path in a container — Docker / Podman
      if (/could not find the file|no such file or directory|not a directory/i.test(detail))
        return { says: 'no_file', detail }
      return { says: 'refused', detail }
    default:
      return assertNever(failed)
  }
}

/** Whether the app expands or decodes `path` before it opens it: that nothing is at `path` as written then says nothing. */
const isUnexpanded = (path: string): boolean =>
  // @syntactic-regex: wire-grammar the signs of `$NAME`, `${NAME}`, `%name%`, `{name}` and of a percent-encoded byte in a path
  /[$%{]/.test(path)

const runAdmitted = async (
  exec: Pick<DbPlantExecutor, 'run'>,
  argv: string[],
  signal: AbortSignal,
): Promise<string> => {
  assertSandboxRuleArgv(argv, 'lab')
  return exec.run(argv, signal)
}

const listAdmitted = async (
  exec: DbPlantExecutor,
  query: SqliteFileQuery,
  signal: AbortSignal,
): Promise<Result<readonly string[], NotListed>> => {
  try {
    assertSandboxRuleArgv([...query.argv], 'lab')
    const listing = await exec.listSqliteFiles(query, signal)
    if (isOk(listing)) return listing
    signal.throwIfAborted()
    return failure(notListed(listing.error))
  } catch (err) {
    signal.throwIfAborted()
    return failure({ says: 'no_answer', detail: errText(err) })
  }
}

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
 * again past what that user has no permission for (POSIX `id` and `find -perm`), each such folder attested by its own failing
 * look at `<dir>/.`, and at last with one `head` per file, so that one file it may not read hides no other.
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
  const below = [...roots, '-xdev', ...pruned, '-prune', '-o']
  const find = (...rest: string[]): Promise<string> => inside('find', ...below, ...rest)
  const heads = (where: readonly string[], each: '+' | ';') =>
    listAdmitted(exec, headsFound(container, where, each), signal)
  /** Whether the OS lets the container's user into `dir`; `unknown` when the look gave no answer. */
  const isSearchable = async (dir: string): Promise<boolean | 'unknown'> => {
    const look = await heads([`${dir}/.`, '-prune'], '+')
    if (isOk(look)) return true
    const { says } = look.error
    return says === 'refused' || says === 'no_file' ? false : 'unknown'
  }

  const errors: string[] = []
  const all = await heads(below, '+')
  if (isOk(all)) return { kind: 'listed', files: all.value, unreadable: [], unsearchable: [] }
  errors.push(all.error.detail)
  if (all.error.says === 'not_started') return { kind: 'lacks', program: 'find' }
  try {
    // `find` ends well here whether or not there is a `head` that prints first bytes.
    const answer = await inside('find', '/dev/null', '-exec', 'head', '-c', '16', '-v', '{}', ';')
    if (!answer.includes('==> /dev/null <==')) return { kind: 'lacks', program: 'head' }
    const denied = await deniedTo(inside)
    const folders = denied === null ? [] : ['-type', 'd', ...denied(1), '-prune']
    const past = denied === null ? [] : [...folders, '-o', '-type', 'f', ...denied(4), '-o']
    for (const each of denied === null ? ([';'] as const) : (['+', ';'] as const)) {
      const files = await heads([...below, ...past], each)
      if (isErr(files)) {
        errors.push(files.error.detail)
        continue
      }
      const unsearchable = denied === null ? [] : linesOf(await find(...folders, '-print'))
      // The look itself has to work (every user may search the root folder) for its failure to be the OS that refuses.
      let isAttested = unsearchable.length === 0 || (await isSearchable('')) === true
      for (const dir of unsearchable) isAttested &&= (await isSearchable(dir)) === false
      if (!isAttested) break
      const named = anyOf(SQLITE_FILE_EXTENSIONS.map(extension => ['-name', `*.${extension}`]))
      const isDenied = ['!', '-exec', 'test', '-r', '{}', ';', '-print']
      const beside = denied === null ? [] : [...folders, '-o']
      const unreadable = linesOf(await find(...beside, '-type', 'f', ...named, ...isDenied))
      return { kind: 'listed', files: files.value, unreadable, unsearchable }
    }
  } catch (err) {
    signal.throwIfAborted()
    errors.push(errText(err))
  }
  return { kind: 'failed', detail: errors.join('; ') }
}

/**
 * The `find` test of what the container's user has no search (1) or read (4) permission on, by POSIX permission classes: the owner
 * class for its own, the group class for one of its groups, else other. Null for root, whom no permission stops.
 */
async function deniedTo(
  inside: (...argv: string[]) => Promise<string>,
): Promise<((bit: 1 | 4) => string[]) | null> {
  const uid = (await inside('id', '-u')).trim()
  const gids = (await inside('id', '-G')).trim().split(' ')
  // @syntactic-regex: wire-grammar decimal ids of POSIX `id` — a word there would be a test of `find`
  if (uid === '0' || ![uid, ...gids].every(id => /^\d+$/.test(id))) return null
  const inGroup = ['(', ...gids.flatMap((gid, i) => [...(i ? ['-o'] : []), '-group', gid]), ')']
  return bit => [
    ...['(', '-user', uid, '!', '-perm', `-${bit}00`],
    ...['-o', '!', '-user', uid, ...inGroup, '!', '-perm', `-0${bit}0`],
    ...['-o', '!', '-user', uid, '!', ...inGroup, '!', '-perm', `-00${bit}`, ')'],
  ]
}

/**
 * The databases of the app in the container `meta`, by its own programs or, when it has none, from archives of its folders.
 * `kovoTmpfs`: the folders in memory that Kovo mounted when it booted the container. Nobody declared them for the app, so one that
 * could not be looked at is a note, unless the app works in it or a setting names a file there. By default every one is the app's.
 */
export async function findSqlite(
  meta: ContainerPlaces & { readonly id: string; readonly env: ReadonlyMap<string, string> },
  exec: DbPlantExecutor,
  signal: AbortSignal,
  kovoTmpfs: readonly string[] = [],
): Promise<FoundSqlite> {
  const found = new Set<string>()
  const unread: string[] = []
  const awaited: string[] = []
  const notes: string[] = []
  const listed = (query: SqliteFileQuery) => listAdmitted(exec, query, signal)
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
      // Every container has a `/dev/shm`, so that one alone is no sign of state, nor is what Kovo mounted; the others are the app's.
      const declared = meta.ram.tmpfs.filter(target => !kovoTmpfs.includes(target))
      const ownRoots = sqliteRootsOf({ ...meta, ram: { tmpfs: declared, shm: 'absent' } })
      for (const root of inMemory)
        (ownRoots.includes(root) ? unread : notes).push(`${root}: in memory, not looked at`)
      const onDisk = roots.filter(root => !inMemory.includes(root))
      // The archive of a folder holds what is mounted below it, too.
      const outermost = onDisk.filter(root => !onDisk.some(over => root.startsWith(`${over}/`)))
      const readRoot = async (root: string): Promise<void> => {
        const files = await listed(folderOnDisk(meta.id, root))
        if (isErr(files)) unread.push(`${root}: ${files.error.detail}`)
        else take(files.value.map(file => `${root}${belowTop(file)}`))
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
    let files: Result<readonly string[], NotListed>
    if (!isInMemory(path, meta)) files = await listed(namedFile(meta.id, path))
    else if (search.kind === 'lacks')
      files = failure({ says: 'no_answer', detail: 'a file in memory, not looked at' })
    else files = await listed(headsFound(meta.id, ['-L', path, '-prune'], '+'))
    if (isOk(files)) {
      if (files.value.length === 0) {
        if (!isMeant) notes.push(`${who} is no SQLite file`)
        continue
      }
      // One file that is also reached by a link is one database.
      const readlink = ['exec', meta.id, 'readlink', '-f', path]
      const real = await tryResultAsync(() => runAdmitted(exec, readlink, signal), errText)
      if (isErr(real)) signal.throwIfAborted()
      if (isErr(real) || !linesOf(real.value).some(file => found.has(file))) found.add(path)
    } else if (files.error.says !== 'no_file') unread.push(`${who}: ${files.error.detail}`)
    else if (isMeant) continue
    else if (isUnexpanded(path))
      unread.push(`${who} names no SQLite file that is there: its placeholder is not resolved`)
    else awaited.push(`${who} names no SQLite file that is there`)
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
  exec: Pick<DbPlantExecutor, 'run'>,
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
  exec: Pick<DbPlantExecutor, 'run'>,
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
