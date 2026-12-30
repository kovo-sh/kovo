/**
 * Lab SQLite discovery primitives (`layer: runtime`, `lab-db-plant-startup.ts` sibling), engine- and app-neutral:
 *   - `findSqlite`: the SQLite files of a container, found from outside by the 16 bytes each one starts with, in the archives
 *     the engine hands out (`lab-sqlite-archive.ts`), and by the one rule of which file is data of the app
 *     (`lab-sqlite-places.ts`). Only what is on the disk is a fact: a setting chooses among the files found and is a place to
 *     look, and one that fits no file is a note, never a database;
 *   - `resolveSqliteClient`: the first SQLite client rung (`db-plant-sqlite-client.ts`) whose own no-op probe exits 0
 *     for one file, with a typed per-rung reason code (`available` / `absent`) for every rung it tried.
 */
import { posix } from 'node:path'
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
import { folderOnDisk, foldersInMemory, namedFile } from './lab-sqlite-archive.ts'
import {
  chosenSqlite,
  type ContainerMount,
  type ContainerPlaces,
  type ContainerRamMounts,
  isInMemory,
  isSearched,
  literalEndOf,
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
  /** For the log only; none of them holds a value of the env. */
  readonly notes: readonly string[]
}

/** The engine's own answer that a container has nothing at a path. */
const isNoSuchFile = (err: unknown): boolean =>
  // @syntactic-regex: wire-grammar OCI engine CLI stderr for an unknown path in a container — Docker / Podman
  /could not find the file|no such file or directory|not a directory/i.test(errText(err))

/** The databases of the app in the container `meta` ({@link chosenSqlite}), from archives of the folders it keeps state in. */
export async function findSqlite(
  meta: ContainerPlaces & { readonly id: string; readonly env: ReadonlyMap<string, string> },
  exec: DbPlantExecutor,
  signal: AbortSignal,
): Promise<FoundSqlite> {
  const found = new Set<string>()
  const unread: string[] = []
  const notes: string[] = []
  /** The SQLite files in the archive `argv` writes, or why it was not read. */
  const read = async (argv: string[]): Promise<readonly string[] | Error> => {
    assertSandboxRuleArgv(argv, 'lab')
    try {
      return JSON.parse(await exec.run(argv, signal)) as string[]
    } catch (err) {
      signal.throwIfAborted()
      return err instanceof Error ? err : new Error(String(err))
    }
  }
  const take = (paths: readonly string[]): void => {
    for (const path of paths) if (isSearched(path, meta)) found.add(path)
  }

  const roots = sqliteRootsOf(meta)
  const inMemory = roots.filter(root => isInMemory(root, meta))
  const onDisk = roots.filter(root => !inMemory.includes(root))
  // The archive of a folder holds what is mounted below it, too.
  const outermost = onDisk.filter(root => !onDisk.some(over => root.startsWith(`${over}/`)))
  const searches = outermost.map(async root => {
    const files = await read(folderOnDisk(meta.id, root))
    if (files instanceof Error) unread.push(`${root}: ${files.message}`)
    else take(files.map(file => `${root}${belowTop(file)}`))
  })
  let memory: readonly string[] | Error = []
  if (inMemory.length > 0) memory = await read(foldersInMemory(meta.id, inMemory))
  await Promise.all(searches)
  if (memory instanceof Error)
    notes.push(`in memory, not looked at: ${inMemory.join(' ')}: ${memory.message}`)
  else take(memory.map(file => posix.join('/', file)))

  for (const [path, key] of sqliteFilesNamedIn(meta.env, meta.workdir)) {
    const isFitted = [...found].some(file => literalEndOf(meta.env.get(key) ?? '', file) > 0)
    // A search came past `path` and it was not there: the setting means a file that was found, if one fits.
    if (found.has(path) || (isFitted && isSearched(path, meta))) continue
    if (isInMemory(path, meta)) {
      if (memory instanceof Error) unread.push(`${key} names a file in memory: ${memory.message}`)
    } else if (path !== '/') {
      const files = await read(namedFile(meta.id, path))
      if (files instanceof Error) {
        if (!isNoSuchFile(files)) unread.push(`the file ${key} names: ${files.message}`)
      } else if (files.length > 0) found.add(path)
    }
    if (!found.has(path) && !isFitted) notes.push(`${key} names no SQLite file that is there`)
  }
  const all = [...found].sort()
  const files = chosenSqlite(all, meta.env)
  const others = all.filter(file => !files.includes(file))
  if (others.length > 0)
    notes.push(`left out ${others.join(' ')}: the settings name ${files.join(' ')}`)
  return { files, unread, notes }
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
