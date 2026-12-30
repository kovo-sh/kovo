/**
 * Lab DB anchor (`layer: runtime`, `lab-db-plant-startup.ts` sibling): one container's metadata and how the host logs in
 * to the databases it holds, from engine-attested container metadata only (no app, table or path wordlists). Which
 * containers outside the compose project hold a lab database: `lab-db-anchor-peers.ts`.
 *   - `inspectContainerMeta`: one container's env, working directory, `.Mounts`, RAM mounts and network endpoints (each endpoint's
 *     engine-attested DNS names: `Aliases` / `DNSNames`), or the typed `unreadable` every caller reports as a gap;
 *   - `serverConnection`: the official-image `<KEY>` / `<KEY>_FILE` login contract, where a `_FILE` secret is read
 *     only from a normalized path whose deepest covering mount is a read-only `.Mounts` entry under `/run/`
 *     (`admitSecretFile`); anything else is the typed `secret_file_refused` gap and nothing is read;
 *   - `expandServerSiblingDatabases` / `catalogDatabaseConnections`: the server's other databases, as its catalog lists them;
 *   - `labDbSkipReason` / `redactSecrets`: the typed skip of a lab that planted no database, and its value-free detail.
 *
 * No secret value (an env value, a `_FILE` body, a DSN) is ever rendered into a gap: details name env KEYS, container
 * short ids and network ids only, and every detail leaving the plant is scrubbed of the resolved passwords.
 */
import { posix } from 'node:path'
import { assertNever } from '../../../shared/run-status.ts'
import { DRIVERS } from './db-engine/driver.ts'
import { decodeStreamQuery, textOf } from './db-engine/stream.ts'
import { sqlRunner } from './db-plant-read-session.ts'
import type { DbClientAuth, DbConnection, DbPlantExecutor } from './db-plant.ts'
import { parseMounts, parseRamMounts } from './lab-db-discovery.ts'
import { engineItems, readEngineList, readEngineStrings } from './lab-engine-list.ts'
import type { ContainerMount, ContainerRamMounts } from './lab-sqlite-places.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/**
 * A fact of the lab's configuration, the same on every discovery: a `_FILE` secret the host refused to read, a DSN
 * alias answered by several outside containers, a DSN that may dial an outside container in a way the host does not
 * read, a server listed only by an app login that sees its own databases, a database name its client would read as a
 * connection string, a reached catalog with no table, or a container that names no DB engine at all (env contract,
 * SQLite file).
 */
export type StandingLabDbGapReason =
  | 'secret_file_refused'
  | 'alias_ambiguous'
  | 'dsn_unread'
  | 'app_login_only'
  | 'database_name_refused'
  | 'no_tables'
  | 'no_engine_env'

/**
 * A read that failed this time: the outside containers' endpoints, or a candidate DB (its container, catalog, files). Or a
 * SQLite file that a setting names and the app has not made yet (`file_awaited`).
 */
export type TransientLabDbGapReason = 'neighbours_unread' | 'db_unreachable' | 'file_awaited'

/** Why a lab DB candidate never reached planting. */
export type LabDbGapReason = StandingLabDbGapReason | TransientLabDbGapReason

/** A gap the next discovery may close: no result holding one is ever kept for the run. */
export interface TransientLabDbGap {
  readonly permanence: 'transient'
  readonly reason: TransientLabDbGapReason
  readonly detail: string
}

/** One typed gap; `detail` is value-free (env keys, short ids, network ids, in-container paths). */
export type LabDbGap =
  | {
      readonly permanence: 'standing'
      readonly reason: StandingLabDbGapReason
      readonly detail: string
    }
  | TransientLabDbGap

/** The `db_unreachable` gap of a candidate DB that did not answer this time. */
export const dbUnreachable = (detail: string): TransientLabDbGap => ({
  permanence: 'transient',
  reason: 'db_unreachable',
  detail,
})

/** Whether `gap` is a database left unread. A file that is not there holds no row: it is only looked for again. */
export const isUnreadDb = (gap: LabDbGap): boolean => gap.reason !== 'file_awaited'

/** One network endpoint of a container: the network's id and the DNS names the engine answers for it there. */
export interface NetworkEndpoint {
  readonly network: string
  readonly names: readonly string[]
}

export interface ContainerMeta {
  readonly id: string
  readonly name: string
  readonly env: ReadonlyMap<string, string>
  readonly workdir: string
  readonly mounts: readonly ContainerMount[]
  readonly ram: ContainerRamMounts
  readonly endpoints: readonly NetworkEndpoint[]
}

const run = (exec: DbPlantExecutor, argv: string[], signal: AbortSignal): Promise<string> => {
  assertSandboxRuleArgv(argv, 'lab')
  return exec.run(argv, signal)
}

export const shortId = (id: string): string => id.slice(0, 12)

/** `inspect {{json .NetworkSettings.Networks}}` (null / absent: no networks). Throws on any other shape. */
export function parseEndpoints(raw: unknown): NetworkEndpoint[] {
  if (raw === null || raw === undefined) return []
  if (typeof raw !== 'object' || Array.isArray(raw))
    throw new Error('container engine: .NetworkSettings.Networks is not an object')
  return Object.values(raw as Record<string, unknown>).map(ep => {
    const endpoint = ep as { NetworkID?: unknown; Aliases?: unknown; DNSNames?: unknown } | null
    if (typeof endpoint?.NetworkID !== 'string' || endpoint.NetworkID.length === 0)
      throw new Error('container engine: a network endpoint has no NetworkID')
    const aliases = engineItems(readEngineStrings(endpoint.Aliases, 'Aliases'))
    const dnsNames = engineItems(readEngineStrings(endpoint.DNSNames, 'DNSNames'))
    return { network: endpoint.NetworkID, names: [...new Set([...aliases, ...dnsNames])].sort() }
  })
}

/** One container's metadata, or the engine's answer that is no container document (its databases are unknown). */
export type ContainerMetaRead =
  | { readonly kind: 'inspected'; readonly meta: ContainerMeta }
  | { readonly kind: 'unreadable'; readonly id: string; readonly detail: string }

/** One container's metadata through ONE admitted `inspect --format` argv. */
export async function inspectContainerMeta(
  exec: DbPlantExecutor,
  id: string,
  signal: AbortSignal,
): Promise<ContainerMetaRead> {
  const format =
    '[{{json .Name}},{{json .Config.Env}},{{json .Config.WorkingDir}},{{json .Mounts}},' +
    '{{json .NetworkSettings.Networks}},{{json .HostConfig.Tmpfs}},{{json .HostConfig.IpcMode}}]'
  const raw = JSON.parse(
    (await run(exec, ['inspect', '--type', 'container', '--format', format, id], signal)).trim(),
  ) as unknown
  if (!Array.isArray(raw))
    return { kind: 'unreadable', id, detail: `inspect@${shortId(id)}: no container document` }
  const [name, envList, workdir, mounts, networks, tmpfs, ipcMode] = raw as unknown[]
  const env = new Map<string, string>()
  for (const kv of engineItems(readEngineList(envList, '.Config.Env'))) {
    if (typeof kv !== 'string' || !kv.includes('=')) continue
    env.set(kv.slice(0, kv.indexOf('=')), kv.slice(kv.indexOf('=') + 1))
  }
  const meta: ContainerMeta = {
    id,
    name: typeof name === 'string' ? name.slice(name.startsWith('/') ? 1 : 0) : id,
    env,
    workdir: typeof workdir === 'string' && workdir.startsWith('/') ? workdir : '/',
    mounts: parseMounts(mounts),
    ram: parseRamMounts(tmpfs, ipcMode, mounts),
    endpoints: parseEndpoints(networks),
  }
  return { kind: 'inspected', meta }
}

// ------------------------------------------------------------------------------------------------ login contract

/** A `_FILE` secret path the host may read: its deepest covering `.Mounts` entry is read-only and under `/run/`. */
export type SecretFileAdmission =
  | { readonly kind: 'admitted' }
  | { readonly kind: 'refused'; readonly detail: string }

const RUNTIME_DIR = '/run/'

/** Admit `path` (fail closed on a non-normalized / relative / `..` path, a writable or non-`/run/*` mount). */
export function admitSecretFile(
  path: string,
  mounts: readonly ContainerMount[],
): SecretFileAdmission {
  if (!path.startsWith('/') || path.endsWith('/') || path !== posix.normalize(path))
    return { kind: 'refused', detail: 'is not a normalized absolute file path' }
  let deepest: ContainerMount | null = null
  let deepestDest = ''
  for (const mount of mounts) {
    if (!mount.destination.startsWith('/')) continue
    let dest = posix.normalize(mount.destination)
    while (dest.endsWith('/')) dest = dest.slice(0, -1)
    if ((path === dest || path.startsWith(`${dest}/`)) && dest.length >= deepestDest.length) {
      deepest = mount
      deepestDest = dest
    }
  }
  if (
    deepest === null ||
    !deepestDest.startsWith(RUNTIME_DIR) ||
    deepestDest.length <= RUNTIME_DIR.length
  )
    return { kind: 'refused', detail: `is not under a ${RUNTIME_DIR}* mount of the container` }
  if (deepest.writable)
    return { kind: 'refused', detail: `is under a writable mount (${deepestDest})` }
  return { kind: 'admitted' }
}

/** One image config key resolved through the official-image `<KEY>` / `<KEY>_FILE` env contract. */
type EnvValue =
  | { readonly kind: 'absent' }
  | { readonly kind: 'value'; readonly value: string }
  | { readonly kind: 'refused'; readonly detail: string }

/** `$(< file)` semantics of the image entrypoints: trailing newlines are not part of the value. */
function withoutTrailingNewlines(raw: string): string {
  let end = raw.length
  while (end > 0 && (raw[end - 1] === '\n' || raw[end - 1] === '\r')) end -= 1
  return raw.slice(0, end)
}

/**
 * `key` from `meta`'s env, or the secret file its `<key>_FILE` names, read inside the container through one admitted
 * `exec <ctr> cat -- <file>` argv (no shell; the value stays in host custody and is never logged). Both set, or a file
 * `admitSecretFile` refuses, is refused without a read.
 */
async function envValue(
  meta: ContainerMeta,
  key: string,
  exec: DbPlantExecutor,
  signal: AbortSignal,
): Promise<EnvValue> {
  const plain = meta.env.get(key) || undefined
  const file = meta.env.get(`${key}_FILE`) || undefined
  if (file === undefined)
    return plain === undefined ? { kind: 'absent' } : { kind: 'value', value: plain }
  if (plain !== undefined)
    return { kind: 'refused', detail: `${key} and ${key}_FILE are both set (exclusive)` }
  const admission = admitSecretFile(file, meta.mounts)
  if (admission.kind === 'refused')
    return { kind: 'refused', detail: `${key}_FILE ${admission.detail}` }
  const value = withoutTrailingNewlines(
    await run(exec, ['exec', meta.id, 'cat', '--', file], signal),
  )
  return value.length === 0 ? { kind: 'absent' } : { kind: 'value', value }
}

/** The first of `keys` (an image's own key, then its documented alias) that resolves; a refusal stops the walk. */
async function firstEnvValue(
  meta: ContainerMeta,
  keys: readonly string[],
  exec: DbPlantExecutor,
  signal: AbortSignal,
): Promise<EnvValue> {
  for (const key of keys) {
    const v = await envValue(meta, key, exec, signal)
    if (v.kind !== 'absent') return v
  }
  return { kind: 'absent' }
}

/** The server engine whose official-image env namespace (`POSTGRES_*` / `MARIADB_*` / `MYSQL_*`) `env` declares. */
export function declaredServerEngine(
  env: ReadonlyMap<string, string>,
): 'postgres' | 'mysql' | 'mariadb' | null {
  const has = (prefix: string): boolean => [...env.keys()].some(k => k.startsWith(prefix))
  if (has('POSTGRES_')) return 'postgres'
  if (has('MARIADB_')) return 'mariadb'
  return has('MYSQL_') ? 'mysql' : null
}

/** A MySQL / MariaDB server login. */
export type MysqlServerLogin = Exclude<DbConnection, { readonly engine: 'sqlite' }> & {
  readonly engine: 'mysql' | 'mariadb'
}

/**
 * A container's server login. `catalog_login`: the env names no database, so `conn` opens the engine's own
 * `information_schema`, which is never a lab database: the server's databases are the ones its catalog lists
 * (`catalogDatabaseConnections`).
 */
export type ServerCandidate =
  | { readonly kind: 'connection'; readonly conn: DbConnection }
  | { readonly kind: 'catalog_login'; readonly conn: MysqlServerLogin }
  | { readonly kind: 'none' }
  | { readonly kind: 'refused'; readonly detail: string }

/**
 * Server-engine client login per the official image env contract (`<ENGINE>_USER` / `_PASSWORD` / `_DB`, each also
 * via `_FILE`; MariaDB images accept the `MYSQL_*` spelling as an alias). A `refused` is always a `_FILE` refusal. The
 * MySQL / MariaDB image grants `*_USER` its `*_DATABASE` only, so the app login leads when the env names a database and
 * `root` leads when it names none (`catalog_login`).
 */
export async function serverConnection(
  meta: ContainerMeta,
  engine: 'postgres' | 'mysql' | 'mariadb',
  exec: DbPlantExecutor,
  signal: AbortSignal,
): Promise<ServerCandidate> {
  const env = (suffix: string): Promise<EnvValue> =>
    firstEnvValue(
      meta,
      engine === 'postgres'
        ? [`POSTGRES_${suffix}`]
        : engine === 'mariadb'
          ? [`MARIADB_${suffix}`, `MYSQL_${suffix}`]
          : [`MYSQL_${suffix}`],
      exec,
      signal,
    )
  const login = (user: string, database: string, auth: DbClientAuth): ServerCandidate => ({
    kind: 'connection',
    conn: { engine, container: meta.id, user, database, auth },
  })
  if (engine === 'postgres') {
    const user = await env('USER')
    if (user.kind === 'refused') return user
    const name = user.kind === 'value' ? user.value : 'postgres'
    const database = await env('DB')
    if (database.kind === 'refused') return database
    const password = await env('PASSWORD')
    if (password.kind === 'refused') return password
    return login(
      name,
      database.kind === 'value' ? database.value : name,
      password.kind === 'value'
        ? { kind: 'password_env', password: password.value }
        : { kind: 'container_local' },
    )
  }
  const database = await env('DATABASE')
  if (database.kind === 'refused') return database
  const as = async (user: EnvValue, passwordKey: string): Promise<ServerCandidate> => {
    if (user.kind === 'refused') return user
    if (user.kind === 'absent') return { kind: 'none' }
    const password = await env(passwordKey)
    if (password.kind === 'refused') return password
    if (password.kind === 'absent') return { kind: 'none' }
    const auth = { kind: 'password_env', password: password.value } as const
    if (database.kind === 'value') return login(user.value, database.value, auth)
    const catalog = { container: meta.id, user: user.value, database: 'information_schema', auth }
    return { kind: 'catalog_login', conn: { engine, ...catalog } }
  }
  const app = async (): Promise<ServerCandidate> => as(await env('USER'), 'PASSWORD')
  const root = (): Promise<ServerCandidate> => as({ kind: 'value', value: 'root' }, 'ROOT_PASSWORD')
  const [first, second] = database.kind === 'value' ? [app, root] : [root, app]
  const found = await first()
  return found.kind === 'none' ? second() : found
}

/**
 * A server's admin login, or the app login when no admin one is attested: it may lack any global privilege and sees
 * only the databases granted to it, so no listing it answers is whole.
 */
export type AdminDbLogin =
  | {
      readonly kind: 'admin'
      readonly conn: ServerConn
    }
  | {
      readonly kind: 'app_login_only'
      readonly conn: ServerConn
      readonly why: 'root_password_unattested' | 'container_undocumented'
    }
  | { readonly kind: 'refused'; readonly detail: string }

/**
 * The admin login of a lab DB connection, from the same official-image env contract: Postgres's `POSTGRES_USER` is the
 * cluster superuser, so its connection is already admin; MySQL / MariaDB try the `root` rung first (`*_ROOT_PASSWORD`,
 * also via `_FILE`), else name the app login as what it is (`app_login_only`).
 */
export async function resolveAdminDbConnection(
  conn: ServerConn,
  exec: DbPlantExecutor,
  signal: AbortSignal,
): Promise<AdminDbLogin> {
  if (conn.engine === 'postgres') return { kind: 'admin', conn }
  const read = await inspectContainerMeta(exec, conn.container, signal)
  if (read.kind === 'unreadable')
    return { kind: 'app_login_only', conn, why: 'container_undocumented' }
  const keys =
    conn.engine === 'mariadb'
      ? ['MARIADB_ROOT_PASSWORD', 'MYSQL_ROOT_PASSWORD']
      : ['MYSQL_ROOT_PASSWORD']
  const root = await firstEnvValue(read.meta, keys, exec, signal)
  if (root.kind === 'refused') return root
  if (root.kind === 'absent')
    return { kind: 'app_login_only', conn, why: 'root_password_unattested' }
  return {
    kind: 'admin',
    conn: { ...conn, user: 'root', auth: { kind: 'password_env', password: root.value } },
  }
}

// ------------------------------------------------------------------------------------------------ sibling databases

type ServerConn = Extract<DbConnection, { readonly engine: 'postgres' | 'mysql' | 'mariadb' }>

export interface ServerSiblingExpansion {
  /** Every input connection, then each server's sibling databases, deduplicated per `(container, database)`. */
  readonly conns: readonly DbConnection[]
  /**
   * Servers whose databases could not be listed, database names that are not plain, and servers listed by an app login
   * only (`app_login_only`: `conns` holds every database it sees, and the server may hold others).
   */
  readonly gaps: readonly LabDbGap[]
}

/** The `gaps` of a server that could not be listed; an `app_login_only` listing answered, for that login. */
export const unlistedGaps = (gaps: readonly LabDbGap[]): readonly LabDbGap[] =>
  gaps.filter(g => g.reason !== 'app_login_only')

/** The `(container, database)` identity of a connection. */
export const connKey = (conn: DbConnection): string =>
  `${conn.engine}\u0000${conn.container}\u0000${conn.engine === 'sqlite' ? conn.file : conn.database}`

const byCodePoint = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

/** A server's other user databases as one login lists them, or the standing refusal of the login that would. */
type OtherDatabases<C extends ServerConn> =
  | { readonly kind: 'listed'; readonly conns: readonly C[]; readonly by: 'whole_server' | 'app' }
  | { readonly kind: 'refused'; readonly detail: string }

/**
 * The server's other user databases (sorted), each opened by the login that sees every one of them: a MySQL-family app
 * login sees and reads only its own (`by: 'app'`), `root` all of them when `*_ROOT_PASSWORD` is attested. A failed
 * read throws, and its error never echoes that login's password.
 */
async function listOtherDatabases<C extends ServerConn>(
  conn: C,
  exec: DbPlantExecutor,
  signal: AbortSignal,
): Promise<OtherDatabases<C>> {
  const { databases } = DRIVERS[conn.engine].catalog
  if (databases.kind === 'file_scoped') return { kind: 'listed', conns: [], by: 'whole_server' }
  let login = conn
  let by: 'whole_server' | 'app' = 'whole_server'
  if (databases.login === 'admin') {
    const admin = await resolveAdminDbConnection(conn, exec, signal)
    switch (admin.kind) {
      case 'refused':
        return { kind: 'refused', detail: `admin login refused: ${admin.detail}` }
      case 'app_login_only':
        // An undocumented container may still attest a root login: this read failed, the next one may not.
        if (admin.why === 'container_undocumented')
          throw new Error('admin login unknown: the engine returned no container document')
        by = 'app'
        break
      case 'admin':
        login = { ...conn, user: admin.conn.user, auth: admin.conn.auth }
        break
      default:
        return assertNever(admin, 'AdminDbLogin')
    }
  }
  const { others } = databases
  let out: string
  try {
    out = await sqlRunner(login, exec)(others.sql, 'read', signal)
  } catch (err) {
    signal.throwIfAborted()
    throw new Error(redactSecrets(errText(err), [conn, login]), { cause: err })
  }
  const conns = decodeStreamQuery(others, out, 'databases')
    .map(r => textOf(r, 'n', 'databases'))
    .sort(byCodePoint)
    .map(database => ({ ...login, database }))
  return { kind: 'listed', conns, by }
}

/** Whether `conn`'s client opens `name` as a database, never as a connection string. */
function isPlainDatabaseName(conn: ServerConn, name: string): boolean {
  const { databases } = DRIVERS[conn.engine].catalog
  return databases.kind === 'server_catalog' && databases.isPlainName(name)
}

/** The databases of a server whose env names none, or why the host knows none of them (value-free). */
export type CatalogDatabases =
  | { readonly kind: 'listed'; readonly conns: readonly MysqlServerLogin[] }
  | { readonly kind: 'unlisted'; readonly gap: LabDbGap }

/**
 * Every non-system database of the server `login` opens at `information_schema` (`catalog_login`), one connection each
 * and never `information_schema` itself. A failed listing, or a server holding no user database yet, is `unlisted`. A
 * listing by an app login is not whole: every reader expands these connections through `expandServerSiblingDatabases`,
 * which records that `app_login_only` gap.
 */
export async function catalogDatabaseConnections(
  login: MysqlServerLogin,
  exec: DbPlantExecutor,
  signal: AbortSignal,
): Promise<CatalogDatabases> {
  let found: OtherDatabases<MysqlServerLogin>
  try {
    found = await listOtherDatabases(login, exec, signal)
  } catch (err) {
    signal.throwIfAborted()
    const detail = redactSecrets(`databases: ${errText(err)}`, [login])
    return { kind: 'unlisted', gap: dbUnreachable(detail) }
  }
  if (found.kind === 'refused') {
    const detail = `databases: ${found.detail}`
    const gap = { permanence: 'standing', reason: 'secret_file_refused', detail } as const
    return { kind: 'unlisted', gap }
  }
  return found.conns.length === 0
    ? { kind: 'unlisted', gap: dbUnreachable('the server lists no user database') }
    : { kind: 'listed', conns: found.conns }
}

/**
 * `conns` plus the sibling databases of each server-engine lab DB among them. An app whose schema lives outside the
 * image's default database keeps its tables in another database of the SAME server, so every reader of the lab's
 * databases expands each connection through this one path: names from the engine catalog only
 * (`DbEngineCatalog.databases`), each sibling under the login that listed it, deduplicated per `(container, database)`. A
 * server whose databases cannot be listed, or only by an app login that sees its own, or a name its client would read as
 * a connection string, is a `gaps` entry: the caller decides whether that gap refuses (it never silently shrinks the candidates).
 */
export async function expandServerSiblingDatabases(
  conns: readonly DbConnection[],
  exec: DbPlantExecutor,
  signal: AbortSignal,
): Promise<ServerSiblingExpansion> {
  const byKey = new Map<string, DbConnection>()
  const gaps: LabDbGap[] = []
  const appListed = new Set<string>()
  for (const conn of conns) if (!byKey.has(connKey(conn))) byKey.set(connKey(conn), conn)
  for (const conn of conns) {
    if (conn.engine === 'sqlite') continue
    const at = `${conn.engine}@${conn.container}`
    let others: OtherDatabases<ServerConn>
    try {
      others = await listOtherDatabases(conn, exec, signal)
    } catch (err) {
      signal.throwIfAborted()
      gaps.push(dbUnreachable(`${at} databases: ${errText(err)}`))
      continue
    }
    if (others.kind === 'refused') {
      const detail = `${at} databases: ${others.detail}`
      gaps.push({ permanence: 'standing', reason: 'secret_file_refused', detail })
      continue
    }
    // One gap per server, however many of its databases are candidates.
    if (others.by === 'app' && !appListed.has(at)) {
      appListed.add(at)
      const detail = `${at} databases: listed by an app login only (no root password attested)`
      gaps.push({ permanence: 'standing', reason: 'app_login_only', detail })
    }
    for (const sibling of others.conns) {
      if (!isPlainDatabaseName(conn, sibling.database)) {
        const detail = `${at}: database name ${sibling.database} is not plain`
        gaps.push({ permanence: 'standing', reason: 'database_name_refused', detail })
        continue
      }
      if (!byKey.has(connKey(sibling))) byKey.set(connKey(sibling), sibling)
    }
  }
  return { conns: [...byKey.values()], gaps }
}

// ------------------------------------------------------------------------------------------------ skip + detail

/**
 * The typed skip of a lab that planted no database: no container at all is `no_db_container`; otherwise the gap a
 * host refusal or an unreachable candidate left outranks an observation (`no_tables`), and a lab whose containers name
 * no DB engine at all is `no_engine_env`.
 */
export function labDbSkipReason(
  containers: number,
  gaps: readonly LabDbGap[],
): 'no_db_container' | LabDbGapReason {
  if (containers === 0) return 'no_db_container'
  const has = (reason: LabDbGapReason): boolean => gaps.some(g => g.reason === reason)
  if (has('alias_ambiguous')) return 'alias_ambiguous'
  if (has('neighbours_unread')) return 'neighbours_unread'
  if (has('secret_file_refused')) return 'secret_file_refused'
  if (has('db_unreachable')) return 'db_unreachable'
  if (has('database_name_refused')) return 'database_name_refused'
  if (has('app_login_only')) return 'app_login_only'
  if (has('dsn_unread')) return 'dsn_unread'
  if (has('no_tables')) return 'no_tables'
  if (has('file_awaited')) return 'file_awaited'
  return 'no_engine_env'
}

/** `text` with every resolved DB password of `conns` replaced (a client error may echo its login env). */
export function redactSecrets(text: string, conns: readonly DbConnection[]): string {
  let out = text
  for (const conn of conns)
    if (
      conn.engine !== 'sqlite' &&
      conn.auth.kind === 'password_env' &&
      conn.auth.password.length > 0
    )
      out = out.replaceAll(conn.auth.password, '<redacted>')
  return out
}

const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))
