/**
 * The database side of the gate (`layer: runtime`): which database a container is, how the lab's own login opens it, what
 * it must write down before a pause, and every row it holds. The rows are read by the lab's existing readers
 * (`lab/db-engine/`, `lab/db-plant-reads.ts`): this file only carries their commands to the engine's API.
 *
 * Whatever a database answers is the lab's word. A false answer can spoil the lab's own copy and nothing else: answers are
 * parsed strictly, compared or handed on as data, and never become a command or a path of the gate.
 */
import { createHash } from 'node:crypto'
import { setTimeout as delay } from 'node:timers/promises'
import type { LabCopyReadLine } from '../../../domain/lab-copies.ts'
import { DRIVERS } from '../lab/db-engine/driver.ts'
import type { ResolvedClient } from '../lab/db-engine/driver.ts'
import { DbPlantProtocolError, decodeStreamQuery, textOf } from '../lab/db-engine/stream.ts'
import type { StreamQuery } from '../lab/db-engine/stream.ts'
import { selectStatements, tableScanSpec } from '../lab/db-plant-reads.ts'
import type { QueryRows, SelectSpec } from '../lab/db-plant-reads.ts'
import { buildSchemaGraph } from '../lab/db-plant-schema-graph.ts'
import type { DbConnection, DbEngine, DbPlantExecutor, DbSchemaGraph } from '../lab/db-plant.ts'
import { EngineError, isMissing } from './engine.ts'
import type { Command, Engine, TakePiece } from './engine.ts'
import type { Original } from './original.ts'
import { Refused } from './refusal.ts'
import { RowSums, linesOf, rowsInto } from './row-sums.ts'
import type { Send } from './row-sums.ts'
import { tarFiles } from './tar-files.ts'
import { ASK_AGAIN_MS } from './workshop.ts'

export type ServerEngine = 'postgres' | 'mysql' | 'mariadb'

/** A server database as its lab logs in to it, wherever it runs. */
export interface ServerLogin {
  readonly engine: ServerEngine
  readonly user: string
  readonly database: string
  readonly password: string | null
}

/** Per server: the settings its official image takes a login from, and what the gate asks it. */
interface ServerEntry {
  readonly prefixes: readonly string[]
  readonly databaseKey: string
  readonly defaultUser: string | null
  /**
   * What makes it write down what it still holds in memory. MySQL and MariaDB have no such command an app's login may
   * give; a commit they did not write down yet shows when the copy's rows are compared.
   */
  readonly flush: string | null
  readonly dataFolder: string
  /**
   * Counts the table locks that hold up whoever reads every row, and that a client holds or waits for. Postgres names
   * every such lock; one of a transaction that was prepared has no session. MySQL and MariaDB show an app's login no
   * more than who waits, so there it is Kovo's own question that shows up, once it is held up.
   */
  readonly locks: string
}

const WAITS_FOR_A_TABLE =
  'SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE STATE IN ' +
  "('Waiting for table metadata lock', 'Waiting for table flush')"

const SERVERS: Readonly<Record<ServerEngine, ServerEntry>> = {
  postgres: {
    ...{ prefixes: ['POSTGRES'], databaseKey: 'DB', defaultUser: 'postgres' },
    ...{ flush: 'CHECKPOINT', dataFolder: 'SHOW data_directory' },
    // The server's own workers have no user, and give back what they lock.
    locks:
      'SELECT count(*) FROM pg_catalog.pg_locks AS l LEFT JOIN pg_catalog.pg_stat_activity AS a ON a.pid = l.pid ' +
      "WHERE l.locktype = 'relation' AND l.mode = 'AccessExclusiveLock' AND (l.pid IS NULL OR a.usesysid IS NOT NULL)",
  },
  mysql: {
    ...{ prefixes: ['MYSQL'], databaseKey: 'DATABASE', defaultUser: null },
    ...{ flush: null, dataFolder: 'SELECT @@datadir', locks: WAITS_FOR_A_TABLE },
  },
  mariadb: {
    ...{ prefixes: ['MARIADB', 'MYSQL'], databaseKey: 'DATABASE', defaultUser: null },
    ...{ flush: null, dataFolder: 'SELECT @@datadir', locks: WAITS_FOR_A_TABLE },
  },
}

const ROOT = 'root'

/** Whether `user` of a server is shown every database on it. Else there may be some that no answer names. */
function seesAll(engine: ServerEngine, user: string): boolean {
  const { databases } = DRIVERS[engine].catalog
  return databases.kind === 'server_catalog' && (databases.login === 'own' || user === ROOT)
}
export const seesEveryDatabase = ({ engine, user }: ServerLogin): boolean => seesAll(engine, user)

/** The server whose settings a container carries. One that only claims to be it fails the first question asked. */
export function serverEngineOf(env: ReadonlyMap<string, string>): ServerEngine | null {
  const keys = [...env.keys()]
  const has = (prefix: string): boolean => keys.some(key => key.startsWith(`${prefix}_`))
  if (has('POSTGRES')) return 'postgres'
  if (has('MARIADB')) return 'mariadb'
  return has('MYSQL') ? 'mysql' : null
}

/** A database client that failed. What it said is not in here: it may quote rows, and the gate's log is no place for them. */
export class ClientEnded extends Error {
  constructor(exitCode: number) {
    super(`a database client ended with ${exitCode}`)
    this.name = 'ClientEnded'
  }
}

/** `err` as a log may have it. The code that reads a client's answers quotes them in its errors, so of those only the kind stays. */
export const withoutRows = (err: unknown): unknown =>
  err instanceof ClientEnded || err instanceof EngineError
    ? err
    : new Error(`${err instanceof Error ? err.name : typeof err} while a database was read`)

/** What a database answers to `ask`; any error but a refusal becomes the refusal `reason`, and its cause goes to the log. */
export async function answering<T>(
  ask: () => Promise<T>,
  reason: string,
  log: (event: string, err: unknown) => void,
  signal: AbortSignal,
): Promise<T> {
  try {
    return await ask()
  } catch (err) {
    signal.throwIfAborted()
    if (err instanceof Refused) throw err
    log('database_not_answering', withoutRows(err))
    throw new Refused('database_not_answering', reason)
  }
}

/** A login name or database name that a database client takes as just that, never as a connection string. */
function plainName(name: string): string {
  const printable = [...name].every(char => char >= ' ' && char !== '\u007f')
  if (name !== '' && printable && !name.includes('=') && !name.includes('://')) return name
  throw new Refused('unsafe_name', 'The database has a login or a name Kovo does not use.')
}

/** The small file `path` of a container, null when there is none. */
async function smallFile(
  engine: Engine,
  container: string,
  path: string,
  signal: AbortSignal,
): Promise<string | null> {
  try {
    for await (const file of tarFiles(await engine.archive(container, path, signal), Infinity))
      return file.start.toString('utf8')
  } catch (err) {
    if (!isMissing(err)) throw err
  }
  return null
}

/**
 * The lab's own logins, by the `<KEY>` / `<KEY>_FILE` settings of the official images. The one that sees every database of
 * the server comes first; its password may have been changed since, so the app's is another try.
 */
export async function serverLoginsOf(
  engine: Engine,
  database: Pick<Original, 'id' | 'env'>,
  kind: ServerEngine,
  signal: AbortSignal,
): Promise<readonly [ServerLogin, ...ServerLogin[]]> {
  const { prefixes, databaseKey, defaultUser } = SERVERS[kind]
  const setting = async (suffix: string): Promise<string | null> => {
    for (const prefix of prefixes) {
      const value = database.env.get(`${prefix}_${suffix}`)
      if (value) return value
      const file = database.env.get(`${prefix}_${suffix}_FILE`)
      const text = file ? await smallFile(engine, database.id, file, signal) : null
      if (text) return text.trimEnd()
    }
    return null
  }
  const name = await setting(databaseKey)
  const user = (await setting('USER')) ?? defaultUser
  const password = await setting('PASSWORD')
  const logins: ServerLogin[] = []
  if (user !== null && (password !== null || defaultUser !== null)) {
    const login = { user: plainName(user), database: plainName(name ?? user) }
    logins.push({ engine: kind, ...login, password })
  }
  if (name !== null && !seesAll(kind, user ?? '')) {
    const mayBeEmpty =
      (await setting('ALLOW_EMPTY_PASSWORD')) ?? (await setting('ALLOW_EMPTY_ROOT_PASSWORD'))
    const root = (await setting('ROOT_PASSWORD')) ?? (mayBeEmpty === null ? null : '')
    if (root !== null)
      logins.unshift({ engine: kind, user: ROOT, database: plainName(name), password: root })
  }
  const [first, ...rest] = logins
  if (first !== undefined) return [first, ...rest]
  throw new Refused(
    'database_not_answering',
    'The settings of the database name no login and database Kovo could use.',
  )
}

/** What a reader's `exec` command runs in the one container it is for. */
function commandIn(container: string, argv: readonly string[]): Command {
  let at = 1
  const env: string[] = []
  for (; argv[at] === '--env'; at += 2) env.push(argv[at + 1] ?? '')
  if (argv[0] !== 'exec' || argv[at] !== container)
    throw new Error('lab copy gate: a reader asked for more than a command in its container')
  return { cmd: argv.slice(at + 1), env }
}

/** Runs the readers' `exec` commands through the API. */
const executorIn = (engine: Engine, container: string): Pick<DbPlantExecutor, 'run'> => ({
  run: async (argv, signal) => {
    const done = await engine.exec(container, commandIn(container, argv), signal)
    if (done.exitCode === 0) return done.stdout
    throw new ClientEnded(done.exitCode)
  },
})

const connectionIn = (container: string, login: ServerLogin): DbConnection => ({
  ...{ engine: login.engine, container, user: login.user, database: login.database },
  auth:
    login.password === null
      ? { kind: 'container_local' }
      : { kind: 'password_env', password: login.password },
})

/** One open database: a statement's plain output, its rows by name, and its output as it comes. */
async function opened(engine: Engine, conn: DbConnection, signal: AbortSignal) {
  const exec = executorIn(engine, conn.container)
  const { wire } = DRIVERS[conn.engine]
  const client: ResolvedClient =
    conn.engine === 'sqlite' ? { kind: 'node_sqlite' } : await wire.resolve(conn, exec, signal)
  const run = (sql: string, access: 'read' | 'write' = 'read'): Promise<string> =>
    exec.run(wire.argv(conn, client, { kind: 'one_shot', access, sql }), signal)
  const query: QueryRows = async <K extends string>(q: StreamQuery<K>, what: string) =>
    decodeStreamQuery(q, await run(q.sql), what)
  /** Hands each piece of the output to `into` as it comes, so an answer of any size is never held. */
  const printed = async (
    sql: string,
    into: { readonly add: TakePiece; readonly whole: () => boolean },
  ): Promise<void> => {
    // The client of a SQLite file prints row by row anyway.
    const mode =
      conn.engine === 'sqlite'
        ? ({ kind: 'one_shot', access: 'read', sql } as const)
        : ({ kind: 'row_by_row', sql } as const)
    const command = commandIn(conn.container, wire.argv(conn, client, mode))
    const { exitCode } = await engine.run(conn.container, command, into.add, signal)
    if (exitCode !== 0) throw new ClientEnded(exitCode)
    if (!into.whole()) throw new DbPlantProtocolError('the last row is cut')
  }
  return { run, query, printed }
}

/** What the catalog of an open database says. */
async function catalogOf(
  engine: DbEngine,
  { query }: Pick<Awaited<ReturnType<typeof opened>>, 'query'>,
  signal: AbortSignal,
) {
  const { catalog } = DRIVERS[engine]
  const ask = <K extends string>(q: StreamQuery<K>, what: string) => query(q, what, signal)
  let reads
  if (catalog.reads.kind === 'any_release') reads = catalog.reads.reads
  else {
    const [release] = await ask(catalog.reads.probe, 'catalog_version')
    if (release === undefined) throw new Error('a database names no release')
    reads = catalog.reads.readsOf(textOf(release, 'version', 'catalog_version'))
  }
  const [columns, primaryKeys, foreignKeys, uniqueKeys] = await Promise.all([
    ask(reads.columns, 'columns'),
    ask(reads.primaryKeys, 'primaryKeys'),
    ask(reads.foreignKeys, 'foreignKeys'),
    ask(reads.uniqueKeys, 'uniqueKeys'),
  ])
  const answers = { columns, primaryKeys, foreignKeys, uniqueKeys }
  return { answers, graph: buildSchemaGraph(engine, answers) }
}

/** The read of every row of a table: `columns` of it, or none when there is no column to read. */
function scanOf(graph: DbSchemaGraph, table: string, columns: readonly string[]): SelectSpec[] {
  const [first, ...rest] = columns
  if (first === undefined) return []
  const spec = tableScanSpec(graph, { table, columns: [first, ...rest] })
  if ('kind' in spec) throw new Error(`a table of the catalog is refused: ${spec.reason}`)
  return [spec]
}

/** Sends one database: its line, then for each statement the line of its tables and the rows as its client prints them. */
async function sendDatabase(
  engine: Engine,
  conn: DbConnection,
  name: string,
  send: Send,
  signal: AbortSignal,
): Promise<void> {
  const line = (said: LabCopyReadLine): Promise<void> =>
    send(Buffer.from(`${JSON.stringify(said)}\n`))
  const database = await opened(engine, conn, signal)
  const { answers, graph } = await catalogOf(conn.engine, database, signal)
  await line({
    ...{ kind: 'database', engine: conn.engine, name, catalog: answers },
    unreadable: [...graph.unreadableTables].sort(),
  })
  const scans = [...graph.tables].flatMap(([table, { columns }]) =>
    scanOf(graph, table, [...columns.keys()]),
  )
  const { sql } = DRIVERS[conn.engine]
  const { statements, cellKeys } = selectStatements(sql, graph, scans, 'text')
  for (const { query, parts } of statements) {
    const tables = parts.map(({ spec }) => ({ name: spec.table, columns: spec.columns }))
    await line({ kind: 'rows_of', tables, cells: cellKeys.length })
    await database.printed(query.sql, rowsInto(send))
  }
}

/** The login's own database and every other one the login sees on a server. */
async function databaseNames(
  engine: Engine,
  container: string,
  login: ServerLogin,
  signal: AbortSignal,
): Promise<string[]> {
  const { databases } = DRIVERS[login.engine].catalog
  if (databases.kind === 'file_scoped') throw new Error('a server database lives in one file')
  const { query } = await opened(engine, connectionIn(container, login), signal)
  const others = await query(databases.others, 'databases', signal)
  return [login.database, ...others.map(row => plainName(textOf(row, 'n', 'databases')))]
}

/** Sends every row of every database the login sees on a server. */
export async function serverRows(
  engine: Engine,
  container: string,
  login: ServerLogin,
  send: Send,
  signal: AbortSignal,
): Promise<void> {
  for (const database of await databaseNames(engine, container, login, signal)) {
    const conn = connectionIn(container, { ...login, database })
    await sendDatabase(engine, conn, database, send, signal)
  }
}

/**
 * What `work` reads on a server whose app stands still. The app may have been stopped while it held a table back, and
 * cannot give it back now: that is looked for before `work` and beside it, and refused as soon as it shows.
 */
export async function unlessLocked<T>(
  engine: Engine,
  container: string,
  login: ServerLogin,
  signal: AbortSignal,
  work: (signal: AbortSignal) => Promise<T>,
): Promise<T> {
  const over = new AbortController()
  const either = AbortSignal.any([signal, over.signal])
  const { run } = await opened(engine, connectionIn(container, login), either)
  const look = async (): Promise<void> => {
    if ((await run(SERVERS[login.engine].locks)).trim() !== '0')
      throw new Refused(
        'data_locked',
        'The app was in the middle of a change that locks a table, so its rows could not be read. Try again.',
      )
  }
  const looking = async (): Promise<never> => {
    for (;;) {
      await delay(ASK_AGAIN_MS, undefined, { signal: either })
      await look()
    }
  }
  await look()
  const steps = [work(either), looking()]
  try {
    return await Promise.race(steps)
  } finally {
    over.abort()
    await Promise.allSettled(steps)
  }
}

/**
 * One hash over every row of a server, whatever order it lists databases, tables, columns and rows in. The rows are counted
 * as they come (`row-sums.ts`) and never kept. Refuses when there is a table the login may not read: it could change unseen.
 */
export async function serverDigest(
  engine: Engine,
  container: string,
  login: ServerLogin,
  signal: AbortSignal,
): Promise<string> {
  const digest = createHash('sha256')
  for (const name of (await databaseNames(engine, container, login, signal)).sort()) {
    const conn = connectionIn(container, { ...login, database: name })
    const database = await opened(engine, conn, signal)
    const { graph } = await catalogOf(conn.engine, database, signal)
    if (graph.unreadableTables.size > 0)
      throw new Refused(
        'data_not_all_visible',
        'The database does not let the login of the lab read every table, so Kovo cannot check a copy of it.',
      )
    digest.update(JSON.stringify([name]))
    // MySQL lists the columns of a table in another order after a restart.
    const tables = [...graph.tables.keys()]
      .sort()
      .flatMap(table =>
        scanOf(graph, table, [...(graph.tables.get(table)?.columns.keys() ?? [])].sort()),
      )
    // A statement names its tables and columns, in the order of its rows' tags.
    const { sql } = DRIVERS[conn.engine]
    for (const { query } of selectStatements(sql, graph, tables, 'digest').statements) {
      const sums = new RowSums()
      await database.printed(
        query.sql,
        linesOf(row => sums.add(row)),
      )
      digest.update(JSON.stringify([query.sql, sums.result()]))
    }
  }
  return digest.digest('hex')
}

/** Has a server write down what it holds in memory, where its kind has a command for it. */
export async function flushServer(
  engine: Engine,
  container: string,
  login: ServerLogin,
  signal: AbortSignal,
): Promise<void> {
  const { flush } = SERVERS[login.engine]
  if (flush === null) return
  const { run } = await opened(engine, connectionIn(container, login), signal)
  await run(flush, 'write')
}

/** The folder a server says it keeps its data in. */
export async function serverDataFolder(
  engine: Engine,
  container: string,
  login: ServerLogin,
  signal: AbortSignal,
): Promise<string> {
  const { run } = await opened(engine, connectionIn(container, login), signal)
  return (await run(SERVERS[login.engine].dataFolder)).trim()
}

/** What SQLite keeps beside a database while it is open: committed rows may be in no other place. */
export const SQLITE_SIDE_FILES = ['-wal', '-journal'] as const

/**
 * Has SQLite finish what was cut off. Opened for writing once: the readers after it run side by side, and of several that open
 * a database with a write-ahead log at once, one may find it locked; without such a log none can.
 */
const SETTLE = 'SELECT count(*) FROM sqlite_schema; PRAGMA journal_mode = DELETE'

/** The SQLite database at `file` in a reader container, settled ({@link SETTLE}). */
async function settledSqlite(
  engine: Engine,
  reader: string,
  file: string,
  signal: AbortSignal,
): Promise<{ readonly conn: DbConnection; readonly run: (sql: string) => Promise<string> }> {
  const conn: DbConnection = { engine: 'sqlite', container: reader, file }
  const { run } = await opened(engine, conn, signal)
  await run(SETTLE, 'write')
  return { conn, run }
}

/** Sends every row of the SQLite database at `file` in a reader container, for the database the lab knows as `name`. */
export async function sqliteRows(
  engine: Engine,
  reader: string,
  file: string,
  name: string,
  send: Send,
  signal: AbortSignal,
): Promise<void> {
  const { conn } = await settledSqlite(engine, reader, file, signal)
  await sendDatabase(engine, conn, name, send, signal)
}

/**
 * What SQLite's own check says of a database. `not_checked`: the check needs something that only the app has, such as a sort
 * order the app registers for an index, so SQLite could not look at all of it and found nothing wrong in the rest.
 */
export type SqliteCheck = 'whole' | 'damaged' | 'not_checked'
const isSqliteCheck = (said: string): said is SqliteCheck =>
  said === 'whole' || said === 'damaged' || said === 'not_checked'

/**
 * Prints the {@link SqliteCheck} of the file named by `KOVO_SQLITE_FILE`, or by its argument (which Bun's `-e` drops).
 * SQLite's codes: 11 and 26 say that the file itself is broken or none of SQLite's, 1 that a statement cannot be run. Any
 * other is a fault of the reader and ends it. Where the check of the whole file cannot be run, each table is checked for itself.
 */
const CHECK = `
const { DatabaseSync } = require('node:sqlite')
const codeOf = err => err.errcode & 255
const saysDamaged = err => codeOf(err) === 11 || codeOf(err) === 26
const check = (db, of) => {
  try {
    const rows = db.prepare('PRAGMA integrity_check' + of).all()
    return rows.every(row => row.integrity_check === 'ok') ? 'whole' : 'damaged'
  } catch (err) {
    if (saysDamaged(err)) return 'damaged'
    if (codeOf(err) === 1) return 'not_checked'
    throw err
  }
}
const checked = file => {
  let db
  try {
    db = new DatabaseSync(file)
    db.exec('${SETTLE}')
  } catch (err) {
    if (saysDamaged(err)) return 'damaged'
    throw err
  }
  const whole = check(db, '')
  if (whole !== 'not_checked') return whole
  const tables = db.prepare("SELECT name FROM sqlite_schema WHERE type = 'table'").all()
  const each = tables.map(({ name }) => check(db, '("' + name.replaceAll('"', '""') + '")'))
  return each.includes('damaged') ? 'damaged' : 'not_checked'
}
const { env, argv } = process
console.log(checked(env.KOVO_SQLITE_FILE || argv[1]))`

/** What SQLite says of the database at `file` in a reader container. */
export async function sqliteCheckOf(
  engine: Pick<Engine, 'exec'>,
  reader: string,
  file: string,
  signal: AbortSignal,
): Promise<SqliteCheck> {
  const cmd = ['node', '--experimental-sqlite', '-e', CHECK, '--', file]
  const env = ['NODE_OPTIONS=', `KOVO_SQLITE_FILE=${file}`]
  const { exitCode, stdout } = await engine.exec(reader, { cmd, env }, signal)
  if (exitCode !== 0) throw new ClientEnded(exitCode)
  const said = stdout.trim()
  if (isSqliteCheck(said)) return said
  throw new Error('the check of a SQLite file gave no answer')
}
