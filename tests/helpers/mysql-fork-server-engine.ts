/**
 * The container engine boundary as a MySQL / MariaDB fork's isolation sees it (test helper, no Docker): it answers what
 * a real `mariadb:11.4` / `mysql:8.4.2` container answers to the adapter's argvs (`lab-fork-mysql-server.ts`) and
 * delegates every engine-generic verb (container / volume / network inspect + create + rm, `stat`, the volume-clone
 * `cp`, relay, sinkhole, fork app runs) to {@link pgForkEngine}, with each server's data volume at `/var/lib/mysql`.
 *
 *   - `inspect` of the admin-login format answers the server's env (`<PREFIX>_ROOT_PASSWORD` when `rootPassword`);
 *   - `<bin> --version` answers only the flavor's own binaries (`mariadb*` / `mysql*`), `cat /proc/1/cmdline` the
 *     scripted PID 1 argv (NUL-separated), `<server> [--defaults-*] --print-defaults` the `optionFiles` settings;
 *   - client `--execute=` reads answer `VERSION()` and the server variables, `mysqlx_socket` and the `persisted`
 *     settings (MySQL only: the read runs as SQL over in-memory `performance_schema` tables, which fail elsewhere, as
 *     on a real server), the write refusals the server runs (`writeRefusals`), the
 *     login's `CURRENT_USER()` and `SELECT` privilege, `mysql.user` / `mysql.role_edges` / `mysql.plugin` rows, the
 *     sibling `SCHEMATA` listing, and `SHOW CREATE USER` / `SHOW GRANTS` per account from `accounts`;
 *   - the dump exec, the `S_0` init container and the cloned servers (`kovo-lab-mys0init-` / `kovo-lab-forkmy-`) and
 *     their readiness probes succeed and are recorded; every client `--execute` SQL is recorded in `queries`.
 *
 * `answer(argv)` returns stdout for those argvs and `undefined` for anything else (a test's executor throws on it).
 */
import { mysqlRowLines } from './mysql-row-stream.ts'
import { DatabaseSync } from 'node:sqlite'
import { pgForkEngine } from './pg-fork-server-engine.ts'
import type {
  PgForkEngine,
  PgForkEngineHost,
  PgForkEnginePrimary,
} from './pg-fork-server-engine.ts'

export type MysqlForkFlavor = 'mariadb' | 'mysql'

/** One live account: `[User, Host, is_role]` plus its `SHOW CREATE USER` (null for a MariaDB role) and grants. */
export interface MysqlForkAccount {
  readonly user: string
  readonly host: string
  readonly role?: true
  readonly create?: string
  readonly grants?: readonly string[]
}

export const MYSQL_FORK_ENGINE_HOSTNAME = '8f9357d3cb34'
export const MYSQL_FORK_ENGINE_DATA_DIR = '/var/lib/mysql'

/** What the `S_0` restore server is started with after every live setting: in no replication group, and writable. */
export const S0_OWN_ARGS = [
  '--loose-group-replication-start-on-boot=OFF',
  ...['--loose-read-only=OFF', '--loose-super-read-only=OFF', '--loose-offline-mode=OFF'],
  ...['--loose-transaction-read-only=OFF', '--loose-innodb-read-only=OFF'],
]

/** A MySQL 8.4 `caching_sha2_password` hash as `print_identified_with_as_hex` prints it (binary bytes, hex). */
export const MYSQL_SHA2_HEX = `0x2441243030352413165A7E6C113F5432${'4E'.repeat(24)}`

/** The stock image's accounts (`<PREFIX>_USER=app`, `<PREFIX>_ROOT_PASSWORD`, `<PREFIX>_DATABASE=app`). */
export function stockAccounts(flavor: MysqlForkFlavor): MysqlForkAccount[] {
  const hash =
    flavor === 'mariadb'
      ? (who: string) => `IDENTIFIED BY PASSWORD '*${who.toUpperCase().padEnd(40, '0')}'`
      : () => `IDENTIFIED WITH 'caching_sha2_password' AS ${MYSQL_SHA2_HEX}`
  const user = (u: string, h: string, grants: string[]): MysqlForkAccount => ({
    user: u,
    host: h,
    create: `CREATE USER \`${u}\`@\`${h}\` ${hash(u)}`,
    grants,
  })
  // Engine-reserved locked accounts (a fresh data dir already holds them).
  const reserved =
    flavor === 'mariadb' ? ['mariadb.sys'] : ['mysql.infoschema', 'mysql.session', 'mysql.sys']
  const builtins = reserved.map(u => ({
    user: u,
    host: 'localhost',
    create: `CREATE USER \`${u}\`@\`localhost\` ACCOUNT LOCK PASSWORD EXPIRE`,
    grants: [`GRANT USAGE ON *.* TO \`${u}\`@\`localhost\``],
  }))
  return [
    ...builtins,
    user('root', 'localhost', [
      'GRANT ALL PRIVILEGES ON *.* TO `root`@`localhost` WITH GRANT OPTION',
    ]),
    user('root', '%', ['GRANT ALL PRIVILEGES ON *.* TO `root`@`%` WITH GRANT OPTION']),
    user('app', '%', [
      'GRANT USAGE ON *.* TO `app`@`%`',
      'GRANT ALL PRIVILEGES ON `app`.* TO `app`@`%`',
    ]),
  ]
}

/**
 * One global variable: its name, the value the server runs (`null`: SQL `NULL`), and where that came from. `saved` is
 * its `mysqld-auto.cnf` value (default: the running one; `null`: never saved), `source` its `VARIABLE_SOURCE`.
 */
export type MysqlForkSetting = readonly [
  name: string,
  running: string | null,
  origin?: { readonly saved?: string | null; readonly source: string },
]

/** The text of a `VARCHAR` cell cut to `bytes` at a whole character, as `performance_schema` stores a longer value. */
function cutText(text: string, bytes: number): string {
  let kept = ''
  for (const ch of text) {
    if (Buffer.byteLength(kept + ch) > bytes) break
    kept += ch
  }
  return kept
}

/** The write refusals a live server runs: every variable its flavor has, `OFF` unless told (`null`: not listed). */
export type MysqlForkWriteRefusals = Readonly<Record<string, string | null>>

function writeRefusalRows(flavor: MysqlForkFlavor, running: MysqlForkWriteRefusals): string[][] {
  const stock =
    flavor === 'mariadb'
      ? { read_only: 'OFF', transaction_read_only: 'OFF', tx_read_only: 'OFF' }
      : {
          offline_mode: 'OFF',
          read_only: 'OFF',
          super_read_only: 'OFF',
          transaction_read_only: 'OFF',
        }
  return Object.entries({ ...stock, ...running }).flatMap(([name, value]) =>
    value === null ? [] : [[name, value]],
  )
}

/** Run a `performance_schema` read over `settings`: `undefined` (a failed client) when it is no valid SQL there. */
function performanceSchemaRows(
  settings: readonly MysqlForkSetting[],
  sql: string,
): string[][] | undefined {
  const db = new DatabaseSync(':memory:')
  try {
    db.exec(`ATTACH ':memory:' AS performance_schema;
      CREATE TABLE performance_schema.global_variables (VARIABLE_NAME TEXT, VARIABLE_VALUE TEXT);
      CREATE TABLE performance_schema.variables_info (VARIABLE_NAME TEXT, VARIABLE_SOURCE TEXT);
      CREATE TABLE performance_schema.persisted_variables (VARIABLE_NAME TEXT, VARIABLE_VALUE TEXT);`)
    // SQLite's own HEX(NULL) is an empty string; MySQL's is NULL.
    db.function('HEX', value =>
      value === null ? null : Buffer.from(String(value)).toString('hex').toUpperCase(),
    )
    const insert = (table: string) =>
      db.prepare(`INSERT INTO performance_schema.${table} VALUES (?, ?)`)
    const [globals, info, persisted] = [
      insert('global_variables'),
      insert('variables_info'),
      insert('persisted_variables'),
    ]
    for (const [name, running, origin = { source: 'PERSISTED' }] of settings) {
      const value = running === null ? null : cutText(running, 1024)
      globals.run(name, value)
      info.run(name, origin.source)
      const saved = origin.saved === undefined ? value : origin.saved
      if (origin.saved !== null) persisted.run(name, saved)
    }
    const read = db.prepare(sql)
    return read.all().map(row => Object.values(row).map(cell => String(cell ?? 'NULL')))
  } catch {
    return undefined
  } finally {
    db.close()
  }
}

export interface MysqlForkEngine extends PgForkEngine {
  /** Every dump exec argv. */
  readonly mysqlDumps: string[][]
  /** Every MySQL-family `S_0` init container `run` argv. */
  readonly mysqlS0Inits: string[][]
  /** Every MySQL-family cloned server `run` argv. */
  readonly mysqlClones: string[][]
  /** Every client `--execute` SQL, in order. */
  readonly queries: string[]
}

const BINS: Readonly<Record<MysqlForkFlavor, readonly string[]>> = {
  mariadb: ['mariadb', 'mariadb-dump', 'mariadb-admin', 'mariadbd'],
  mysql: ['mysql', 'mysqldump', 'mysqladmin', 'mysqld'],
}

const nameOf = (argv: readonly string[]): string => argv[argv.indexOf('--name') + 1] ?? ''
const accountKey = (user: string, host: string): string => `\`${user}\`@\`${host}\``

export function mysqlForkEngine(input: {
  readonly network: string
  readonly servers: readonly PgForkEngineHost[]
  readonly flavor: MysqlForkFlavor
  readonly accounts?: readonly MysqlForkAccount[]
  /** The root password the server's env attests (`null`: none, the app login is the admin login). */
  readonly rootPassword?: string | null
  /** The login's own `CURRENT_USER()` (default `root@localhost` with a root password, else `app@%`). */
  readonly currentUser?: string
  /** The server's `@@hostname` (default {@link MYSQL_FORK_ENGINE_HOSTNAME}). */
  readonly hostname?: string
  /** PID 1's argv (default: the image's own server, no flags). */
  readonly cmdline?: readonly string[]
  /** The live option files' settings, as `--print-defaults` lists them (default: none), by the flags naming the files. */
  readonly optionFiles?: (fileFlags: readonly string[]) => readonly string[]
  /** The global variables `performance_schema` lists (`null`: a MySQL 5.7, which has no `SET PERSIST`; default: none). */
  readonly persisted?: readonly MysqlForkSetting[] | null
  /** `@@persisted_globals_load` (default `ON`). */
  readonly persistedGlobalsLoad?: 'ON' | 'OFF'
  /** The write refusals the server runs, however they were set (default: none). */
  readonly writeRefusals?: MysqlForkWriteRefusals
  /** Sibling databases the `SCHEMATA` listing answers (default `app2`). */
  readonly siblings?: readonly string[]
  readonly roleEdges?: readonly (readonly [string, string])[]
  readonly plugins?: readonly (readonly [string, string])[]
  readonly lowerCaseTableNames?: string
  readonly primary?: PgForkEnginePrimary
  readonly peers?: readonly PgForkEngineHost[]
  /** Stopped containers and the `info` host name, as {@link pgForkEngine} takes them. */
  readonly stopped?: readonly PgForkEngineHost[]
  readonly engineHost?: string
}): MysqlForkEngine {
  const { flavor } = input
  const pg = pgForkEngine({
    network: input.network,
    servers: input.servers.map(host => ({
      ...host,
      mounts: host.mounts ?? [
        {
          Type: 'volume',
          Name: `${host.container}-data`,
          Destination: MYSQL_FORK_ENGINE_DATA_DIR,
          RW: true,
        },
      ],
    })),
    primary: input.primary,
    peers: input.peers ?? [],
    stopped: input.stopped,
    engineHost: input.engineHost,
  })
  const engine: MysqlForkEngine = {
    ...pg,
    answer,
    mysqlDumps: [],
    mysqlS0Inits: [],
    mysqlClones: [],
    queries: [],
  }
  const rootPassword = input.rootPassword === undefined ? 'root_pw' : input.rootPassword
  const admin = rootPassword !== null
  const currentUser = input.currentUser ?? (admin ? 'root@localhost' : 'app@%')
  const accounts = input.accounts ?? stockAccounts(flavor)
  const prefix = flavor === 'mariadb' ? 'MARIADB' : 'MYSQL'
  // `mysql.role_edges`, `print_identified_with_as_hex` and the X plugin came with MySQL 8: naming one elsewhere fails.
  const mysql8 = flavor === 'mysql' && input.persisted !== null
  const version =
    flavor === 'mariadb' ? '11.4.2-MariaDB-ubu2404' : mysql8 ? '8.4.2' : '5.7.44'
  const socket = flavor === 'mariadb' ? '/run/mysqld/mysqld.sock' : '/var/run/mysqld/mysqld.sock'
  const isServer = (container: string): boolean =>
    input.servers.some(h => h.container === container)
  const rows = (lines: readonly (readonly string[])[]): string =>
    lines.map(cols => `${cols.join('\t')}\n`).join('')
  function statementsFor(sql: string): string | undefined {
    if (sql.includes('print_identified_with_as_hex') && !mysql8) return undefined
    const parts = sql.split('; ').filter(p => !p.startsWith('SET SESSION'))
    const out: string[] = []
    for (const part of parts) {
      const create = part.startsWith('SHOW CREATE USER ')
      const grants = part.startsWith('SHOW GRANTS FOR ')
      if (!create && !grants) return undefined
      const who = part.slice(create ? 'SHOW CREATE USER '.length : 'SHOW GRANTS FOR '.length)
      if (who === 'CURRENT_USER()') {
        const [user = '', host = ''] = currentUser.split('@')
        out.push(...(accounts.find(a => a.user === user && a.host === host)?.grants ?? []))
        continue
      }
      const account = accounts.find(a =>
        a.role ? `\`${a.user}\`` === who : accountKey(a.user, a.host) === who,
      )
      if (account === undefined) return undefined
      if (create) out.push(account.create ?? '')
      else out.push(...(account.grants ?? []))
    }
    return out.map(line => `${line}\n`).join('')
  }
  function query(sql: string): string | undefined {
    engine.queries.push(sql)
    if (
      sql === 'SELECT VERSION(), @@port, @@datadir, @@socket, @@lower_case_table_names, @@hostname'
    )
      return rows([
        [
          version,
          '3306',
          `${MYSQL_FORK_ENGINE_DATA_DIR}/`,
          socket,
          input.lowerCaseTableNames ?? '0',
          input.hostname ?? MYSQL_FORK_ENGINE_HOSTNAME,
        ],
      ])
    if (sql === "SHOW VARIABLES WHERE Variable_name = 'mysqlx_socket'")
      return mysql8 ? rows([['mysqlx_socket', '/var/run/mysqld/mysqlx.sock']]) : ''
    if (sql === "SHOW VARIABLES WHERE Variable_name = 'print_identified_with_as_hex'")
      return mysql8 ? rows([['print_identified_with_as_hex', 'OFF']]) : ''
    if (
      sql ===
      "SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = 'mysql' AND TABLE_NAME = 'role_edges'"
    )
      return mysql8 ? rows([['role_edges']]) : ''
    if (sql.startsWith("SHOW GLOBAL VARIABLES WHERE Variable_name IN ('read_only', "))
      return rows(writeRefusalRows(flavor, input.writeRefusals ?? {}))
    const saved = input.persisted === undefined ? [] : input.persisted
    const persisted = flavor === 'mysql' ? saved : null
    if (sql === "SHOW VARIABLES WHERE Variable_name = 'persisted_globals_load'")
      return persisted === null
        ? ''
        : rows([['persisted_globals_load', input.persistedGlobalsLoad ?? 'ON']])
    if (sql.startsWith('SELECT ') && sql.includes(' FROM performance_schema.')) {
      const read = persisted === null ? undefined : performanceSchemaRows(persisted, sql)
      return read === undefined ? undefined : rows(read)
    }
    if (sql.startsWith('SELECT CURRENT_USER(), (SELECT COUNT(*)'))
      return rows([[currentUser, admin ? '1' : '0']])
    if (sql === `SELECT User, Host, ${flavor === 'mariadb' ? 'is_role' : "'N'"} FROM mysql.user`)
      return rows(accounts.map(a => [a.user, a.role ? '' : a.host, a.role ? 'Y' : 'N']))
    if (sql === 'SELECT FROM_USER, FROM_HOST FROM mysql.role_edges')
      return mysql8 ? rows(input.roleEdges ?? []) : undefined
    if (sql === 'SELECT name, dl FROM mysql.plugin WHERE name IN (SELECT plugin FROM mysql.user)')
      return rows(input.plugins ?? [])
    if (sql.startsWith("SELECT JSON_OBJECT('n', SCHEMA_NAME)"))
      return mysqlRowLines((input.siblings ?? ['app2']).map(n => ({ n })))
    if (sql === 'SELECT CURRENT_USER(); SHOW GRANTS FOR CURRENT_USER()')
      return `${currentUser}\n${statementsFor('SHOW GRANTS FOR CURRENT_USER()') ?? ''}`
    return statementsFor(sql)
  }
  function answer(argv: readonly string[]): string | undefined {
    const [verb] = argv
    const target = argv.at(-1) ?? ''
    if (verb === 'inspect' && (argv[4] ?? '').startsWith('[{{json .Name}},{{json .Config.Env}}')) {
      if (!isServer(target)) return pg.answer(argv)
      const env = [`${prefix}_DATABASE=app`, `${prefix}_USER=app`, `${prefix}_PASSWORD=app_pw`]
      if (rootPassword !== null) env.push(`${prefix}_ROOT_PASSWORD=${rootPassword}`)
      return JSON.stringify([`/${target}`, env, '/', [], {}])
    }
    if (verb === 'exec' && argv.at(-1) === '--version' && isServer(argv.at(-3) ?? ''))
      return BINS[flavor].includes(argv.at(-2) ?? '')
        ? `${argv.at(-2)} Ver ${version}\n`
        : undefined
    if (verb === 'exec' && argv.includes('cat') && target === '/proc/1/cmdline')
      return `${(input.cmdline ?? [BINS[flavor][3] ?? '']).join('\u0000')}\u0000`
    if (verb === 'exec' && target === '--print-defaults' && isServer(argv[1] ?? '')) {
      const options = input.optionFiles?.(argv.slice(3, -1)) ?? []
      const listed = options.map(option => `${option} `).join('')
      return `${argv[2]} would have been started with the following arguments:\n${listed}\n`
    }
    const execute = argv.find(a => a.startsWith('--execute='))
    if (verb === 'exec' && execute !== undefined) return query(execute.slice('--execute='.length))
    if (verb === 'exec' && argv.includes('--databases')) {
      engine.mysqlDumps.push([...argv])
      return '-- dump\nCREATE DATABASE `app`;\n'
    }
    if (verb === 'run') {
      const name = nameOf(argv)
      if (name.startsWith('kovo-lab-mys0init-')) {
        if (flavor === 'mysql' && !mysql8 && argv.some(a => a.includes('X=--mysqlx')))
          throw new Error("[ERROR] unknown variable 'mysqlx=0'")
        engine.mysqlS0Inits.push([...argv])
        return ''
      }
      if (name.startsWith('kovo-lab-forkmy-')) {
        engine.mysqlClones.push([...argv])
        return ''
      }
    }
    if (verb === 'exec' && (argv[1] ?? '').startsWith('kovo-lab-forkmy-')) return ''
    return pg.answer(argv)
  }
  return engine
}
