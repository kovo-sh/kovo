/**
 * The MySQL / MariaDB {@link ClonedServerAdapter} of per-fork cloned servers (`layer: runtime`; the engine-agnostic
 * choreography lives in `lab-fork-cloned-server.ts`, registered beside PostgreSQL in `lab-fork-pg-route.ts`). One
 * implementation serves both connection tokens (`MYSQL_ADAPTER`, `MARIADB_ADAPTER`); the server's own `VERSION()`
 * attests its flavor, never the env prefix that named the connection.
 *
 *   - `inspectEngine`: through the admin login (`resolveAdminDbConnection`: `root` whenever `*_ROOT_PASSWORD` is
 *     attested, else the app login) the server's `VERSION()`, `@@port`, `@@datadir`, `@@socket` (and MySQL's
 *     `mysqlx_socket`), `@@lower_case_table_names` and `@@hostname`; the client / dump / admin binaries the image ships
 *     (`resolveMysqlFamilyBin`); the server binary and its own flags from PID 1's argv (`/proc/1/cmdline`, every flag
 *     the clone sets itself stripped); and every account's host: an account answering only some network spelling
 *     (`'app'@'172.18.%'`, an IP, a hostname) would admit different clients on the fork bridge, so it throws.
 *   - `stageS0`: every user database dumped (`--single-transaction --routines --triggers --events --hex-blob`) between
 *     the accounts (`pre-users.sql`: plugins, roles, `CREATE USER` with each live hash) and their grants
 *     (`post-grants.sql`, after the tables they name exist), then the bootstrap `root@localhost` set to its live
 *     authentication (or dropped). A non-admin login restores only the attested identities (`attested_identities`:
 *     their own `CURRENT_USER()` accounts, passwords and grants), never wider than live.
 *   - The `S_0` init container initialises a fresh data dir offline (`--network none`, `--skip-networking`, a `/tmp`
 *     socket), restores the three files in order and stops the server with `SIGTERM` (a clean InnoDB shutdown,
 *     exit 0 required; no SQL `SHUTDOWN` privilege involved).
 *   - Each clone serves `<server> <live flags> --datadir --port --bind-address=* --socket`, ready once the image's own
 *     admin tool answers `ping` over TCP.
 */
import { chmodSync, writeFileSync } from 'node:fs'
import { join, posix } from 'node:path'
import type { DbPlantExecutor } from './db-plant.ts'
import { authEnv } from './db-plant-read-session.ts'
import { resolveAdminDbConnection } from './lab-db-anchor.ts'
import { resolveMysqlFamilyBin } from './lab-db-mysql-client.ts'
import { expandServerSiblingDatabases } from './lab-db-server-siblings.ts'
import { assertPlainPath } from './lab-fork-cloned-server.ts'
import type {
  ClonedServerAdapter,
  ClonedServerEngineFacts,
  ClonedServerS0Restore,
  ClonedServerSpec,
  ForkIo,
} from './lab-fork-cloned-server.ts'
import {
  accountSource,
  mysqlAccountsSql,
  oneRow,
  plainValue,
  query,
} from './lab-fork-mysql-auth.ts'
import type {
  MysqlAccountSource,
  MysqlFlavor,
  MysqlLiveConnection,
  Run,
} from './lab-fork-mysql-auth.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

export type { MysqlLiveConnection } from './lab-fork-mysql-auth.ts'

/** What only a MySQL-family server attests about itself (the clone's restore and command need each). */
interface MysqlEngineFacts {
  readonly flavor: MysqlFlavor
  /** The admin login every read and the dump run through. */
  readonly login: MysqlLiveConnection
  readonly serverBin: string
  readonly clientBin: string
  readonly dumpBin: string
  readonly adminBin: string
  /** PID 1's own server flags, minus every flag the clone sets itself. */
  readonly passthroughArgs: readonly string[]
  readonly lowerCaseTableNames: '0' | '1' | '2'
  /** The live `@@socket`: the clone listens there too (its directory is the clone's own tmpfs). */
  readonly cloneSocket: string
  readonly accounts: MysqlAccountSource
}

/** One live MySQL / MariaDB server as the engine and the server itself attest it. */
export type MysqlServerSpec = ClonedServerSpec<MysqlLiveConnection, MysqlEngineFacts>

const PRE_USERS_TARGET = '/kovo-my-pre-users.sql'
const DUMP_TARGET = '/kovo-my-dump.sql'
const POST_GRANTS_TARGET = '/kovo-my-post-grants.sql'

/**
 * The init container's script (binaries, paths, flags ride `--env`, never spliced into the script; the live flags as
 * `KOVO_MYARG_<i>`): initialise the data dir offline, serve it on a `/tmp` socket only, restore the three files in
 * order, then `SIGTERM` the server and require its clean exit.
 */
const S0_RESTORE_SCRIPT = [
  'set -eu',
  'set --',
  'i=0',
  'while eval "[ -n \\"\\${KOVO_MYARG_$i+x}\\" ]"; do eval "set -- \\"\\$@\\" \\"\\$KOVO_MYARG_$i\\""; i=$((i+1)); done',
  'X=',
  'case "$KOVO_MYFLAVOR" in',
  '  mariadb)',
  '    if command -v mariadb-install-db >/dev/null 2>&1; then I=mariadb-install-db; else I=mysql_install_db; fi',
  '    "$I" "$@" --datadir="$KOVO_MYDATA" --lower-case-table-names="$KOVO_MYLCTN" \\',
  '      --auth-root-authentication-method=normal --skip-test-db >/dev/null ;;',
  '  mysql)',
  '    X=--mysqlx=0',
  '    "$KOVO_MYSERVER" "$@" --initialize-insecure --datadir="$KOVO_MYDATA" --lower-case-table-names="$KOVO_MYLCTN" ;;',
  '  *) exit 64 ;;',
  'esac',
  '"$KOVO_MYSERVER" "$@" --datadir="$KOVO_MYDATA" --lower-case-table-names="$KOVO_MYLCTN" --skip-networking $X \\',
  '  --skip-log-bin --socket=/tmp/kovo-s0.sock --pid-file=/tmp/kovo-s0.pid --tmpdir=/tmp &',
  'PID=$!',
  'until "$KOVO_MYADMIN" --socket=/tmp/kovo-s0.sock ping >/dev/null 2>&1; do kill -0 "$PID"; sleep 0.2; done',
  `for f in ${PRE_USERS_TARGET} ${DUMP_TARGET} ${POST_GRANTS_TARGET}; do`,
  '  "$KOVO_MYCLIENT" --socket=/tmp/kovo-s0.sock --user=root < "$f"',
  'done',
  'kill -TERM "$PID"',
  'wait "$PID"',
].join('\n')

/** PID 1 argv0 basenames that are the server itself (its flags then ride to the clone). */
const SERVER_BINS: Readonly<Record<MysqlFlavor, readonly string[]>> = {
  mariadb: ['mariadbd', 'mysqld'],
  mysql: ['mysqld'],
}

/** Server flags the clone sets itself (or that name a live-only path): stripped from PID 1's argv. */
// @syntactic-regex: wire-grammar MySQL mysqld / mariadbd command-line option names — argv grammar, never a semantic classification
const CLONE_OWNED_FLAGS = new Set([
  'user',
  'datadir',
  'port',
  'socket',
  'pid-file',
  'bind-address',
  'skip-networking',
  'init-file',
  'tmpdir',
  'log-error',
  'general-log-file',
  'slow-query-log-file',
])
/** Their short spellings (`-u` user, `-h` datadir, `-P` port), each taking a value. */
const CLONE_OWNED_SHORT = ['-u', '-h', '-P']

/** PID 1's argv minus every flag the clone owns (`--flag=v`, `--flag v`, `-xv`, `-x v`; `_` spells `-` too). */
function cloneServerArgs(args: readonly string[]): string[] {
  const kept: string[] = []
  for (let at = 0; at < args.length; at++) {
    const arg = args[at] ?? ''
    const next = args[at + 1]
    const takesNext = next !== undefined && !next.startsWith('-')
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=')
      const name = (eq < 0 ? arg.slice(2) : arg.slice(2, eq)).replaceAll('_', '-')
      if (!CLONE_OWNED_FLAGS.has(name)) kept.push(arg)
      else if (eq < 0 && name !== 'skip-networking' && takesNext) at++
      continue
    }
    const short = CLONE_OWNED_SHORT.find(flag => arg.startsWith(flag))
    if (short === undefined) kept.push(arg)
    else if (arg === short && takesNext) at++
  }
  return kept
}

/** The server binary and its own flags: PID 1 when it is the server, else the image's first answering binary. */
async function serverProcess(
  run: Run,
  container: string,
  flavor: MysqlFlavor,
): Promise<{ readonly serverBin: string; readonly passthroughArgs: readonly string[] }> {
  const argv = (await run(['exec', container, 'cat', '/proc/1/cmdline'])).split('\u0000')
  if (argv.at(-1) === '') argv.pop()
  const [argv0 = '', ...rest] = argv
  if (SERVER_BINS[flavor].includes(posix.basename(argv0)))
    return { serverBin: argv0, passthroughArgs: cloneServerArgs(rest) }
  const absent: string[] = []
  for (const bin of SERVER_BINS[flavor]) {
    try {
      await run(['exec', container, bin, '--version'])
      return { serverBin: bin, passthroughArgs: [] }
    } catch (err) {
      absent.push(`${bin}: ${err instanceof Error ? err.message : String(err)}`)
    }
  }
  throw new Error(`lab fork mysql: no server binary in ${container} (${absent.join('; ')})`)
}

/** The server's own settings, binaries, flags and accounts; any odd answer throws. */
async function inspectMysqlEngine(input: {
  readonly exec: DbPlantExecutor
  readonly live: MysqlLiveConnection
  readonly run: Run
  readonly signal: AbortSignal
}): Promise<ClonedServerEngineFacts<MysqlEngineFacts>> {
  const { exec, live, run, signal } = input
  const admin = await resolveAdminDbConnection(live, exec, signal)
  if (admin.kind === 'refused')
    throw new Error(`lab fork mysql: admin login of ${live.container} refused: ${admin.detail}`)
  const login: MysqlLiveConnection = { ...admin.conn, engine: live.engine }
  const bin = (kind: 'client' | 'dump' | 'admin'): Promise<string> =>
    resolveMysqlFamilyBin(exec, live.container, live.engine, kind, signal)
  const [clientBin, dumpBin, adminBin] = [
    await bin('client'),
    await bin('dump'),
    await bin('admin'),
  ]
  const factsSql =
    'SELECT VERSION(), @@port, @@datadir, @@socket, @@lower_case_table_names, @@hostname'
  const [version = '', portText = '', datadir = '', socket = '', lctn = '', hostname = ''] =
    await oneRow(run, login, clientBin, factsSql, 6)
  const port = Number(portText)
  if (!Number.isInteger(port) || port < 1 || port > 65535 || String(port) !== portText)
    throw new Error(`lab fork mysql: @@port answered ${JSON.stringify(portText)}`)
  if (lctn !== '0' && lctn !== '1' && lctn !== '2')
    throw new Error(`lab fork mysql: @@lower_case_table_names answered ${JSON.stringify(lctn)}`)
  const flavor: MysqlFlavor = version.toLowerCase().includes('mariadb') ? 'mariadb' : 'mysql'
  const trimmed = datadir.length > 1 && datadir.endsWith('/') ? datadir.slice(0, -1) : datadir
  const dataDirectory = assertPlainPath(trimmed, 'data directory')
  const sockets = [socket]
  if (flavor === 'mysql') {
    const xSql = "SHOW VARIABLES WHERE Variable_name = 'mysqlx_socket'"
    for (const [, xSocket = ''] of await query(run, login, clientBin, xSql))
      if (xSocket !== '') sockets.push(xSocket)
  }
  const socketDirs = [
    ...new Set(sockets.map(path => posix.dirname(assertPlainPath(path, 'socket')))),
  ]
  const { serverBin, passthroughArgs } = await serverProcess(run, live.container, flavor)
  const accounts = await accountSource(run, { login, clientBin, flavor, hostname })
  const facts: MysqlEngineFacts = {
    flavor,
    login,
    serverBin,
    clientBin,
    dumpBin,
    adminBin,
    passthroughArgs: passthroughArgs.map(arg => plainValue(arg, 'server flag')),
    lowerCaseTableNames: lctn,
    cloneSocket: socket,
    accounts,
  }
  return { port, dataDirectory, socketDirs, facts }
}

/**
 * Every user database of the server (sorted): the live members' own (the image env's database) and the siblings the
 * engine catalog lists beside them (system schemas excluded there, `lab-db-server-siblings.ts`).
 */
async function userDatabases(
  exec: DbPlantExecutor,
  members: readonly MysqlLiveConnection[],
  signal: AbortSignal,
): Promise<string[]> {
  const { conns, gaps } = await expandServerSiblingDatabases(members, exec, signal)
  if (gaps.length > 0) throw new Error(`lab fork mysql: database listing gaps: ${gaps.join('; ')}`)
  const names = new Set<string>()
  for (const conn of conns) {
    if (conn.engine === 'sqlite') continue
    const db = conn.database
    if (db === '' || db.startsWith('-'))
      throw new Error(`lab fork mysql: database name ${JSON.stringify(db)} is not dumpable`)
    names.add(db)
  }
  return [...names].sort()
}

/**
 * Stage the user databases' dump between the accounts and their grants (module doc); every identity must be on the
 * spec's server. The files are `0644` for the init uid (the `0700` staging dir stays private).
 */
async function stageMysqlS0(
  io: ForkIo,
  input: {
    readonly spec: MysqlServerSpec
    readonly identities: readonly MysqlLiveConnection[]
    readonly stagingDir: string
    readonly signal: AbortSignal
  },
): Promise<ClonedServerS0Restore> {
  const { spec, identities, stagingDir, signal } = input
  for (const identity of identities)
    if (identity.container !== spec.live.container)
      throw new Error(`lab fork mysql: identity ${identity.user} is not on ${spec.live.container}`)
  const run: Run = argv => {
    assertSandboxRuleArgv(argv, 'lab')
    return io.exec.run(argv, signal)
  }
  const databases = await userDatabases(io.exec, [spec.live, ...identities], signal)
  const { login } = spec
  const dumpArgv = [
    ...['exec', ...authEnv(login.auth, 'MYSQL_PWD'), login.container, spec.dumpBin],
    ...[`--user=${login.user}`, '--single-transaction', '--routines', '--triggers', '--events'],
    ...['--hex-blob', '--no-tablespaces'],
    ...(spec.flavor === 'mysql' ? ['--set-gtid-purged=OFF'] : []),
    ...['--databases', ...databases],
  ]
  const dump = databases.length === 0 ? '' : await run(dumpArgv)
  const sql = await mysqlAccountsSql(run, spec, spec.accounts, identities)
  const statements = (lines: readonly string[]): string =>
    `SET NAMES utf8mb4;\n${lines.join('\n')}\n`
  const files = [
    {
      name: 'pre-users.sql',
      target: PRE_USERS_TARGET,
      text: statements(sql.preUsers),
    },
    { name: 'dump.sql', target: DUMP_TARGET, text: dump },
    { name: 'post-grants.sql', target: POST_GRANTS_TARGET, text: statements(sql.postGrants) },
  ].map(({ name, target, text }) => {
    const file = assertPlainPath(join(stagingDir, name), `S_0 ${name}`)
    writeFileSync(file, text)
    chmodSync(file, 0o644)
    return { source: file, target }
  })
  return {
    env: [
      `KOVO_MYFLAVOR=${spec.flavor}`,
      `KOVO_MYSERVER=${spec.serverBin}`,
      `KOVO_MYCLIENT=${spec.clientBin}`,
      `KOVO_MYADMIN=${spec.adminBin}`,
      `KOVO_MYDATA=${spec.dataDirectory}`,
      `KOVO_MYLCTN=${spec.lowerCaseTableNames}`,
      ...spec.passthroughArgs.map((arg, at) => `KOVO_MYARG_${at}=${arg}`),
    ],
    files,
    script: S0_RESTORE_SCRIPT,
  }
}

/** The MySQL-family adapter for one connection token (every name, label and argv byte-stable). */
function mysqlFamilyAdapter(
  engine: MysqlLiveConnection['engine'],
): ClonedServerAdapter<MysqlLiveConnection, MysqlEngineFacts> {
  return {
    engine,
    packagedSocketDirs: ['/var/run/mysqld', '/run/mysqld'],
    names: {
      s0Volume: 'kovo-lab-mys0-',
      s0Init: 'kovo-lab-mys0init-',
      s0Staging: 'mysql-fork-s0-',
      s0Role: 'mysql-s0',
      cloneVolume: 'kovo-lab-forkmyvol-',
      clone: 'kovo-lab-forkmy-',
      cloneRole: 'fork-mysql',
    },
    liveOf: conn => ({ ...conn, engine }),
    inspectEngine: inspectMysqlEngine,
    stageS0: stageMysqlS0,
    serverCommand: spec => ({
      entrypoint: spec.serverBin,
      args: [
        ...spec.passthroughArgs,
        `--datadir=${spec.dataDirectory}`,
        `--lower-case-table-names=${spec.lowerCaseTableNames}`,
        `--port=${spec.port}`,
        '--bind-address=*',
        `--socket=${spec.cloneSocket}`,
        '--pid-file=/tmp/kovo-mysqld.pid',
        '--tmpdir=/tmp',
      ],
    }),
    readinessProbe: (container, spec) => [
      ...['exec', container, spec.adminBin, 'ping', '--protocol=TCP'],
      ...['-h127.0.0.1', `-P${spec.port}`],
    ],
  }
}

/** The cloned-server adapter of `mysql` connections (a MariaDB server answering the `MYSQL_*` alias included). */
export const MYSQL_ADAPTER = mysqlFamilyAdapter('mysql')
/** The cloned-server adapter of `mariadb` connections. */
export const MARIADB_ADAPTER = mysqlFamilyAdapter('mariadb')
