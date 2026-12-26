/**
 * The MySQL / MariaDB {@link ClonedServerAdapter} of per-fork cloned servers (`layer: runtime`; the engine-agnostic
 * choreography lives in `lab-fork-cloned-server.ts`, registered beside PostgreSQL in `lab-fork-pg-route.ts`). One
 * implementation serves both connection tokens (`MYSQL_ADAPTER`, `MARIADB_ADAPTER`); the server's own `VERSION()`
 * attests its flavor, never the env prefix that named the connection.
 *
 *   - `inspectEngine`: through the admin login (`resolveAdminDbConnection`: `root` whenever `*_ROOT_PASSWORD` is
 *     attested, else the app login) the server's `VERSION()`, `@@port`, `@@datadir`, `@@socket` (and MySQL's
 *     `mysqlx_socket`), `@@lower_case_table_names` and `@@hostname`; the client / dump / admin binaries the image ships
 *     (`resolveMysqlFamilyBin`); the server binary, its option files' settings
 *     (`--print-defaults`), its own flags (`lab-fork-live-primary.ts`) and, last, its `SET PERSIST` settings
 *     (`persistedArgs`), all through one filter (`cloneBootArgs`: every flag the clone sets itself stripped); the write
 *     refusals it runs right now, however they were set (`runningWriteRefusals`); and every account's host: an
 *     account answering only some network spelling (`'app'@'172.18.%'`, an IP, a hostname) would admit
 *     different clients on the fork bridge, so it throws.
 *   - `stageS0`: every user database dumped (`--single-transaction --routines --triggers --events --hex-blob`) between
 *     the accounts (`pre-users.sql`: plugins, roles, `CREATE USER` with each live hash) and their grants
 *     (`post-grants.sql`, after the tables they name exist), then the bootstrap `root@localhost` set to its live
 *     authentication (or dropped). A non-admin login restores only the attested identities (`attested_identities`:
 *     their own `CURRENT_USER()` accounts, passwords and grants), never wider than live.
 *   - The `S_0` init container initialises a fresh data dir offline (`--network none`, `--skip-networking`, a `/tmp`
 *     socket), writable whatever the live server is (`S0_WRITABLE_ARGS`), restores the three files in order and stops the server with `SIGTERM` (a clean InnoDB shutdown,
 *     exit 0 required; no SQL `SHUTDOWN` privilege involved).
 *   - A warm reset replays the same kind of dump, taken once of the running clone when its app is healthy, into the clone's
 *     own data directory (`RESET_SQL`; `S_0` never holds one). It drops and recreates every table, view, routine, trigger
 *     and event it holds, rows and `AUTO_INCREMENT` included, and never a database (an attested app login may not create
 *     one). A table a round created stays, and the caller's re-read digest then discards the fork.
 *   - Each clone is as read-only as the live server runs (its init file, `RUNNING_SQL`), but a member of no
 *     replication group (`STANDALONE_ARGS`). It serves `<server> --no-defaults <live flags> --init-file
 *     --datadir --port --bind-address=* --socket`, ready once the image's own admin tool answers `ping` over TCP.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { chmodSync, writeFileSync } from 'node:fs'
import { join, posix } from 'node:path'
import type { DbPlantExecutor } from './db-plant.ts'
import { passwordEnv } from './db-engine/stream.ts'
import {
  expandServerSiblingDatabases,
  resolveAdminDbConnection,
  unlistedGaps,
} from './lab-db-anchor.ts'
import { resolveMysqlFamilyBin } from './db-engine/mysql-mariadb.ts'
import { snapshotLivePrimary, type LivePrimarySnapshot } from './lab-fork-live-primary.ts'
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
  hexCell,
  literal,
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
import type { WarmPodJournalPolicy } from './lab-fork-warm-pod.ts'
import type { ClonedServerResetInput } from './lab-fork-warm-reset.ts'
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
  /** The live option files' settings, PID 1's own flags, then `SET PERSIST` ones, minus the live-only ones ({@link cloneBootArgs}). */
  readonly passthroughArgs: readonly string[]
  /** The write refusals the live server runs, whatever its settings say: the clone's init file ({@link runningWriteRefusals}). */
  readonly writeRefusalSql: readonly string[]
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
/** The clone's `--init-file`, in the `S_0` data dir: run after its plugins load and before it admits any client. */
const RUNNING_SQL = 'kovo-running.sql'
/** The post-boot dump a warm reset replays, in the clone's data dir (a plain file there is no database to the server). */
const RESET_SQL = 'kovo-post-boot-reset.sql'

/**
 * The init container's script (binaries, paths, flags ride `--env`, never spliced into the script; the live flags as
 * `KOVO_MYARG_<i>`): initialise the data dir offline, serve it on a `/tmp` socket only, restore the three files in
 * order, then `SIGTERM` the server and require its clean exit. MySQL's `--initialize` loads no plugin, so it would refuse
 * the settings of one the live flags load: only that step takes them `loose-`. The restore server right after it loads
 * those plugins and takes every flag as given, so a setting the clone could not honour ends the restore, by name.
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
  // `mariadb-install-db` splits its arguments on spaces: a setting holding one reaches its server in an option file.
  '    (',
  '      echo "[server]" > /tmp/kovo-s0.cnf',
  '      n=$#',
  '      while [ "$n" -gt 0 ]; do',
  '        a=$1; shift; n=$((n-1))',
  '        case "$a" in',
  `          *" "*) printf "%s\\n" "$a" | sed 's/^--//; s/[\\\\"]/\\\\&/g; s/=\\(.*\\)$/="\\1"/' >> /tmp/kovo-s0.cnf ;;`,
  '          *) set -- "$@" "$a" ;;',
  '        esac',
  '      done',
  '      "$I" --defaults-file=/tmp/kovo-s0.cnf "$@" --datadir="$KOVO_MYDATA" --lower-case-table-names="$KOVO_MYLCTN" \\',
  '        --auth-root-authentication-method=normal --skip-test-db >/dev/null',
  '    ) ;;',
  '  mysql)',
  '    X=--loose-mysqlx=0',
  '    (',
  '      n=$#',
  '      while [ "$n" -gt 0 ]; do',
  '        a=$1; shift; n=$((n-1))',
  '        case "$a" in --loose[-_]*) ;; --*) a="--loose-${a#--}" ;; esac',
  '        set -- "$@" "$a"',
  '      done',
  '      "$KOVO_MYSERVER" --no-defaults "$@" --initialize-insecure --datadir="$KOVO_MYDATA" --lower-case-table-names="$KOVO_MYLCTN"',
  '    ) ;;',
  '  *) exit 64 ;;',
  'esac',
  '"$KOVO_MYSERVER" --no-defaults "$@" --datadir="$KOVO_MYDATA" --lower-case-table-names="$KOVO_MYLCTN" --skip-networking $X \\',
  '  --skip-log-bin --socket=/tmp/kovo-s0.sock --pid-file=/tmp/kovo-s0.pid --tmpdir=/tmp &',
  'PID=$!',
  'until "$KOVO_MYADMIN" --socket=/tmp/kovo-s0.sock ping >/dev/null 2>&1; do kill -0 "$PID"; sleep 0.2; done',
  `for f in ${PRE_USERS_TARGET} ${DUMP_TARGET} ${POST_GRANTS_TARGET}; do`,
  '  "$KOVO_MYCLIENT" --socket=/tmp/kovo-s0.sock --user=root < "$f"',
  'done',
  'kill -TERM "$PID"',
  'wait "$PID"',
  `printf '%s\\n' "$KOVO_MYRUNNING" > "$KOVO_MYDATA/${RUNNING_SQL}"`,
].join('\n')

/** PID 1 argv0 basenames that are the server itself (`lab-fork-live-primary.ts` refuses any other PID 1). */
const SERVER_BINS: Readonly<Record<MysqlFlavor, readonly string[]>> = {
  mariadb: ['mariadbd', 'mysqld'],
  mysql: ['mysqld'],
}

/** Server flags the clone sets itself, or that name a file only the live server mounts: stripped from the live ones. */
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
  // The clone's statement journal (`STATEMENT_JOURNAL_ARGS`): never the live server's logging.
  'general-log',
  'general-log-file',
  'log-output',
  'sql-log-off',
  'slow-query-log-file',
  'no-defaults',
  'defaults-file',
  'defaults-extra-file',
  'defaults-group-suffix',
  'ssl-ca',
  'ssl-capath',
  'ssl-cert',
  'ssl-key',
  'ssl-crl',
  'ssl-crlpath',
  // Every fork server boots writable: a plugin that writes on load fails under `transaction-read-only`. The clone's
  // init file then sets what the live server runs.
  'read-only',
  'super-read-only',
  'offline-mode',
  'transaction-read-only',
])
/** Their short spellings (`-u` user, `-h` datadir, `-P` port), each taking a value. */
const CLONE_OWNED_SHORT = ['-u', '-h', '-P']

/**
 * Group Replication's own option namespace: its settings name live peers no fork reaches, and a server that got the
 * plugin from `INSTALL PLUGIN` (a fresh data dir has none) would refuse to start on them.
 */
// @syntactic-regex: wire-grammar MySQL plugin option namespace — argv grammar, never a semantic classification
const GROUP_MEMBER_NAMESPACE = 'group-replication-'

/**
 * Every fork server (the `S_0` restore's and the clone) stands alone: a configured group plugin starts on boot unless
 * told not to. No other replication setting needs one: a fresh data dir holds no replication channel to start.
 */
const STANDALONE_ARGS = ['--loose-group-replication-start-on-boot=OFF'] as const

/**
 * The clone's statement journal (`lab-fork-statement-journal.ts`): the server's own `mysql.general_log` TABLE. Every
 * logging option is clone-owned (the live spelling is dropped) and these follow the live arguments, so the last value
 * wins whatever `skip-` / `enable-` spelling a live flag used; no account holds a per-user default of either.
 */
const STATEMENT_JOURNAL_ARGS = ['--general-log=ON', '--log-output=TABLE'] as const

/**
 * The `S_0` restore server takes writes whatever the live one refuses: these follow the live arguments, and the last
 * value of an option wins in any spelling (`skip-`, `enable-`). The clone's init file has the last word there.
 * `loose-`: a flavor or version without one of them ignores it.
 */
const S0_WRITABLE_ARGS = [
  '--loose-read-only=OFF',
  '--loose-super-read-only=OFF',
  '--loose-offline-mode=OFF',
  '--loose-transaction-read-only=OFF',
  '--loose-innodb-read-only=OFF',
] as const

/** A long option's name as the server resolves it: `_` spells `-`, and `loose-` only softens an unknown name. */
function optionName(arg: string): string {
  const eq = arg.indexOf('=')
  const name = (eq < 0 ? arg.slice(2) : arg.slice(2, eq)).replaceAll('_', '-')
  return name.startsWith('loose-') ? name.slice('loose-'.length) : name
}

/** `args` minus every flag the clone owns (`--flag=v`, `--flag v`, `-xv`, `-x v`) and every group member's setting. */
function withoutLiveOnlyArgs(args: readonly string[]): string[] {
  const kept: string[] = []
  for (let at = 0; at < args.length; at++) {
    const arg = args[at] ?? ''
    const next = args[at + 1]
    const takesNext = next !== undefined && !next.startsWith('-')
    if (arg.startsWith('--')) {
      const name = optionName(arg)
      if (!CLONE_OWNED_FLAGS.has(name) && !name.startsWith(GROUP_MEMBER_NAMESPACE)) kept.push(arg)
      else if (!arg.includes('=') && name !== 'skip-networking' && takesNext) at++
      continue
    }
    const short = CLONE_OWNED_SHORT.find(flag => arg.startsWith(flag))
    if (short === undefined) kept.push(arg)
    else if (arg === short && takesNext) at++
  }
  return kept
}

/**
 * The ONE path from the live server's settings to a fork server's arguments, whichever source they came from: its
 * option files and command line (`started`), then its `SET PERSIST` settings (`persisted`), which win. Every persisted one
 * is live ({@link persistedArgs}), so a fork server that does not know its name (a component or plugin installed in the
 * live data dir, a variable with no command-line form) refuses to start on it: never softened to `loose-`, which would
 * drop it with a warning.
 */
function cloneBootArgs(live: {
  readonly started: readonly string[]
  readonly persisted: readonly string[]
}): string[] {
  return [
    ...withoutLiveOnlyArgs(live.started).map(arg => plainValue(arg, 'server flag')),
    ...withoutLiveOnlyArgs(live.persisted),
  ]
}

/** Leading options naming the option files a server reads (the server itself accepts them nowhere else). */
const isOptionFileFlag = (arg: string): boolean =>
  arg === '--no-defaults' || arg.startsWith('--defaults-')

/**
 * The settings of every option file the live server reads (`my.cnf`, its `conf.d` includes, `--defaults-file`), as the
 * server's own `--print-defaults` lists them: one line of space-joined `--name[=value]`, so a value may hold spaces and
 * only ` --` starts the next one. A piece that is no option (a value holding ` -- `) throws, never half a setting.
 */
async function optionFileArgs(
  run: Run,
  container: string,
  { serverBin, args }: LivePrimarySnapshot,
): Promise<string[]> {
  const other = args.findIndex(arg => !isOptionFileFlag(arg))
  const fileFlags = other < 0 ? args : args.slice(0, other)
  const out = await run(['exec', container, serverBin, ...fileFlags, '--print-defaults'])
  const [header = '', line, ...rest] = out.split('\n')
  if (!header.endsWith(' would have been started with the following arguments:'))
    throw new Error(`lab fork mysql: --print-defaults answered ${JSON.stringify(header)}`)
  if (line === undefined || rest.some(more => more !== ''))
    throw new Error('lab fork mysql: --print-defaults listed no single line of options')
  if (line.trim() === '') return []
  // Each option is printed with one trailing space.
  const [before, ...options] = ` ${line.endsWith(' ') ? line.slice(0, -1) : line}`.split(' --')
  if (before !== '' || options.some(option => option === '' || option.startsWith(' ')))
    throw new Error('lab fork mysql: --print-defaults options are ambiguous')
  return options.map(option => `--${option}`)
}

/** `performance_schema`'s `VARIABLE_VALUE` width: a longer value is cut there, at a whole character. */
const VARIABLE_VALUE_COLUMN_BYTES = 1024
/** The longest UTF-8 character: a cut value is at most one byte less than it short of the column. */
const UTF8_CHARACTER_BYTES = 4
/** The longest value that is certainly whole. */
const WHOLE_VALUE_BYTES = VARIABLE_VALUE_COLUMN_BYTES - UTF8_CHARACTER_BYTES

/**
 * Every setting saved with `SET PERSIST` (MySQL 8's `<datadir>/mysqld-auto.cnf`, which the server applies over its
 * option files and command line and `--print-defaults` never lists), at the value the live server RUNS:
 * `VARIABLE_SOURCE` says `PERSISTED` only after a restart (`DYNAMIC` until then), and a value saved with `PERSIST_ONLY`
 * or under `persisted_globals_load=OFF` is not live. Values are read as hex (they may hold tabs and line breaks); an SQL
 * `NULL` one is no setting. A server without `persisted_globals_load` (MariaDB, MySQL 5.7) has no such settings.
 */
async function persistedArgs(
  run: Run,
  login: MysqlLiveConnection,
  clientBin: string,
): Promise<string[]> {
  const supportSql = "SHOW VARIABLES WHERE Variable_name = 'persisted_globals_load'"
  if ((await query(run, login, clientBin, supportSql)).length === 0) return []
  const sql =
    'SELECT g.VARIABLE_NAME, HEX(g.VARIABLE_VALUE) FROM performance_schema.global_variables g ' +
    'JOIN performance_schema.variables_info i ON i.VARIABLE_NAME = g.VARIABLE_NAME ' +
    "WHERE i.VARIABLE_SOURCE = 'PERSISTED' " +
    'OR g.VARIABLE_NAME IN (SELECT VARIABLE_NAME FROM performance_schema.persisted_variables) ' +
    'ORDER BY g.VARIABLE_NAME'
  const args: string[] = []
  for (const row of await query(run, login, clientBin, sql)) {
    const [name = '', cell = ''] = row
    if (row.length !== 2 || name === '')
      throw new Error(`lab fork mysql: persisted setting ${JSON.stringify(row)} is not whole`)
    const value = hexCell(cell, `persisted setting ${name}`)
    if (value === null) continue
    // An argument holds any character but NUL.
    if (Buffer.byteLength(value) > WHOLE_VALUE_BYTES || value.includes('\u0000'))
      throw new Error(`lab fork mysql: persisted setting ${name} is not whole`)
    args.push(`--${name}=${value}`)
  }
  return args
}

/**
 * The write refusals the live server RUNS, as the statements that set them: `SET GLOBAL` (an operator, a failover
 * manager) changes them without touching an option file, a flag or `mysqld-auto.cnf`, in either direction. Each is set
 * under the name the server lists it by (MariaDB has no `super_read_only` or `offline_mode`, an older server only
 * `tx_read_only`), so the same binary knows it. A server that does not say whether it takes writes throws.
 */
async function runningWriteRefusals(
  run: Run,
  login: MysqlLiveConnection,
  clientBin: string,
): Promise<string[]> {
  const sql =
    'SHOW GLOBAL VARIABLES WHERE Variable_name IN ' +
    "('read_only', 'super_read_only', 'offline_mode', 'transaction_read_only', 'tx_read_only')"
  const running = new Map<string, string>()
  for (const row of await query(run, login, clientBin, sql)) {
    const [name = '', value = ''] = row
    if (row.length !== 2 || name === '' || value === '')
      throw new Error(`lab fork mysql: running setting ${JSON.stringify(row)} is not whole`)
    running.set(name, value)
  }
  if (!running.has('read_only'))
    throw new Error('lab fork mysql: the server lists no running read_only')
  if (!running.has('transaction_read_only') && !running.has('tx_read_only'))
    throw new Error('lab fork mysql: the server lists no running transaction_read_only')
  return [...running].map(([name, value]) => `SET GLOBAL ${name} = ${literal(value)};`)
}

/**
 * The login the server's settings are read through. An app login is no admin: the clone then holds only what it sees,
 * and a privileged read the server refuses it is handled where it is made.
 */
async function engineLogin(
  exec: DbPlantExecutor,
  live: MysqlLiveConnection,
  signal: AbortSignal,
): Promise<MysqlLiveConnection> {
  const admin = await resolveAdminDbConnection(live, exec, signal)
  switch (admin.kind) {
    case 'admin':
    case 'app_login_only':
      return { ...admin.conn, engine: live.engine }
    case 'refused':
      throw new Error(`lab fork mysql: admin login of ${live.container} refused: ${admin.detail}`)
    default:
      return assertNever(admin, 'AdminDbLogin')
  }
}

/** The server's own settings, binaries, flags and accounts; any odd answer throws. */
async function inspectMysqlEngine(input: {
  readonly exec: DbPlantExecutor
  readonly live: MysqlLiveConnection
  readonly run: Run
  readonly signal: AbortSignal
}): Promise<ClonedServerEngineFacts<MysqlEngineFacts>> {
  const { exec, live, run, signal } = input
  const login = await engineLogin(exec, live, signal)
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
  const { serverBin, args } = await snapshotLivePrimary({
    run,
    container: live.container,
    serverBins: SERVER_BINS[flavor],
    configArgs: started => optionFileArgs(run, live.container, started),
  })
  const persisted = await persistedArgs(run, login, clientBin)
  const writeRefusalSql = await runningWriteRefusals(run, login, clientBin)
  const accounts = await accountSource(run, { login, clientBin, flavor, hostname })
  const facts: MysqlEngineFacts = {
    flavor,
    login,
    serverBin,
    clientBin,
    dumpBin,
    adminBin,
    passthroughArgs: cloneBootArgs({ started: args, persisted }),
    writeRefusalSql,
    lowerCaseTableNames: lctn,
    cloneSocket: socket,
    accounts,
  }
  return { port, dataDirectory, socketDirs, facts }
}

/**
 * Every user database of the server (sorted): the live members' own (the image env's database) and the siblings the
 * engine catalog lists beside them (system schemas excluded there, `lab-db-anchor.ts`).
 */
async function userDatabases(
  exec: DbPlantExecutor,
  members: readonly MysqlLiveConnection[],
  signal: AbortSignal,
): Promise<string[]> {
  const { conns, gaps } = await expandServerSiblingDatabases(members, exec, signal)
  // Without an attested root the clone holds what the app login sees (the attested-identities fallback).
  const unlisted = unlistedGaps(gaps)
  if (unlisted.length > 0) {
    const details = unlisted.map(g => g.detail).join('; ')
    throw new Error(`lab fork mysql: database listing gaps: ${details}`)
  }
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

/** The one consistent dump argv (after the container) of `databases` through the admin login. */
const mysqlDumpArgs = (
  { flavor, login, dumpBin }: Pick<MysqlEngineFacts, 'flavor' | 'login' | 'dumpBin'>,
  databases: readonly string[],
): string[] => [
  ...[dumpBin, `--user=${login.user}`, '--single-transaction', '--routines', '--triggers'],
  ...['--events', '--hex-blob', '--no-tablespaces'],
  ...(flavor === 'mysql' ? ['--set-gtid-purged=OFF'] : []),
  ...['--databases', ...databases],
]

/**
 * The replay session: kept out of the statement journal (it is the host's, not the app's), and refused after the
 * shortest wait every flavor accepts when an app transaction still holds a table, instead of queueing behind it.
 */
const REPLAY_SESSION = 'SET SESSION sql_log_off=1, SESSION lock_wait_timeout=1'

/**
 * Writes the dump (`$@`) to the baseline (`$0`), which gets that name only once the dump ended well and holds
 * something: a capture cut short leaves nothing to replay, and a second one is refused.
 */
const CAPTURE_SCRIPT = [
  'set -eu',
  'umask 077',
  '[ ! -e "$0" ] || { echo "a post-boot baseline is already there" >&2; exit 65; }',
  '"$@" > "$0.part"',
  '[ -s "$0.part" ] || { echo "the post-boot dump is empty" >&2; exit 65; }',
  'mv "$0.part" "$0"',
].join('\n')

/**
 * Feeds the captured dump (`$0`) to the client (`$@`): nothing is spliced into the script. The replay of an empty one
 * would restore nothing and still succeed: refused.
 */
const REPLAY_SCRIPT =
  '[ -s "$0" ] || { echo "no post-boot baseline to replay" >&2; exit 65; }; exec "$@" < "$0"'

type MysqlResetInput = ClonedServerResetInput<MysqlLiveConnection, MysqlEngineFacts>

/**
 * Dump every user database the running clone `container` holds now (one the app created while booting included) into its
 * own data directory, through the admin login. The dump runs before the round's first hop: its statements are in the
 * clone's journal ahead of every cursor a round reads from.
 */
async function captureMysqlBaseline(input: MysqlResetInput): Promise<void> {
  const { exec, spec, container, signal } = input
  const databases = await userDatabases(exec, [{ ...spec.login, container }], signal)
  const argv = [
    ...['exec', ...passwordEnv(spec.login.auth, 'MYSQL_PWD'), container],
    ...['sh', '-c', CAPTURE_SCRIPT, `${spec.dataDirectory}/${RESET_SQL}`],
    ...mysqlDumpArgs(spec, databases),
  ]
  assertSandboxRuleArgv(argv, 'lab')
  await exec.run(argv, signal)
}

/** Replay the captured dump into the running clone `container` through the admin login. */
async function replayMysqlBaseline(input: MysqlResetInput): Promise<void> {
  const { exec, spec, container, signal } = input
  const argv = [
    ...['exec', ...passwordEnv(spec.login.auth, 'MYSQL_PWD'), container],
    ...['sh', '-c', REPLAY_SCRIPT, `${spec.dataDirectory}/${RESET_SQL}`],
    ...[spec.clientBin, `--user=${spec.login.user}`, '--batch'],
    `--init-command=${REPLAY_SESSION}`,
  ]
  assertSandboxRuleArgv(argv, 'lab')
  await exec.run(argv, signal)
}

/** The clone's `general_log` table, read through its admin login. */
function mysqlJournalOf(
  { login, clientBin }: Pick<MysqlEngineFacts, 'login' | 'clientBin'>,
  container: string,
): WarmPodJournalPolicy {
  // `ForkStatementSource.client` runs after the container name, so the password rides the in-container environment.
  const env = passwordEnv(login.auth, 'MYSQL_PWD').filter(arg => arg !== '--env')
  const client = [...(env.length > 0 ? ['env', ...env] : []), clientBin, `--user=${login.user}`]
  return { kind: 'journal_attested', journal: { engine: login.engine, container, client } }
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
    ...['exec', ...passwordEnv(login.auth, 'MYSQL_PWD'), login.container],
    ...mysqlDumpArgs(spec, databases),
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
      `KOVO_MYRUNNING=${spec.writeRefusalSql.join('\n')}`,
      ...[...spec.passthroughArgs, ...STANDALONE_ARGS, ...S0_WRITABLE_ARGS].map(
        (arg, at) => `KOVO_MYARG_${at}=${arg}`,
      ),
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
        // Every option file setting the live server runs is in the arguments: the image's own files add none.
        '--no-defaults',
        ...spec.passthroughArgs,
        ...STANDALONE_ARGS,
        ...STATEMENT_JOURNAL_ARGS,
        `--init-file=${spec.dataDirectory}/${RUNNING_SQL}`,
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
    warmReset: {
      captureBaseline: captureMysqlBaseline,
      replayBaseline: replayMysqlBaseline,
      journalOf: mysqlJournalOf,
    },
  }
}

/** The cloned-server adapter of `mysql` connections (a MariaDB server answering the `MYSQL_*` alias included). */
export const MYSQL_ADAPTER = mysqlFamilyAdapter('mysql')
/** The cloned-server adapter of `mariadb` connections. */
export const MARIADB_ADAPTER = mysqlFamilyAdapter('mariadb')
