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
import { assertNever } from '../../../shared/run-status.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import { authEnv } from './db-plant-read-session.ts'
import { resolveAdminDbConnection } from './lab-db-anchor.ts'
import { resolveMysqlFamilyBin } from './lab-db-mysql-client.ts'
import { expandServerSiblingDatabases } from './lab-db-server-siblings.ts'
import { assertPlainPath } from './lab-fork-cloned-server.ts'
import type {
  ClonedServerAdapter,
  ClonedServerEngineFacts,
  ClonedServerLive,
  ClonedServerS0Restore,
  ClonedServerSpec,
  ForkIo,
} from './lab-fork-cloned-server.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** A live MySQL-family connection (the server's admitted client identity). */
export type MysqlLiveConnection = ClonedServerLive & { readonly engine: 'mysql' | 'mariadb' }

type MysqlFlavor = 'mariadb' | 'mysql'

/**
 * One live account the clone restores: a MariaDB role (`is_role`), MariaDB's implicit `PUBLIC` grantee (never
 * created, only granted to), or a login account `user@host`.
 */
type MysqlAccount =
  | { readonly kind: 'role'; readonly name: string }
  | { readonly kind: 'public' }
  | { readonly kind: 'user'; readonly user: string; readonly host: string }

/**
 * Where the clone's accounts come from: the admin login reads `mysql.user` (every account, its live hash and grants:
 * `dumped_grants`), or only each attested identity's own account, password and grants (`attested_identities`).
 */
type MysqlAccountSource =
  | {
      readonly kind: 'dumped_grants'
      /** Roles first, then every account another account holds as a role (MySQL `DEFAULT ROLE` needs it to exist). */
      readonly accounts: readonly MysqlAccount[]
      readonly liveRoot: 'present' | 'absent'
      /** Auth plugins live accounts use that `INSTALL PLUGIN` loaded (a fresh data dir has none). */
      readonly plugins: readonly { readonly name: string; readonly library: string }[]
    }
  | { readonly kind: 'attested_identities' }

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
// @syntactic-regex: mysqld / mariadbd command-line option names (argv grammar), never a semantic classification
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

/** Hosts every client matches the same way on any network (`%`) or only through the server's own loopback. */
// @syntactic-regex: the account `Host` grammar's match-all wildcard and its loopback spellings (MySQL ACL syntax)
const NETWORK_INDEPENDENT_HOSTS = new Set(['%', 'localhost', '127.0.0.1', '::1'])

const ident = (name: string): string => `\`${name.replaceAll('`', '``')}\``
const account = (user: string, host: string): string => `${ident(user)}@${ident(host)}`
/** A string literal under `NO_BACKSLASH_ESCAPES` (the only escape is a doubled quote). */
const literal = (value: string): string => `'${value.replaceAll("'", "''")}'`
function accountOf(a: MysqlAccount): string {
  switch (a.kind) {
    case 'role':
      return ident(a.name)
    case 'public':
      return 'PUBLIC'
    case 'user':
      return account(a.user, a.host)
    default:
      return assertNever(a)
  }
}

/** A server answer usable verbatim inside one generated statement (no line break, NUL or tab). */
function plainValue(value: string, what: string): string {
  if (['\n', '\r', '\t', '\u0000'].some(ch => value.includes(ch)))
    throw new Error(`lab fork mysql: ${what} ${JSON.stringify(value)} is not plain`)
  return value
}

type Run = (argv: string[]) => Promise<string>

/** One `--execute` through `login`'s client: its rows (`--batch --raw`), each split on tabs. */
async function query(
  run: Run,
  login: MysqlLiveConnection,
  clientBin: string,
  sql: string,
): Promise<string[][]> {
  const argv = [
    ...['exec', ...authEnv(login.auth, 'MYSQL_PWD'), login.container, clientBin],
    ...['--batch', '--raw', '--skip-column-names', `--user=${login.user}`, `--execute=${sql}`],
  ]
  const out = await run(argv)
  const body = out.endsWith('\n') ? out.slice(0, -1) : out
  return body === '' ? [] : body.split('\n').map(line => line.split('\t'))
}

/** The one-row answer of `sql` with exactly `width` columns; anything else throws. */
async function oneRow(
  run: Run,
  login: MysqlLiveConnection,
  clientBin: string,
  sql: string,
  width: number,
): Promise<string[]> {
  const rows = await query(run, login, clientBin, sql)
  const [row] = rows
  if (rows.length !== 1 || row === undefined || row.length !== width)
    throw new Error(`lab fork mysql: ${JSON.stringify(sql)} answered ${JSON.stringify(rows)}`)
  return row
}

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

/** The current login's `user@host` (split at the last `@`: hosts never hold one). */
function splitAccount(value: string): { readonly user: string; readonly host: string } {
  const at = value.lastIndexOf('@')
  if (at < 0) throw new Error(`lab fork mysql: CURRENT_USER() answered ${JSON.stringify(value)}`)
  return { user: value.slice(0, at), host: value.slice(at + 1) }
}

function assertNetworkIndependentHost(user: string, host: string): void {
  if (!NETWORK_INDEPENDENT_HOSTS.has(host))
    throw new Error(
      `lab fork mysql: account ${account(user, host)} admits clients by network address; a fork bridge cannot keep it`,
    )
}

/**
 * Every restorable live account, refusing any whose host names a network spelling (module doc). Stock MariaDB's
 * self-only `root@<@@hostname>` stays out; `root@localhost` is the bootstrap account the restore alters last. Roles
 * come first, then (MySQL) every account another account holds as a role.
 */
function assertNetworkIndependentMysqlAccounts(
  rows: readonly (readonly string[])[],
  hostname: string,
  roleAccounts: ReadonlySet<string>,
): { readonly accounts: MysqlAccount[]; readonly liveRoot: 'present' | 'absent' } {
  const roles: MysqlAccount[] = []
  const held: MysqlAccount[] = []
  const users: MysqlAccount[] = []
  let liveRoot: 'present' | 'absent' = 'absent'
  for (const row of rows) {
    const [user = '', host = '', isRole = ''] = row.map(v => plainValue(v, 'account'))
    if (isRole === 'Y') {
      roles.push(
        user === 'PUBLIC' && host === '' ? { kind: 'public' } : { kind: 'role', name: user },
      )
      continue
    }
    if (user === 'root' && host === hostname) continue
    if (user === 'root' && host === 'localhost') {
      liveRoot = 'present'
      continue
    }
    assertNetworkIndependentHost(user, host)
    const entry: MysqlAccount = { kind: 'user', user, host }
    if (roleAccounts.has(accountOf(entry))) held.push(entry)
    else users.push(entry)
  }
  return { accounts: [...roles, ...held, ...users], liveRoot }
}

/** Grantee form `'user'@'host'` of the current login (`information_schema` privilege tables key on it). */
const CURRENT_GRANTEE =
  "CONCAT('''', SUBSTRING_INDEX(CURRENT_USER(), '@', 1), '''@''', SUBSTRING_INDEX(CURRENT_USER(), '@', -1), '''')"

/** Whether the login may read `mysql.user` (a global or `mysql`-schema `SELECT`), then every account it holds. */
async function accountSource(
  run: Run,
  input: { login: MysqlLiveConnection; clientBin: string; flavor: MysqlFlavor; hostname: string },
): Promise<MysqlAccountSource> {
  const { login, clientBin, flavor } = input
  const privilegeSql =
    'SELECT CURRENT_USER(), ' +
    `(SELECT COUNT(*) FROM information_schema.USER_PRIVILEGES WHERE GRANTEE = ${CURRENT_GRANTEE} ` +
    "AND PRIVILEGE_TYPE = 'SELECT') + " +
    `(SELECT COUNT(*) FROM information_schema.SCHEMA_PRIVILEGES WHERE GRANTEE = ${CURRENT_GRANTEE} ` +
    "AND TABLE_SCHEMA = 'mysql' AND PRIVILEGE_TYPE = 'SELECT')"
  const [current = '', grants = ''] = await oneRow(run, login, clientBin, privilegeSql, 2)
  if (grants === '0') {
    const self = splitAccount(current)
    assertNetworkIndependentHost(self.user, self.host)
    return { kind: 'attested_identities' }
  }
  const role = flavor === 'mariadb' ? 'is_role' : "'N'"
  const rows = await query(run, login, clientBin, `SELECT User, Host, ${role} FROM mysql.user`)
  const edges =
    flavor === 'mysql'
      ? await query(run, login, clientBin, 'SELECT FROM_USER, FROM_HOST FROM mysql.role_edges')
      : []
  const roleAccounts = new Set(edges.map(([user = '', host = '']) => account(user, host)))
  const pluginSql =
    'SELECT name, dl FROM mysql.plugin WHERE name IN (SELECT plugin FROM mysql.user)'
  const plugins = (await query(run, login, clientBin, pluginSql)).map(([name = '', dl = '']) => {
    if (name === '' || dl === '' || dl.includes('\\'))
      throw new Error(`lab fork mysql: plugin row ${JSON.stringify([name, dl])} is not plain`)
    return { name: plainValue(name, 'plugin'), library: plainValue(dl, 'plugin library') }
  })
  return {
    kind: 'dumped_grants',
    ...assertNetworkIndependentMysqlAccounts(rows, input.hostname, roleAccounts),
    plugins,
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
 * The bootstrap logins the offline init made beside `root@localhost` (passwordless: every live one is re-created
 * after, so `CREATE USER IF NOT EXISTS` never keeps a fresh login; only engine-reserved locked accounts remain).
 */
const DROP_BOOTSTRAP_SQL = [
  'DROP USER IF EXISTS `root`@`127.0.0.1`, `root`@`::1`, ``@`localhost`, `mysql`@`localhost`;',
  "SET @kovo_h = REPLACE(@@hostname, '`', '``');",
  "SET @kovo_drop = CONCAT('DROP USER IF EXISTS `root`@`', @kovo_h, '`, ``@`', @kovo_h, '`');",
  'PREPARE kovo_drop FROM @kovo_drop;',
  'EXECUTE kovo_drop;',
  'DEALLOCATE PREPARE kovo_drop;',
]

/** `SHOW GRANTS` lines (each one whole statement; a value spanning lines throws). */
function grantLines(lines: readonly string[], who: string): string[] {
  for (const line of lines)
    if (!['GRANT ', 'REVOKE ', 'SET DEFAULT ROLE '].some(head => line.startsWith(head)))
      throw new Error(`lab fork mysql: SHOW GRANTS FOR ${who} answered ${JSON.stringify(line)}`)
  return lines.map(line => `${line};`)
}

/** `SHOW CREATE USER`'s one statement (binary hashes as hex on MySQL), checked whole. */
function createUserOf(row: readonly string[] | undefined, who: string): string {
  const statement = row?.join('\t') ?? ''
  if (!statement.startsWith('CREATE USER '))
    throw new Error(`lab fork mysql: SHOW CREATE USER ${who} answered ${JSON.stringify(statement)}`)
  return statement
}

interface AccountsSql {
  readonly preUsers: string[]
  readonly postGrants: string[]
}

/** Admin mode: every live account's `CREATE USER` (live hash) and grants, `root@localhost` altered last. */
async function dumpedAccountsSql(
  run: Run,
  spec: MysqlServerSpec,
  source: Extract<MysqlAccountSource, { kind: 'dumped_grants' }>,
): Promise<AccountsSql> {
  const { login, clientBin } = spec
  const hex = spec.flavor === 'mysql' ? 'SET SESSION print_identified_with_as_hex = ON; ' : ''
  const preUsers = source.plugins.map(
    p => `INSTALL PLUGIN ${ident(p.name)} SONAME ${literal(p.library)};`,
  )
  const postGrants: string[] = []
  for (const entry of source.accounts) {
    const who = accountOf(entry)
    if (entry.kind !== 'user') {
      if (entry.kind === 'role') preUsers.push(`CREATE ROLE ${who};`)
      const rows = await query(run, login, clientBin, `SHOW GRANTS FOR ${who}`)
      postGrants.push(
        ...grantLines(
          rows.map(r => r.join('\t')),
          who,
        ),
      )
      continue
    }
    const sql = `${hex}SHOW CREATE USER ${who}; SHOW GRANTS FOR ${who}`
    const [create, ...grants] = await query(run, login, clientBin, sql)
    // An engine-reserved account the fresh data dir already holds (`mysql.sys`, `mariadb.sys`, ...) keeps its own.
    preUsers.push(
      `CREATE USER IF NOT EXISTS ${createUserOf(create, who).slice('CREATE USER '.length)};`,
    )
    postGrants.push(
      ...grantLines(
        grants.map(r => r.join('\t')),
        who,
      ),
    )
  }
  postGrants.push('FLUSH PRIVILEGES;')
  switch (source.liveRoot) {
    case 'present': {
      const root = account('root', 'localhost')
      const rows = await query(run, login, clientBin, `${hex}SHOW CREATE USER ${root}`)
      const create = createUserOf(rows.length === 1 ? rows[0] : undefined, root)
      postGrants.push(`ALTER USER ${create.slice('CREATE USER '.length)};`)
      break
    }
    case 'absent':
      postGrants.push(`DROP USER IF EXISTS ${account('root', 'localhost')};`)
      break
    default:
      assertNever(source.liveRoot)
  }
  return { preUsers, postGrants }
}

/**
 * Non-admin mode: each attested identity's own `CURRENT_USER()` account (network-independent host) with its attested
 * password and its own grants; two identities of one account with different passwords, or an identity without one
 * (container-local: the live account's method is unattestable), throw.
 */
async function attestedAccountsSql(
  run: Run,
  spec: MysqlServerSpec,
  identities: readonly MysqlLiveConnection[],
): Promise<AccountsSql> {
  const byAccount = new Map<string, { password: string; grants: string[] }>()
  for (const identity of identities) {
    if (identity.auth.kind !== 'password_env')
      throw new Error(`lab fork mysql: identity ${identity.user} has no attested password`)
    const { password } = identity.auth
    const sql = 'SELECT CURRENT_USER(); SHOW GRANTS FOR CURRENT_USER()'
    const [current, ...grants] = await query(run, identity, spec.clientBin, sql)
    const self = splitAccount(plainValue(current?.join('\t') ?? '', 'CURRENT_USER()'))
    assertNetworkIndependentHost(self.user, self.host)
    const who = account(self.user, self.host)
    const prior = byAccount.get(who)
    if (password.includes('\u0000') || (prior !== undefined && prior.password !== password))
      throw new Error(`lab fork mysql: account ${who} has no single attested password`)
    byAccount.set(who, {
      password,
      grants: grantLines(
        grants.map(r => r.join('\t')),
        who,
      ),
    })
  }
  const root = account('root', 'localhost')
  const preUsers = [
    'SET @kovo_sql_mode = @@SESSION.sql_mode;',
    "SET SESSION sql_mode = 'NO_BACKSLASH_ESCAPES';",
  ]
  const postGrants: string[] = []
  for (const [who, { password, grants }] of byAccount) {
    if (who !== root) preUsers.push(`CREATE USER ${who} IDENTIFIED BY ${literal(password)};`)
    postGrants.push(...grants)
  }
  preUsers.push('SET SESSION sql_mode = @kovo_sql_mode;')
  const rootPassword = byAccount.get(root)?.password
  postGrants.push(
    'FLUSH PRIVILEGES;',
    "SET SESSION sql_mode = 'NO_BACKSLASH_ESCAPES';",
    rootPassword === undefined
      ? `DROP USER IF EXISTS ${root};`
      : `ALTER USER ${root} IDENTIFIED BY ${literal(rootPassword)};`,
  )
  return { preUsers, postGrants }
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
  const accounts = spec.accounts
  let sql: AccountsSql
  switch (accounts.kind) {
    case 'dumped_grants':
      sql = await dumpedAccountsSql(run, spec, accounts)
      break
    case 'attested_identities':
      sql = await attestedAccountsSql(run, spec, identities)
      break
    default:
      sql = assertNever(accounts)
  }
  const statements = (lines: readonly string[]): string =>
    `SET NAMES utf8mb4;\n${lines.join('\n')}\n`
  const files = [
    {
      name: 'pre-users.sql',
      target: PRE_USERS_TARGET,
      text: statements([...DROP_BOOTSTRAP_SQL, ...sql.preUsers]),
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
