/**
 * The accounts half of a MySQL / MariaDB cloned server (`layer: runtime`, read only by `lab-fork-mysql-server.ts`):
 * whom the clone admits, attested by the live server itself and never wider than live.
 *
 *   - {@link accountSource}: an admin login that may `SELECT` `mysql.user` reads every account (`dumped_grants`),
 *     refusing any whose `Host` names a network spelling (an IP, a subnet pattern, a hostname): a fork bridge gives
 *     clients other addresses, so such an account would admit different clients there. Without that privilege only
 *     the attested identities restore (`attested_identities`).
 *   - {@link mysqlAccountsSql}: `pre-users.sql` (the offline init's passwordless bootstrap logins dropped, auth
 *     plugins installed, roles and every `CREATE USER IF NOT EXISTS` with its live hash: MySQL's binary
 *     `caching_sha2_password` hashes as hex) and `post-grants.sql` (every grant, after the dump created what it names,
 *     then `root@localhost` set to its live authentication, or dropped, as the last statement).
 */
import { assertNever } from '../../../shared/run-status.ts'
import { passwordEnv } from './db-engine/stream.ts'
import type { ClonedServerLive } from './lab-fork-cloned-server.ts'

/** A live MySQL-family connection (the server's admitted client identity). */
export type MysqlLiveConnection = ClonedServerLive & { readonly engine: 'mysql' | 'mariadb' }

export type MysqlFlavor = 'mariadb' | 'mysql'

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
export type MysqlAccountSource =
  | {
      readonly kind: 'dumped_grants'
      /** Roles first, then every account another account holds as a role (MySQL `DEFAULT ROLE` needs it to exist). */
      readonly accounts: readonly MysqlAccount[]
      readonly liveRoot: 'present' | 'absent'
      /** Auth plugins live accounts use that `INSTALL PLUGIN` loaded (a fresh data dir has none). */
      readonly plugins: readonly { readonly name: string; readonly library: string }[]
    }
  | { readonly kind: 'attested_identities' }

/** Hosts every client matches the same way on any network (`%`) or only through the server's own loopback. */
// @syntactic-regex: wire-grammar MySQL account `Host` ACL syntax — the match-all wildcard and its loopback spellings
const NETWORK_INDEPENDENT_HOSTS = new Set(['%', 'localhost', '127.0.0.1', '::1'])

const ident = (name: string): string => `\`${name.replaceAll('`', '``')}\``
const account = (user: string, host: string): string => `${ident(user)}@${ident(host)}`
/** A string literal under `NO_BACKSLASH_ESCAPES` (the only escape is a doubled quote). */
export const literal = (value: string): string => `'${value.replaceAll("'", "''")}'`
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
export function plainValue(value: string, what: string): string {
  if (['\n', '\r', '\t', '\u0000'].some(ch => value.includes(ch)))
    throw new Error(`lab fork mysql: ${what} ${JSON.stringify(value)} is not plain`)
  return value
}

/**
 * The text of one `HEX(column)` cell (a raw `--batch --raw` cell loses any tab, line break or SQL `NULL` it holds):
 * `null` for SQL `NULL`, which the client prints as `NULL`, never a hex string. Anything but whole UTF-8 throws.
 */
export function hexCell(cell: string, what: string): string | null {
  if (cell === 'NULL') return null
  const bytes = Buffer.from(cell, 'hex')
  if (bytes.toString('hex').toUpperCase() !== cell)
    throw new Error(`lab fork mysql: ${what} answered ${JSON.stringify(cell)}, not hex`)
  return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes)
}

export type Run = (argv: string[]) => Promise<string>

/** One `--execute` through `login`'s client: its rows (`--batch --raw`), each split on tabs. */
export async function query(
  run: Run,
  login: MysqlLiveConnection,
  clientBin: string,
  sql: string,
): Promise<string[][]> {
  const argv = [
    ...['exec', ...passwordEnv(login.auth, 'MYSQL_PWD'), login.container, clientBin],
    ...['--batch', '--raw', '--skip-column-names', `--user=${login.user}`, `--execute=${sql}`],
  ]
  const out = await run(argv)
  const body = out.endsWith('\n') ? out.slice(0, -1) : out
  return body === '' ? [] : body.split('\n').map(line => line.split('\t'))
}

/** The one-row answer of `sql` with exactly `width` columns; anything else throws. */
export async function oneRow(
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
    // `root@localhost` first: a container whose `@@hostname` is `localhost` still keeps its bootstrap account.
    if (user === 'root' && host === 'localhost') {
      liveRoot = 'present'
      continue
    }
    if (user === 'root' && host === hostname) continue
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
export async function accountSource(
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
  // MariaDB (roles are `is_role` rows) and MySQL 5.7 (no roles) have no such table.
  const edgesTable =
    'SELECT TABLE_NAME FROM information_schema.TABLES ' +
    "WHERE TABLE_SCHEMA = 'mysql' AND TABLE_NAME = 'role_edges'"
  const edges =
    (await query(run, login, clientBin, edgesTable)).length === 0
      ? []
      : await query(run, login, clientBin, 'SELECT FROM_USER, FROM_HOST FROM mysql.role_edges')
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

/** The statements restored before the dump (`pre-users.sql`) and after it (`post-grants.sql`). */
export interface AccountsSql {
  readonly preUsers: string[]
  readonly postGrants: string[]
}

/** The admin login every read runs through, its client binary and the server's attested flavor. */
export interface MysqlClient {
  readonly login: MysqlLiveConnection
  readonly clientBin: string
  readonly flavor: MysqlFlavor
}

/** Admin mode: every live account's `CREATE USER` (live hash) and grants, `root@localhost` altered last. */
async function dumpedAccountsSql(
  run: Run,
  client: MysqlClient,
  source: Extract<MysqlAccountSource, { kind: 'dumped_grants' }>,
): Promise<AccountsSql> {
  const { login, clientBin } = client
  // A server without it (MariaDB, MySQL 5.7) prints its hashes as text.
  const hexSql = "SHOW VARIABLES WHERE Variable_name = 'print_identified_with_as_hex'"
  const hex =
    (await query(run, login, clientBin, hexSql)).length === 0
      ? ''
      : 'SET SESSION print_identified_with_as_hex = ON; '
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
  client: MysqlClient,
  identities: readonly MysqlLiveConnection[],
): Promise<AccountsSql> {
  const byAccount = new Map<string, { password: string; grants: string[] }>()
  for (const identity of identities) {
    if (identity.auth.kind !== 'password_env')
      throw new Error(`lab fork mysql: identity ${identity.user} has no attested password`)
    const { password } = identity.auth
    const sql = 'SELECT CURRENT_USER(); SHOW GRANTS FOR CURRENT_USER()'
    const [current, ...grants] = await query(run, identity, client.clientBin, sql)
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

/** The account statements of `accounts` around the dump (module doc); the bootstrap drops always lead. */
export async function mysqlAccountsSql(
  run: Run,
  client: MysqlClient,
  accounts: MysqlAccountSource,
  identities: readonly MysqlLiveConnection[],
): Promise<AccountsSql> {
  let sql: AccountsSql
  switch (accounts.kind) {
    case 'dumped_grants':
      sql = await dumpedAccountsSql(run, client, accounts)
      break
    case 'attested_identities':
      sql = await attestedAccountsSql(run, client, identities)
      break
    default:
      sql = assertNever(accounts)
  }
  return { preUsers: [...DROP_BOOTSTRAP_SQL, ...sql.preUsers], postGrants: sql.postGrants }
}
