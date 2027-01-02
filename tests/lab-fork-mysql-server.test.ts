/**
 * Hermetic (< 2s, scripted engine boundary `tests/helpers/mysql-fork-server-engine.ts`, zero internal mocks): the
 * MySQL / MariaDB cloned-server adapter (`lab-fork-mysql-server.ts`) through the REAL engine-agnostic core
 * (`inspectClonedServerSpec` -> `freezeServerS0` -> `startForkIsolation` -> `stopForkIsolation`) and the REAL
 * `ContainerSupervisor`.
 *
 * - Binary ladder: MariaDB 11.4 answers only `mariadb*`, MySQL 8.4 only `mysql*`; `mysqlx_socket` is read on MySQL
 *   only; the server binary and its flags come from PID 1's argv (clone-owned flags stripped); a wrapper PID 1 refuses.
 * - `S_0`: the four restore steps in order (bootstrap drops + plugins + roles + `CREATE USER` -> dump -> grants ->
 *   `root@localhost` last), the MySQL `caching_sha2_password` hash kept verbatim as hex, role holders created first.
 * - Accounts: `%` / `localhost` / `127.0.0.1` / `::1` restore and MariaDB's self-only `root@<@@hostname>` stays out;
 *   any network-spelled host refuses; a non-admin login restores only its attested identities (or throws).
 *   A server whose `@@hostname` is itself `localhost` still keeps `root@localhost` (restored last, never dropped).
 * - Readiness: a booted MariaDB 11.4 / MySQL 8.x sidecar is pinged by the admin binary its image ships, on its port.
 * - Mounts: a primary on a packaged socket dir or a writable shared data volume refuses; a mutually read-only config
 *   bind does not. The init container is hardened and stops its server by `SIGTERM`; teardown is idempotent.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import {
  dropServerS0,
  freezeServerS0,
  inspectClonedServerSpec,
  startForkIsolation,
  stopForkIsolation,
} from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { LabForkMountCache } from '../src/server/runtime/lab/lab-fork-mount-cache.ts'
import type { ForkIo, ForkLedger } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import {
  MARIADB_ADAPTER,
  MYSQL_ADAPTER,
  type MysqlLiveConnection,
} from '../src/server/runtime/lab/lab-fork-mysql-server.ts'
import { hasSharedPgMount } from '../src/server/runtime/lab/lab-fork-pg-mounts.ts'
import { attestedShare } from './helpers/live-mount-share.ts'
import { waitForContainerPort } from '../src/server/runtime/lab/lab-proxy-relay.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { hostForkIo } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import {
  MYSQL_FORK_ENGINE_HOSTNAME,
  MYSQL_SHA2_HEX,
  S0_OWN_ARGS,
  mysqlForkEngine,
  stockAccounts,
} from './helpers/mysql-fork-server-engine.ts'
import type {
  MysqlForkAccount,
  MysqlForkFlavor,
  MysqlForkWriteRefusals,
} from './helpers/mysql-fork-server-engine.ts'
import { flagValues } from './helpers/pg-fork-server-engine.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { noSiblings } from './helpers/fork-db-ports.ts'
import { clonedOrThrow } from './helpers/volume-clone-results.ts'

const NET = 'app-a_default'
const DB = 'app-a-db-1'
const ENGINE_INTERNAL = { kind: 'engine_internal' } as const

const APP = (engine: 'mysql' | 'mariadb'): MysqlLiveConnection => ({
  engine,
  container: DB,
  user: 'app',
  database: 'app',
  auth: { kind: 'password_env', password: 'app_pw' },
})

function harness(t: TestContext, engine: ReturnType<typeof mysqlForkEngine>) {
  const stateDir = mkdtempSync(join(tmpdir(), 'kfms-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const calls: string[][] = []
  const docker: DockerRunner = async (args, _signal, role) => {
    assertSandboxRuleArgv(args, role ?? 'lab')
    calls.push([...args])
    const out = engine.answer(args)
    // An unanswered exec is an absent binary / failed client; every other engine verb succeeds silently.
    if (out === undefined && args[0] === 'exec')
      throw new Error(`engine: exec failed: ${args.join(' ')}`)
    return out ?? ''
  }
  const exec = {
    run: (argv: readonly string[], s: AbortSignal) => docker([...argv], s),
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
  const supervisor = new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid })
  const io: ForkIo = hostForkIo({ docker, exec, supervisor })
  return { io, exec, calls, stateDir }
}

const adapterOf = (flavor: MysqlForkFlavor) =>
  flavor === 'mysql' ? MYSQL_ADAPTER : MARIADB_ADAPTER

/** Inspect + freeze through the real core, capturing every staged file the init container mounts. */
async function freeze(
  t: TestContext,
  flavor: MysqlForkFlavor,
  opts: Omit<Parameters<typeof mysqlForkEngine>[0], 'network' | 'servers' | 'flavor'> = {},
  identities: readonly MysqlLiveConnection[] = [APP(flavor)],
) {
  const engine = mysqlForkEngine({
    network: NET,
    servers: [{ container: DB, aliases: ['db', 'mysql'] }],
    flavor,
    ...opts,
  })
  const h = harness(t, engine)
  const staged = new Map<string, string>()
  const { docker } = h.io.pod
  // Read every staged file while the init container "runs" (the core removes the staging dir afterwards).
  const io: ForkIo = {
    ...h.io,
    pod: {
      ...h.io.pod,
      docker: async (args, signal, role) => {
        if (args[0] === 'run' && nameOf(args).startsWith('kovo-lab-mys0init-'))
          for (const bind of flagValues(args, '--mount').filter(m => m.startsWith('type=bind'))) {
            const fields = Object.fromEntries(bind.split(',').map(f => f.split('=')))
            staged.set(String(fields.target), readFileSync(String(fields.source), 'utf8'))
          }
        return docker(args, signal, role)
      },
    },
  }
  const [live] = identities
  assert.ok(live)
  const signal = AbortSignal.timeout(5_000)
  const adapter = adapterOf(flavor)
  const spec = await inspectClonedServerSpec(adapter, h.exec, {
    live,
    networkNames: [NET],
    fronts: () => [],
    signal,
  })
  const s0 = clonedOrThrow(
    await freezeServerS0(adapter, io, { runId: 'run-my', spec, identities, signal }),
  )
  return { engine, h: { ...h, io }, spec, s0, staged, signal, adapter }
}

const nameOf = (argv: readonly string[]): string => argv[argv.indexOf('--name') + 1] ?? ''
/** The helper's stock MariaDB hash of `who` (`*` + 40 hex-ish chars). */
const mariaHash = (who: string): string => `'*${who.toUpperCase().padEnd(40, '0')}'`
const lines = (text: string | undefined): string[] => (text ?? '').split('\n').filter(Boolean)

test('MariaDB 11.4: mariadb* ladder, PID 1 server, socket dir, root admin login, four-step restore', async t => {
  const accounts: MysqlForkAccount[] = [
    ...stockAccounts('mariadb'),
    { user: 'healthcheck', host: '127.0.0.1', create: 'CREATE USER `healthcheck`@`127.0.0.1`' },
    { user: 'healthcheck', host: '::1', create: 'CREATE USER `healthcheck`@`::1`' },
    // Stock MariaDB's self-only root@<@@hostname>: exempt from the host check, never restored onto the clone.
    { user: 'root', host: MYSQL_FORK_ENGINE_HOSTNAME, create: 'CREATE USER `root`@`self`' },
    {
      user: 'auditor',
      host: 'localhost',
      create: "CREATE USER `auditor`@`localhost` IDENTIFIED VIA ed25519 USING 'k'",
      grants: [
        'GRANT `reader` TO `auditor`@`localhost`',
        'SET DEFAULT ROLE `reader` FOR `auditor`@`localhost`',
      ],
    },
    { user: 'reader', host: '', role: true, grants: ['GRANT SELECT ON `app2`.`s` TO `reader`'] },
  ]
  const plugins = [['ed25519', 'auth_ed25519.so']] as const
  const { engine, spec, staged } = await freeze(t, 'mariadb', { accounts, plugins })
  assert.equal(spec.flavor, 'mariadb')
  assert.deepEqual(
    [spec.clientBin, spec.dumpBin, spec.adminBin, spec.serverBin],
    ['mariadb', 'mariadb-dump', 'mariadb-admin', 'mariadbd'],
  )
  assert.deepEqual(spec.passthroughArgs, [], 'the image CMD `mariadbd` is the binary, never an arg')
  assert.equal(spec.dataDirectory, '/var/lib/mysql')
  assert.equal(spec.dataMount, '/var/lib/mysql')
  assert.deepEqual(spec.socketDirs, ['/run/mysqld'])
  assert.equal(spec.user, '999:999')
  assert.equal(spec.login.user, 'root', 'the attested root password runs every read and the dump')
  assert.ok(
    !engine.queries.some(q => q.includes('mysqlx_socket')),
    'MariaDB is never asked mysqlx_socket',
  )
  assert.ok(!engine.queries.some(q => q.includes('SET SESSION print_identified_with_as_hex')))

  // Step 1: bootstrap drops, the live plugin, roles, then CREATE USER (live hashes), root@localhost and self excluded.
  const pre = lines(staged.get('/kovo-my-pre-users.sql'))
  const at = (line: string) => pre.findIndex(l => l === line)
  assert.ok(pre[1]?.startsWith('DROP USER IF EXISTS `root`@`127.0.0.1`, `root`@`::1`'))
  assert.ok(at("INSTALL PLUGIN `ed25519` SONAME 'auth_ed25519.so';") > 0)
  assert.ok(at('CREATE ROLE `reader`;') > at("INSTALL PLUGIN `ed25519` SONAME 'auth_ed25519.so';"))
  const creates = pre.filter(l => l.startsWith('CREATE USER '))
  // Every account but the bootstrap root: IF NOT EXISTS keeps a reserved account the fresh data dir holds.
  assert.deepEqual(creates, [
    'CREATE USER IF NOT EXISTS `mariadb.sys`@`localhost` ACCOUNT LOCK PASSWORD EXPIRE;',
    `CREATE USER IF NOT EXISTS \`root\`@\`%\` IDENTIFIED BY PASSWORD ${mariaHash('root')};`,
    `CREATE USER IF NOT EXISTS \`app\`@\`%\` IDENTIFIED BY PASSWORD ${mariaHash('app')};`,
    'CREATE USER IF NOT EXISTS `healthcheck`@`127.0.0.1`;',
    'CREATE USER IF NOT EXISTS `healthcheck`@`::1`;',
    "CREATE USER IF NOT EXISTS `auditor`@`localhost` IDENTIFIED VIA ed25519 USING 'k';",
  ])
  // The bootstrap logins are dropped BEFORE any create: no fresh passwordless login survives IF NOT EXISTS.
  assert.ok(pre.findIndex(l => l.startsWith('DROP USER IF EXISTS')) < pre.indexOf(creates[0] ?? ''))
  assert.ok(at('CREATE ROLE `reader`;') < pre.indexOf(creates[0] ?? ''))
  // Step 2: every user database (live + sibling) dumped with routines, triggers, events.
  const [dump] = engine.mysqlDumps
  assert.ok(dump && engine.mysqlDumps.length === 1)
  assert.deepEqual(dump.slice(0, 5), ['exec', '--env', 'MYSQL_PWD=root_pw', DB, 'mariadb-dump'])
  for (const flag of ['--single-transaction', '--routines', '--triggers', '--events', '--hex-blob'])
    assert.ok(dump.includes(flag), flag)
  assert.ok(!dump.includes('--set-gtid-purged=OFF'), 'MariaDB has no GTID purge flag')
  assert.deepEqual(dump.slice(dump.indexOf('--databases') + 1), ['app', 'app2'])
  assert.match(staged.get('/kovo-my-dump.sql') ?? '', /CREATE DATABASE `app`/)
  // Step 3: grants after the tables exist, FLUSH, then root@localhost set to its live hash as the LAST statement.
  const post = lines(staged.get('/kovo-my-post-grants.sql'))
  assert.ok(post.includes('GRANT SELECT ON `app2`.`s` TO `reader`;'))
  assert.ok(post.includes('SET DEFAULT ROLE `reader` FOR `auditor`@`localhost`;'))
  assert.ok(
    !post.some(l => l.includes('`root`@`localhost` WITH GRANT OPTION')),
    'bootstrap root keeps its own',
  )
  assert.deepEqual(post.slice(-2), [
    'FLUSH PRIVILEGES;',
    `ALTER USER \`root\`@\`localhost\` IDENTIFIED BY PASSWORD ${mariaHash('root')};`,
  ])
  assert.ok(!engine.queries.some(q => q.includes(`\`root\`@\`${MYSQL_FORK_ENGINE_HOSTNAME}\``)))
})

test('MySQL 8.4: mysql* ladder, mysqlx socket, caching_sha2 hex hashes, role holders first, GTID off', async t => {
  const accounts: MysqlForkAccount[] = [
    ...stockAccounts('mysql'),
    {
      user: 'svc',
      host: '127.0.0.1',
      create: `CREATE USER \`svc\`@\`127.0.0.1\` IDENTIFIED WITH 'caching_sha2_password' AS ${MYSQL_SHA2_HEX} DEFAULT ROLE \`r1\`@\`%\``,
      grants: ['GRANT `r1`@`%` TO `svc`@`127.0.0.1`'],
    },
    { user: 'r1', host: '%', create: 'CREATE USER `r1`@`%` ACCOUNT LOCK', grants: [] },
  ]
  const { engine, spec, staged, s0 } = await freeze(t, 'mysql', {
    accounts,
    roleEdges: [['r1', '%']],
    cmdline: ['mysqld'],
  })
  assert.equal(spec.flavor, 'mysql')
  assert.deepEqual(
    [spec.clientBin, spec.dumpBin, spec.adminBin, spec.serverBin],
    ['mysql', 'mysqldump', 'mysqladmin', 'mysqld'],
  )
  assert.deepEqual(spec.socketDirs, ['/var/run/mysqld'], 'mysqld.sock + mysqlx.sock share one dir')
  assert.equal(spec.cloneSocket, '/var/run/mysqld/mysqld.sock')
  assert.ok(engine.queries.includes("SHOW VARIABLES WHERE Variable_name = 'mysqlx_socket'"))
  const creates = engine.queries.filter(q => q.includes('SHOW CREATE USER'))
  assert.ok(
    creates.length > 0 &&
      creates.every(q => q.startsWith('SET SESSION print_identified_with_as_hex = ON; ')),
  )
  const pre = lines(staged.get('/kovo-my-pre-users.sql')).filter(l => l.startsWith('CREATE USER '))
  assert.ok(
    pre[0]?.startsWith('CREATE USER IF NOT EXISTS `r1`@`%`'),
    'the role another account holds exists first',
  )
  assert.ok(
    pre.some(l => l.includes(`AS ${MYSQL_SHA2_HEX} DEFAULT ROLE`)),
    'the binary hash rides as hex',
  )
  const [dump] = engine.mysqlDumps
  assert.ok(dump?.includes('--set-gtid-purged=OFF'))
  assert.ok(dump?.includes('--no-tablespaces'))
  const post = lines(staged.get('/kovo-my-post-grants.sql'))
  assert.equal(
    post.at(-1),
    `ALTER USER \`root\`@\`localhost\` IDENTIFIED WITH 'caching_sha2_password' AS ${MYSQL_SHA2_HEX};`,
  )
  // The clone: the live server binary with its own port, socket and a TCP readiness ping.
  const { entrypoint, args } = s0.adapter.serverCommand(s0.spec)
  assert.equal(entrypoint, 'mysqld')
  assert.deepEqual(args, [
    '--no-defaults',
    '--loose-group-replication-start-on-boot=OFF',
    '--general-log=ON',
    '--log-output=TABLE',
    '--init-file=/var/lib/mysql/kovo-running.sql',
    '--datadir=/var/lib/mysql',
    '--lower-case-table-names=0',
    '--port=3306',
    '--bind-address=*',
    '--socket=/var/run/mysqld/mysqld.sock',
    '--pid-file=/tmp/kovo-mysqld.pid',
    '--tmpdir=/tmp',
  ])
  assert.deepEqual(s0.adapter.readinessProbe('kovo-lab-forkmy-1', s0.spec), [
    'exec',
    'kovo-lab-forkmy-1',
    'mysqladmin',
    'ping',
    '--protocol=TCP',
    '-h127.0.0.1',
    '-P3306',
  ])
})

test('PID 1 flags: clone-owned flags are stripped in every spelling; a non-server PID 1 refuses', async t => {
  const cmdline = [
    '/usr/sbin/mysqld',
    '--user=mysql',
    '--datadir',
    '/data',
    '--port=3307',
    '--character-set-server=utf8mb4',
    '--skip-networking',
    '--pid_file=/run/x.pid',
    '--bind-address',
    '0.0.0.0',
    '-umysql',
    '-P',
    '3307',
    '--log-error=/var/log/mysql/err.log',
    '--innodb-page-size=16k',
  ]
  const { spec } = await freeze(t, 'mysql', { cmdline })
  assert.equal(spec.serverBin, '/usr/sbin/mysqld')
  assert.deepEqual(spec.passthroughArgs, [
    '--character-set-server=utf8mb4',
    '--innodb-page-size=16k',
  ])
  const loose = ['mysqld', '--loose-port=3307', '--loose_ssl_ca', '/etc/app/ca.pem', '--loose-x=1']
  assert.deepEqual((await freeze(t, 'mysql', { cmdline: loose })).spec.passthroughArgs, [
    '--loose-x=1',
  ])
  const { args } = MYSQL_ADAPTER.serverCommand(spec)
  assert.deepEqual(args.slice(0, 4), [
    '--no-defaults',
    '--character-set-server=utf8mb4',
    '--innodb-page-size=16k',
    '--loose-group-replication-start-on-boot=OFF',
  ])

  await assert.rejects(
    freeze(t, 'mariadb', { cmdline: ['tini', '--', 'mariadbd', '--sql-mode=ANSI'] }),
    /PID 1 of app-a-db-1 is "tini"/,
  )
})

test('SET PERSIST: a value that may be cut or no argument can hold refuses the freeze', async t => {
  const cut = [
    ...['x'.repeat(1024), 'x'.repeat(5000), '\u00e9'.repeat(512)],
    // The column ends inside the last character: 1022, 1023 and 1021 bytes of a longer value come back.
    ...[`xx${'\u20ac'.repeat(400)}`, '\u20ac'.repeat(400), `x${'\u{1f600}'.repeat(300)}`],
  ]
  for (const value of [...cut, 'a\u0000b'])
    await assert.rejects(
      freeze(t, 'mysql', { persisted: [['init_connect', value]] }),
      /persisted setting .* is not whole/,
    )
  for (const value of ['SET NAMES utf8mb4', '\u20ac'.repeat(340), 'x'.repeat(1020)]) {
    const { spec } = await freeze(t, 'mysql', { persisted: [['init_connect', value]] })
    assert.deepEqual(spec.passthroughArgs, [`--init_connect=${value}`])
  }
})

test('SET PERSIST: tabs and line breaks stay in their value; SQL NULL is no setting, the text NULL is one', async t => {
  const value = "SET @a = 'x\ty';\nb\tc\r\nSET @n = '\u00e9'\n"
  const { engine, spec } = await freeze(t, 'mysql', {
    persisted: [
      ['init_connect', value],
      ['ssl_fips_mode', null],
      ['init_replica', 'NULL'],
      ['sql_mode', ''],
    ],
  })
  const kept = [`--init_connect=${value}`, '--init_replica=NULL', '--sql_mode=']
  assert.deepEqual(spec.passthroughArgs, kept)
  const [init = []] = engine.mysqlS0Inits
  assert.deepEqual(
    flagValues(init, '--env').filter(e => e.startsWith('KOVO_MYARG_')),
    [...kept, ...S0_OWN_ARGS].map((arg, at) => `KOVO_MYARG_${at}=${arg}`),
  )
})

/** The last value `args` give each option, as the server reads them (`_` spells `-`, `loose-` softens only the name). */
const effective = (args: readonly string[]): Map<string, string> =>
  new Map(
    args.map(arg => {
      const [name = '', ...value] = arg.slice(2).split('=')
      return [name.replaceAll('_', '-').replace('loose-', ''), value.join('=')]
    }),
  )
const REFUSALS = ['read-only', 'super-read-only', 'offline-mode', 'transaction-read-only'] as const
const refusalsOf = (args: readonly string[]) => REFUSALS.map(name => effective(args).get(name))

test('SET GLOBAL write refusals: the clone runs what the live server runs, the S_0 restore always writes', async t => {
  const on = ['--read_only=ON', '--super-read-only=ON', '--offline_mode=ON']
  const all = [...on, '--transaction-read-only=ON']
  const running = (value: string) => ({
    ...{ read_only: value, super_read_only: value },
    ...{ offline_mode: value, transaction_read_only: value },
  })
  for (const [flags, value] of [
    [[], 'ON'],
    [all, 'OFF'],
    [all, 'ON'],
    [[], 'OFF'],
  ] as const) {
    const cmdline = ['mysqld', ...flags]
    const { engine, spec } = await freeze(t, 'mysql', { cmdline, writeRefusals: running(value) })
    const which = `started with ${flags.length} refusals, running ${value}`
    // No boot flag names them (a plugin that writes on load would fail): the init file sets each, both ways.
    const { args } = MYSQL_ADAPTER.serverCommand(spec)
    assert.deepEqual(refusalsOf(args), [undefined, undefined, undefined, undefined], which)
    assert.ok(args.includes('--init-file=/var/lib/mysql/kovo-running.sql'))
    const env = flagValues(engine.mysqlS0Inits[0] ?? [], '--env')
    const names = ['offline_mode', 'read_only', 'super_read_only', 'transaction_read_only']
    const statements = names.map(name => `SET GLOBAL ${name} = '${value}';`)
    assert.ok(env.includes(`KOVO_MYRUNNING=${statements.join('\n')}`), which)
    const s0Args = env
      .filter(entry => entry.startsWith('KOVO_MYARG_'))
      .map(entry => entry.slice(entry.indexOf('=') + 1))
    assert.deepEqual(refusalsOf(s0Args), ['OFF', 'OFF', 'OFF', 'OFF'], which)
  }
})

test('SET GLOBAL write refusals: only what the flavor has, under the names it lists; an unsaid one refuses', async t => {
  const refusals = async (writeRefusals: MysqlForkWriteRefusals) =>
    (await freeze(t, 'mariadb', { writeRefusals })).spec.writeRefusalSql
  assert.deepEqual(await refusals({ read_only: 'ON' }), [
    "SET GLOBAL read_only = 'ON';",
    "SET GLOBAL transaction_read_only = 'OFF';",
    "SET GLOBAL tx_read_only = 'OFF';",
  ])
  // An older server has no `transaction_read_only`.
  assert.deepEqual(await refusals({ transaction_read_only: null, tx_read_only: 'ON' }), [
    "SET GLOBAL read_only = 'OFF';",
    "SET GLOBAL tx_read_only = 'ON';",
  ])
  await assert.rejects(refusals({ read_only: null }), /lists no running read_only/)
  await assert.rejects(
    refusals({ transaction_read_only: null, tx_read_only: null }),
    /lists no running transaction_read_only/,
  )
  await assert.rejects(refusals({ read_only: '' }), /is not whole/)
})

test('SET PERSIST: a component or plugin setting the restore server does not know ends the S_0 restore by name', async t => {
  const { engine, spec } = await freeze(t, 'mysql', {
    cmdline: ['mysqld', '--loose-x=1', '--plugin-load-add', 'mysql_clone.so'],
    persisted: [
      ['clone_max_concurrency', '4'],
      ['validate_password.policy', 'LOW'],
    ],
  })
  const strict = ['--clone_max_concurrency=4', '--validate_password.policy=LOW']
  assert.deepEqual(spec.passthroughArgs, [
    ...['--loose-x=1', '--plugin-load-add', 'mysql_clone.so'],
    ...strict,
  ])
  // The real init script over a server as MySQL 8 answers: `--initialize` knows no plugin's or component's setting,
  // the server itself the loaded plugin's only.
  const dir = mkdtempSync(join(tmpdir(), 'kfms-s0-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const server = join(dir, 'mysqld')
  const log = join(dir, 'argv')
  const body = [
    '#!/bin/sh',
    `printf '%s\\n' "$@" -- >> '${log}'`,
    'known=clone_max_concurrency',
    'for a in "$@"; do [ "$a" = --initialize-insecure ] && known=none; done',
    'for a in "$@"; do case "$a" in',
    '  --$known=*) ;;',
    `  --clone_*|--validate_password.*) echo "[ERROR] unknown variable '\${a#--}'." >&2; exit 1 ;;`,
    'esac; done',
  ]
  writeFileSync(server, body.join('\n'), { mode: 0o755 })
  const [init = []] = engine.mysqlS0Inits
  const env = Object.fromEntries(
    flagValues(init, '--env').map(e => [e.slice(0, e.indexOf('=')), e.slice(e.indexOf('=') + 1)]),
  )
  const ran = spawnSync('sh', ['-c', init.at(-1) ?? ''], {
    env: { PATH: process.env.PATH, ...env, KOVO_MYSERVER: server, KOVO_MYADMIN: 'false' },
    encoding: 'utf8',
    timeout: 5_000,
  })
  assert.ok(ran.status !== null && ran.status !== 0, `exit ${ran.status}: ${ran.stderr}`)
  assert.match(ran.stderr, /unknown variable 'validate_password\.policy=LOW'/)
  const [initialize = [], boot = []] = readFileSync(log, 'utf8')
    .split('\n--\n')
    .map(argv => argv.split('\n'))
  assert.deepEqual(initialize.slice(0, 6), [
    ...['--no-defaults', '--loose-x=1', '--loose-plugin-load-add', 'mysql_clone.so'],
    ...strict.map(arg => arg.replace('--', '--loose-')),
  ])
  assert.deepEqual(boot.slice(0, 6), ['--no-defaults', ...spec.passthroughArgs])
})

test('accounts: only network-independent hosts restore; any network-spelled host refuses the freeze', async t => {
  for (const host of ['%', 'localhost', '127.0.0.1', '::1']) {
    const accounts = [
      ...stockAccounts('mariadb'),
      { user: 'x', host, create: `CREATE USER \`x\`@\`${host}\`` },
    ]
    const { staged } = await freeze(t, 'mariadb', { accounts })
    assert.ok(
      lines(staged.get('/kovo-my-pre-users.sql')).includes(
        `CREATE USER IF NOT EXISTS \`x\`@\`${host}\`;`,
      ),
      host,
    )
  }
  for (const host of ['172.18.%', '10.0.0.5', 'web', '172.18.0.0/255.255.0.0']) {
    const accounts = [...stockAccounts('mysql'), { user: 'app2', host }]
    await assert.rejects(
      freeze(t, 'mysql', { accounts }),
      /admits clients by network address/,
      host,
    )
  }
})

test('non-root fallback: only the attested identities restore, with their own passwords and grants', async t => {
  const accounts = stockAccounts('mariadb')
  const odd = { ...APP('mariadb'), auth: { kind: 'password_env', password: "it's\\pw" } } as const
  const { spec, staged, engine } = await freeze(t, 'mariadb', { rootPassword: null, accounts }, [
    odd,
  ])
  assert.equal(spec.login.user, 'app')
  assert.equal(spec.accounts.kind, 'attested_identities')
  assert.ok(
    !engine.queries.some(q => q.includes('FROM mysql.user')),
    'no mysql.user read without SELECT',
  )
  assert.equal(engine.mysqlDumps[0]?.[2], "MYSQL_PWD=it's\\pw")
  const pre = lines(staged.get('/kovo-my-pre-users.sql'))
  const create = pre.indexOf("CREATE USER `app`@`%` IDENTIFIED BY 'it''s\\pw';")
  assert.ok(create > pre.indexOf("SET SESSION sql_mode = 'NO_BACKSLASH_ESCAPES';"), pre.join('\n'))
  assert.equal(pre.filter(l => l.startsWith('CREATE USER ')).length, 1, 'never wider than live')
  const post = lines(staged.get('/kovo-my-post-grants.sql'))
  assert.ok(post.includes('GRANT ALL PRIVILEGES ON `app`.* TO `app`@`%`;'))
  assert.equal(
    post.at(-1),
    'DROP USER IF EXISTS `root`@`localhost`;',
    'no admin survives on the clone',
  )

  const other = { ...APP('mariadb'), auth: { kind: 'password_env', password: 'other' } } as const
  await assert.rejects(
    freeze(t, 'mariadb', { rootPassword: null }, [APP('mariadb'), other]),
    /no single attested password/,
  )
  const local = { ...APP('mariadb'), auth: { kind: 'container_local' } } as const
  await assert.rejects(
    freeze(t, 'mariadb', { rootPassword: null }, [local]),
    /no attested password/,
  )
  await assert.rejects(
    freeze(t, 'mariadb', { rootPassword: null, currentUser: 'app@172.18.%' }),
    /admits clients by network address/,
  )
})

test('S_0 init container: hardened, offline, env-only values, read-only staged files, SIGTERM shutdown', async t => {
  const { engine, spec } = await freeze(t, 'mysql', {
    cmdline: ['mysqld', '--character-set-server=utf8mb4'],
    lowerCaseTableNames: '1',
  })
  const [init] = engine.mysqlS0Inits
  assert.ok(init && engine.mysqlS0Inits.length === 1)
  assertSandboxRuleArgv(init, 'lab')
  const at = (flag: string) => init[init.indexOf(flag) + 1]
  assert.equal(at('--network'), 'none')
  assert.equal(at('--user'), spec.user)
  assert.equal(at('--cap-drop'), 'ALL')
  assert.equal(at('--security-opt'), 'no-new-privileges')
  assert.ok(init.includes('--read-only') && init.includes('--rm') && init.includes('--pull=never'))
  assert.deepEqual(flagValues(init, '--tmpfs'), ['/tmp'])
  assert.deepEqual(
    flagValues(init, '--env').filter(e => e.startsWith('KOVO_MY')),
    [
      'KOVO_MYFLAVOR=mysql',
      'KOVO_MYSERVER=mysqld',
      'KOVO_MYCLIENT=mysql',
      'KOVO_MYADMIN=mysqladmin',
      'KOVO_MYDATA=/var/lib/mysql',
      'KOVO_MYLCTN=1',
      `KOVO_MYRUNNING=${spec.writeRefusalSql.join('\n')}`,
      ...['--character-set-server=utf8mb4', ...S0_OWN_ARGS].map(
        (arg, at) => `KOVO_MYARG_${at}=${arg}`,
      ),
    ],
  )
  const binds = flagValues(init, '--mount').filter(m => m.startsWith('type=bind'))
  assert.deepEqual(
    binds.map(m => m.split(',').find(f => f.startsWith('target='))),
    [
      'target=/kovo-my-pre-users.sql',
      'target=/kovo-my-dump.sql',
      'target=/kovo-my-post-grants.sql',
    ],
  )
  assert.ok(binds.every(m => m.endsWith(',readonly')))
  const script = init.at(-1) ?? ''
  assert.ok(
    !script.includes('mysqld') && !script.includes('utf8mb4'),
    'no value is spliced into the script',
  )
  assert.match(script, /--initialize-insecure/)
  assert.match(script, /--skip-networking \$X/)
  assert.match(script, /kill -TERM "\$PID"\nwait "\$PID"\nprintf /)
  assert.ok(
    script.endsWith('"$KOVO_MYRUNNING" > "$KOVO_MYDATA/kovo-running.sql"'),
    "S_0 stages no warm reset: a baseline is the clone's own",
  )
  assert.doesNotMatch(script, /SHUTDOWN/i, 'no SQL shutdown privilege involved')
})

test('mounts: packaged socket dirs and a writable shared datadir refuse; a mutually read-only config does not', async t => {
  const engine = mysqlForkEngine({
    network: NET,
    servers: [{ container: DB, aliases: ['db'] }],
    flavor: 'mariadb',
  })
  const { exec } = harness(t, engine)
  const dir = mkdtempSync(join(tmpdir(), 'kfms-cfg-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  writeFileSync(join(dir, 'kovo.cnf'), '[mysqld]\n')
  const signal = AbortSignal.timeout(2_000)
  const config = {
    kind: 'bind',
    source: join(dir, 'kovo.cnf'),
    target: '/etc/mysql/conf.d/kovo.cnf',
  } as const
  const data = { kind: 'volume', name: `${DB}-data`, target: '/var/lib/mysql' } as const
  const files = { kind: 'volume', name: `${DB}-files`, target: '/var/lib/mysql-files' } as const
  const liveMounts = [
    { ...data, readOnly: false },
    { ...files, readOnly: false },
    { ...config, readOnly: true },
  ]
  const shared = (primary: Parameters<typeof hasSharedPgMount>[1]['primaryMounts']) =>
    attestedShare(
      hasSharedPgMount(
        exec,
        {
          primaryMounts: primary,
          livePgMounts: liveMounts,
          otherMounts: [],
          mountCache: new LabForkMountCache(),
          unixSocketDirs: ['/run/mysqld'],
          signal,
        },
        MARIADB_ADAPTER.packagedSocketDirs,
      ),
    )
  for (const target of ['/var/run/mysqld', '/run/mysqld', '/run'])
    assert.equal(
      await shared([{ kind: 'bind', source: dir, target, readOnly: true }]),
      true,
      target,
    )
  assert.equal(
    await shared([{ ...data, target: '/srv/data', readOnly: true }]),
    true,
    'writable datadir',
  )
  assert.equal(
    await shared([{ ...files, target: '/import', readOnly: true }]),
    true,
    'secure_file_priv dir',
  )
  assert.equal(await shared([{ ...config, target: '/srv/app/db.cnf', readOnly: true }]), false)
  assert.equal(await shared([{ ...config, target: '/srv/app/db.cnf', readOnly: false }]), true)
})

test('isolation: clones only on the fork bridge answering live names; stop --time 0 teardown is idempotent', async t => {
  const { engine, h, s0, signal } = await freeze(t, 'mariadb')
  const ledger: ForkLedger = { runId: 'run-my', created: [] }
  const iso = clonedOrThrow(
    await startForkIsolation(
      h.io,
      {
        runId: 'run-my',
        servers: [s0],
        peers: [],
        resolver: ENGINE_INTERNAL,
        ...noSiblings(NET),
        readyTimeoutMs: 1_000,
        signal,
      },
      ledger,
    ),
  )
  const [clone] = engine.mysqlClones
  assert.ok(clone && engine.mysqlClones.length === 1)
  assertSandboxRuleArgv(clone, 'lab')
  assert.deepEqual(flagValues(clone, '--network'), [iso.network])
  for (const alias of ['db', 'mysql', DB])
    assert.ok(flagValues(clone, '--network-alias').includes(alias), alias)
  assert.equal(clone[clone.indexOf('--user') + 1], '999:999')
  assert.ok(clone.includes('--read-only'))
  assert.deepEqual(flagValues(clone, '--tmpfs'), ['/tmp', '/run/mysqld'])
  assert.deepEqual(clone.slice(clone.indexOf('--entrypoint'), clone.indexOf('--entrypoint') + 4), [
    '--entrypoint',
    'mariadbd',
    '--',
    s0.spec.image,
  ])
  const name = nameOf(clone)
  assert.ok(
    h.calls.some(
      a => a.join(' ') === `exec ${name} mariadb-admin ping --protocol=TCP -h127.0.0.1 -P3306`,
    ),
    'ready once the clone answers ping over TCP',
  )
  await stopForkIsolation(h.io, ledger)
  assert.deepEqual(ledger.created, [])
  const stop = h.calls.findIndex(a => a.join(' ') === `container stop --time 0 ${name}`)
  const rm = h.calls.findIndex(a => a.join(' ') === `container rm --force --volumes ${name}`)
  assert.ok(stop >= 0 && rm > stop, 'stop --time 0, then rm --force --volumes')
  const before = h.calls.length
  await stopForkIsolation(h.io, ledger)
  assert.equal(h.calls.length, before, 'a second stop touches nothing')
  await dropServerS0(h.io, 'run-my', s0)
  assert.deepEqual(engine.removedNetworks, [iso.network])
  assert.deepEqual(
    [...engine.removedVolumes].sort(),
    [...engine.volumes].sort(),
    'no volume outlives the run',
  )
})

test('@@hostname `localhost`: root@localhost stays the live bootstrap account, restored last (never dropped)', async t => {
  const { staged } = await freeze(t, 'mariadb', { hostname: 'localhost' })
  const post = lines(staged.get('/kovo-my-post-grants.sql'))
  assert.deepEqual(post.slice(-2), [
    'FLUSH PRIVILEGES;',
    `ALTER USER \`root\`@\`localhost\` IDENTIFIED BY PASSWORD ${mariaHash('root')};`,
  ])
  assert.ok(!post.some(l => l.startsWith('DROP USER IF EXISTS `root`@`localhost`')))
})

for (const [flavor, admin] of [
  ['mariadb', 'mariadb-admin'],
  ['mysql', 'mysqladmin'],
] as const) {
  test(`booted ${flavor} readiness: pinged by \`${admin}\` (the image's own admin binary) on its port`, async () => {
    const calls: string[][] = []
    const docker: DockerRunner = async args => {
      assertSandboxRuleArgv(args, 'lab')
      calls.push([...args])
      const [, ctr, bin] = args
      assert.equal(ctr, 'kovo-lab-sidecar-db')
      // A MariaDB 11.4 image ships only `mariadb*`, MySQL 8.x only `mysql*`.
      if (bin !== admin) throw new Error(`exec: "${bin}": executable file not found in $PATH`)
      return args.at(-1) === '--version' ? `${bin} Ver 10.0\n` : ''
    }
    await waitForContainerPort(docker, 'kovo-lab-sidecar-db', 3307, {
      kind: flavor,
      timeoutMs: 2_000,
    })
    const pings = calls.filter(a => a.includes('ping'))
    assert.deepEqual(pings, [
      ['exec', 'kovo-lab-sidecar-db', admin, 'ping', '-h', '127.0.0.1', '-P', '3307', '--silent'],
    ])
  })
}
