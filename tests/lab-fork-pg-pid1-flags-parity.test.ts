/**
 * Live-primary parity of every cloned-server engine (hermetic, < 2s, scripted engines of `tests/helpers/`): a clone and
 * the `S_0` restore server start with the settings the live server runs, wherever it got them (PID 1's own flags;
 * PostgreSQL's `config_file` and `postgresql.auto.conf`; MySQL / MariaDB option files; MySQL 8's `SET PERSIST`), and a PID 1 that hides them (`--init`, a supervisor) refuses
 * the freeze. A disposable PostgreSQL server never writes the live WAL archive and never runs a preloaded scheduler.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import {
  freezeServerS0,
  inspectClonedServerSpec,
} from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import type {
  ClonedServerAdapter,
  ClonedServerLive,
} from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { MARIADB_ADAPTER, MYSQL_ADAPTER } from '../src/server/runtime/lab/lab-fork-mysql-server.ts'
import { PG_ADAPTER } from '../src/server/runtime/lab/lab-fork-pg-server.ts'
import { hostForkIo } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { mysqlForkEngine, S0_OWN_ARGS } from './helpers/mysql-fork-server-engine.ts'
import {
  flagValues,
  PG_FORK_ENGINE_AUTO_CONF,
  PG_FORK_ENGINE_CONFIG_FILE,
  pgForkEngine,
} from './helpers/pg-fork-server-engine.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { clonedOrThrow } from './helpers/volume-clone-results.ts'

const NETWORK = 'app-a_default'
const SERVER = { container: 'app-a-db-1', aliases: ['db'] }

/** The first argument the MySQL-family clone sets itself, after every live setting. */
const STANDALONE = '--loose-group-replication-start-on-boot=OFF'

type FileSettings = readonly (readonly [string, string])[]

/** One engine's server binary, a live flag of its own, and the scripted container engine around it. */
interface EngineCase {
  readonly adapter: ClonedServerAdapter
  readonly bin: string
  readonly flag: readonly string[]
  readonly engine: (pid1: readonly string[], fileSettings: FileSettings) => ScriptedEngine
}
interface ScriptedEngine {
  readonly answer: (argv: readonly string[]) => string | undefined
  readonly inits: readonly string[][]
}

const mysqlCase = (adapter: ClonedServerAdapter, flavor: 'mysql' | 'mariadb', bin: string) => ({
  adapter,
  bin,
  flag: ['--character-set-server=latin1'],
  engine: (cmdline: readonly string[]): ScriptedEngine => {
    const engine = mysqlForkEngine({ network: NETWORK, servers: [SERVER], flavor, cmdline })
    return { answer: engine.answer, inits: engine.mysqlS0Inits }
  },
})

/** Every cloned-server engine: a new one does not compile until it is proven here. */
const ENGINES: Readonly<Record<ClonedServerLive['engine'], EngineCase>> = {
  postgres: {
    adapter: PG_ADAPTER,
    bin: 'postgres',
    flag: ['-c', 'shared_preload_libraries=auto_explain'],
    engine: (pid1, fileSettings) => {
      const engine = pgForkEngine({ network: NETWORK, servers: [SERVER], fileSettings })
      return {
        answer: argv =>
          argv.at(-1) === '/proc/1/cmdline' ? `${pid1.join('\u0000')}\u0000` : engine.answer(argv),
        inits: engine.s0Inits,
      }
    },
  },
  mysql: mysqlCase(MYSQL_ADAPTER, 'mysql', 'mysqld'),
  mariadb: mysqlCase(MARIADB_ADAPTER, 'mariadb', 'mariadbd'),
}

/** The clone's server command and the `S_0` init's env over a live server started as `pid1`. */
async function cloneAndInit(
  t: TestContext,
  { adapter, engine }: EngineCase,
  pid1: readonly string[],
  fileSettings: FileSettings = [],
) {
  const stateDir = mkdtempSync(join(tmpdir(), 'kfpp-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const scripted = engine(pid1, fileSettings)
  const docker: DockerRunner = async args => {
    const out = scripted.answer(args)
    if (out === undefined && args[0] === 'exec') throw new Error(`exec failed: ${args.join(' ')}`)
    return out ?? ''
  }
  const exec = {
    run: (argv: readonly string[]) => docker([...argv]),
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
  const supervisor = new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid })
  const live = adapter.liveOf({
    ...{ engine: adapter.engine, container: SERVER.container, user: 'app', database: 'app' },
    auth: { kind: 'password_env', password: 'pw' },
  })
  const signal = AbortSignal.timeout(5_000)
  const inspected = { live, networkNames: [NETWORK], fronts: () => [], signal }
  const spec = await inspectClonedServerSpec(adapter, exec, inspected)
  const io = hostForkIo({ docker, exec, supervisor })
  clonedOrThrow(
    await freezeServerS0(adapter, io, { runId: 'run-pid1', spec, identities: [live], signal }),
  )
  const [init] = scripted.inits
  assert.ok(init, 'the S_0 init container ran')
  return { command: adapter.serverCommand(spec), initEnv: flagValues(init, '--env').join('\n') }
}

for (const [name, engine] of Object.entries(ENGINES)) {
  test(`${name}: a live server flag rides to the clone and to the S_0 restore server`, async t => {
    const { command, initEnv } = await cloneAndInit(t, engine, [engine.bin, ...engine.flag])
    assert.equal(command.entrypoint, engine.bin)
    const at = command.args.indexOf(engine.flag[0] ?? '')
    assert.deepEqual(command.args.slice(at, at + engine.flag.length), engine.flag)
    assert.ok(initEnv.includes(engine.flag.at(-1) ?? ''), initEnv)
  })

  test(`${name}: clean twin: a live server without flags adds none to the clone`, async t => {
    const { command, initEnv } = await cloneAndInit(t, engine, [engine.bin])
    const flag = engine.flag.at(-1) ?? ''
    assert.ok(!command.args.includes(flag) && !initEnv.includes(flag))
  })

  for (const wrapper of ['/sbin/docker-init', 'tini', '/usr/bin/supervisord'])
    test(`${name}: a ${wrapper} PID 1 hides the server's flags and refuses the freeze`, async t => {
      const pid1 = [wrapper, '--', engine.bin, ...engine.flag]
      await assert.rejects(cloneAndInit(t, engine, pid1), /PID 1 of app-a-db-1 is/)
    })
}

/** The last value a command line gives each `-c` setting (PostgreSQL: the last one wins). */
const settingsOf = (args: readonly string[]): Map<string, string> =>
  new Map(
    flagValues(args, '-c').map(a => [a.slice(0, a.indexOf('=')), a.slice(a.indexOf('=') + 1)]),
  )

test('postgres: config_file and postgresql.auto.conf settings ride along, under the live flags', async t => {
  const pid1 = ['postgres', '-c', 'config_file=/etc/app/pg.conf', '-c', 'work_mem=8MB']
  const { command, initEnv } = await cloneAndInit(t, ENGINES.postgres, pid1, [
    ['app.greeting', "it's, here"],
    ['max_connections', '300'],
    ['ssl', 'on'],
    ['work_mem', '4MB'],
  ])
  const settings = settingsOf(command.args)
  assert.equal(settings.get('app.greeting'), "it's, here")
  assert.equal(settings.get('max_connections'), '300')
  assert.equal(settings.get('work_mem'), '8MB', 'a command line flag beats the file')
  for (const owned of ['config_file', 'ssl']) assert.ok(!settings.has(owned), owned)
  assert.ok(initEnv.includes('max_connections=300'))
})

test('postgres: neither disposable server archives, replicates or runs a preloaded scheduler', async t => {
  const pid1 = [
    ...['postgres', '-c', 'archive_mode=on', '-c', 'archive_command=cp %p /mnt/wal/%f'],
    ...['--primary-conninfo=host=db-0', '-c', 'shared_preload_libraries=pg_cron,auto_explain'],
  ]
  const { command, initEnv } = await cloneAndInit(t, ENGINES.postgres, pid1, [
    ['archive_library', 'basic_archive'],
    ['restore_command', 'cp /mnt/wal/%f %p'],
    ['shared_preload_libraries', '"$libdir/pg_net", pg_cron'],
  ])
  const settings = settingsOf(command.args)
  assert.equal(settings.get('archive_mode'), 'off')
  for (const off of ['archive_command', 'archive_library', 'restore_command', 'primary_conninfo'])
    assert.equal(settings.get(off), '', off)
  assert.equal(settings.get('shared_preload_libraries'), 'auto_explain')
  assert.ok(!command.args.some(a => a.includes('pg_cron') || a.includes('pg_net')))
  assert.ok(!initEnv.includes('/mnt/wal') && !initEnv.includes('db-0'), initEnv)
  // The offline restore needs the library for the dump's `CREATE EXTENSION`; its launcher runs no job.
  assert.ok(initEnv.includes("'shared_preload_libraries=pg_cron,auto_explain'"), initEnv)
  assert.ok(initEnv.includes("'cron.launch_active_jobs=off'"), initEnv)
})

/** The value the `S_0` restore server runs a setting with (the last `-c` wins), off its `KOVO_PGOPTIONS` env entry. */
const restoredSetting = (initEnv: string, name: string): string | undefined =>
  [...initEnv.matchAll(/'-c' '([^'=]+)=([^']*)'/g)].filter(([, set]) => set === name).at(-1)?.[2]

const READ_ONLY = 'default_transaction_read_only'
const READ_ONLY_SOURCES: readonly (readonly [string, readonly string[], FileSettings])[] = [
  ['a -c flag', ['-c', `${READ_ONLY}=on`], []],
  ['a long flag', ['--default-transaction-read-only=on'], []],
  ['its config files', [], [[READ_ONLY, 'on']]],
]
for (const [source, flags, fileSettings] of READ_ONLY_SOURCES)
  test(`postgres: read-only by default from ${source}: the S_0 restore writes, the clone stays read-only`, async t => {
    const pid1 = ['postgres', ...flags]
    const { command, initEnv } = await cloneAndInit(t, ENGINES.postgres, pid1, fileSettings)
    assert.equal(restoredSetting(initEnv, READ_ONLY), 'off', initEnv)
    const served = flagValues(command.args, '-c').map(a => a.replaceAll('-', '_'))
    assert.deepEqual(
      served.filter(a => a.startsWith(READ_ONLY)),
      [`${READ_ONLY}=on`],
    )
  })

test('postgres: clean twin: a writable live server adds no read-only default to the clone', async t => {
  const { command } = await cloneAndInit(t, ENGINES.postgres, ['postgres'])
  assert.ok(!command.args.some(a => a.includes(READ_ONLY)), command.args.join(' '))
})

/** A PostgreSQL case whose login reads `pg_authid` and `pg_file_settings` as told, over the given config files. */
const pgPrivilegeCase = (
  input: Pick<
    Parameters<typeof pgForkEngine>[0],
    'authid' | 'fileSettingsReadable' | 'fileSettings' | 'runningSettings' | 'configFiles'
  >,
  dumps: { current: readonly string[][] } = { current: [] },
): EngineCase => ({
  ...ENGINES.postgres,
  engine: () => {
    const engine = pgForkEngine({ network: NETWORK, servers: [SERVER], ...input })
    dumps.current = engine.dumps
    return { answer: engine.answer, inits: engine.s0Inits }
  },
})

test('postgres: pg_authid and pg_file_settings privileges are read apart, each deciding its own fact', async t => {
  const warned = t.mock.method(console, 'warn', () => undefined)
  const dumps = { current: [] as readonly string[][] }
  const file = PG_FORK_ENGINE_CONFIG_FILE
  const running = [{ n: 'max_connections', v: '300', s: 'configuration file', f: file }]
  const fileSettings = [['max_connections', '200']] as const
  for (const authid of ['t', 'f'] as const)
    for (const fileSettingsReadable of ['t', 'f'] as const) {
      const input = { authid, fileSettingsReadable, fileSettings, runningSettings: running }
      const { command } = await cloneAndInit(t, pgPrivilegeCase(input, dumps), ['postgres'])
      const which = `authid=${authid} fileSettings=${fileSettingsReadable}`
      const served = settingsOf(command.args).get('max_connections')
      assert.equal(served, fileSettingsReadable === 't' ? '200' : '300', which)
      const [dump = []] = dumps.current
      assert.equal(dump.includes('--no-role-passwords'), authid === 'f', which)
    }
  assert.equal(warned.mock.callCount(), 0, 'nothing was lost')
})

test('postgres: without pg_file_settings the running settings ride along and every lost one is named', async t => {
  const warned = t.mock.method(console, 'warn', () => undefined)
  const extra = '/etc/app/extra.conf'
  const { command } = await cloneAndInit(
    t,
    pgPrivilegeCase({
      fileSettingsReadable: 'f',
      runningSettings: [
        { n: 'port', v: '5432', s: 'command line', f: null },
        { n: 'shared_buffers', v: '16384', s: 'configuration file', f: PG_FORK_ENGINE_CONFIG_FILE },
        { n: 'TimeZone', v: 'Etc/UTC', s: 'configuration file', f: extra },
      ],
      configFiles: {
        [PG_FORK_ENGINE_CONFIG_FILE]:
          "# app.commented = 'x'\nshared_buffers = 128MB\nport = 6000\napp.tenant_mode = 'strict'\ninclude_dir 'conf.d'\n",
        [PG_FORK_ENGINE_AUTO_CONF]: "statement_timeout = '5s'\n",
        [extra]: "timezone 'Etc/UTC'\n  App.Region='eu'",
      },
    }),
    ['postgres'],
  )
  const settings = settingsOf(command.args)
  assert.equal(settings.get('shared_buffers'), '16384')
  assert.equal(settings.get('TimeZone'), 'Etc/UTC')
  assert.equal(warned.mock.callCount(), 1)
  assert.match(
    String(warned.mock.calls[0]?.arguments[0]),
    /without these config file settings: app\.tenant_mode, include_dir 'conf\.d', statement_timeout, app\.region$/,
  )
})

for (const flavor of ['mysql', 'mariadb'] as const) {
  const { bin } = ENGINES[flavor]
  const optionCase = (
    optionFiles: (flags: readonly string[]) => readonly string[],
  ): EngineCase => ({
    ...ENGINES[flavor],
    engine: cmdline => {
      const servers = [SERVER]
      const engine = mysqlForkEngine({ network: NETWORK, servers, flavor, cmdline, optionFiles })
      return { answer: engine.answer, inits: engine.mysqlS0Inits }
    },
  })

  test(`${flavor}: option file settings ride along, under the live flags`, async t => {
    const live = optionCase(() => [
      ...['--datadir=/live', '--user=mysql', '--ssl-cert=/etc/app/cert.pem', '--skip-name-resolve'],
      ...['--init_connect=SET NAMES utf8mb4', '--max-connections=77', '--sql_mode='],
    ])
    const { command, initEnv } = await cloneAndInit(t, live, [bin, '--max-connections=99'])
    assert.equal(command.entrypoint, bin)
    const own = command.args.indexOf(STANDALONE)
    assert.deepEqual(command.args.slice(0, own), [
      ...['--no-defaults', '--skip-name-resolve', '--init_connect=SET NAMES utf8mb4'],
      ...['--max-connections=77', '--sql_mode=', '--max-connections=99'],
    ])
    assert.ok(initEnv.includes('=--init_connect=SET NAMES utf8mb4'), initEnv)
  })

  test(`${flavor}: a live --defaults-file is read where it is and never named to the clone`, async t => {
    const live = optionCase(flags =>
      flags.join() === '--defaults-file=/etc/app/my.cnf' ? ['--max-connections=77'] : [],
    )
    const pid1 = [bin, '--defaults-file=/etc/app/my.cnf', '--sql-mode=ANSI']
    const { command, initEnv } = await cloneAndInit(t, live, pid1)
    assert.deepEqual(command.args.slice(0, 3), [
      ...['--no-defaults', '--max-connections=77', '--sql-mode=ANSI'],
    ])
    assert.ok(!initEnv.includes('/etc/app/my.cnf'), initEnv)
  })

  test(`${flavor}: an option value that reads as another option refuses the freeze`, async t => {
    const live = optionCase(() => ['--init_connect=SELECT 1 -- note'])
    await assert.rejects(cloneAndInit(t, live, [bin]), /options are ambiguous/)
  })
}

/** A live server whose option files and command line both set `sql_mode`, over the given `SET PERSIST` settings. */
const persistCase = (
  flavor: 'mysql' | 'mariadb',
  persisted: Parameters<typeof mysqlForkEngine>[0]['persisted'],
  persistedGlobalsLoad: 'ON' | 'OFF' = 'ON',
): EngineCase => ({
  ...ENGINES[flavor],
  engine: cmdline => {
    const optionFiles = () => ['--sql_mode=TRADITIONAL']
    const servers = [SERVER]
    const live = { cmdline, optionFiles, persisted, persistedGlobalsLoad }
    const engine = mysqlForkEngine({ network: NETWORK, servers, flavor, ...live })
    return { answer: engine.answer, inits: engine.mysqlS0Inits }
  },
})

test('mysql: SET PERSIST settings come last, over the option files and the live flags', async t => {
  const live = persistCase('mysql', [
    ['port', '3307'],
    ['sql_mode', 'ANSI_QUOTES'],
    ['validate_password.policy', 'LOW'],
  ])
  const { command, initEnv } = await cloneAndInit(t, live, ['mysqld', '--sql-mode=ANSI'])
  const own = command.args.indexOf(STANDALONE)
  assert.deepEqual(command.args.slice(0, own), [
    ...['--no-defaults', '--sql_mode=TRADITIONAL', '--sql-mode=ANSI'],
    ...['--sql_mode=ANSI_QUOTES', '--validate_password.policy=LOW'],
  ])
  assert.ok(initEnv.includes('KOVO_MYARG_2=--sql_mode=ANSI_QUOTES'), initEnv)
})

/** The live server's place in a replication topology and its write refusals, as `[name, value]`. */
const TOPOLOGY = [
  ['group_replication_group_seeds', 'db-0:33061,db-1:33061'],
  ['group_replication_start_on_boot', 'ON'],
  ['offline_mode', 'ON'],
  ['read_only', 'ON'],
  ['replica_parallel_workers', '4'],
  ['report_host', 'db-0'],
  ['server_id', '4021'],
  ['super_read_only', 'ON'],
] as const
const asFlags = TOPOLOGY.map(([name, value]) => `--${name}=${value}`)
const NO_FLAGS: readonly string[] = []

for (const [source, live] of [
  ['option file', { cmdline: ['mysqld'], optionFiles: () => asFlags }],
  ['PID 1', { cmdline: ['mysqld', ...asFlags], optionFiles: () => NO_FLAGS }],
  ['SET PERSIST', { cmdline: ['mysqld'], optionFiles: () => NO_FLAGS, persisted: TOPOLOGY }],
] as const)
  test(`mysql: ${source} write refusals reach the clone, never the S_0 restore; group membership neither`, async t => {
    const scripted: EngineCase = {
      ...ENGINES.mysql,
      engine: () => {
        const engine = mysqlForkEngine({
          ...{ network: NETWORK, servers: [SERVER], flavor: 'mysql' },
          writeRefusals: { offline_mode: 'ON', read_only: 'ON', super_read_only: 'ON' },
          ...live,
        })
        return { answer: engine.answer, inits: engine.mysqlS0Inits }
      },
    }
    const { command, initEnv } = await cloneAndInit(t, scripted, live.cmdline)
    const kept = ['--replica_parallel_workers=4', '--report_host=db-0', '--server_id=4021']
    const own = command.args.indexOf(STANDALONE)
    assert.deepEqual(command.args.slice(0, own), ['--no-defaults', ...kept])
    // The clone's statement journal, then (writable boot) its init file sets what the live server runs.
    assert.deepEqual(command.args.slice(own + 1, own + 4), [
      '--general-log=ON',
      '--log-output=TABLE',
      '--init-file=/var/lib/mysql/kovo-running.sql',
    ])
    for (const name of ['offline_mode', 'read_only', 'super_read_only'])
      assert.ok(initEnv.includes(`SET GLOBAL ${name} = 'ON';`), name)
    // The last value of an option wins: every refusal is lifted after the live settings.
    assert.deepEqual(
      initEnv.split('\n').filter(line => line.startsWith('KOVO_MYARG_')),
      [...kept, ...S0_OWN_ARGS].map((arg, at) => `KOVO_MYARG_${at}=${arg}`),
    )
  })

test('mysql: a saved value the live server does not run (PERSIST_ONLY, load OFF) never reaches the clone', async t => {
  const settings = [
    ['back_log', '80', { saved: '900', source: 'COMPILED' }],
    ['max_connections', '151', { saved: '77', source: 'COMPILED' }],
    ['wait_timeout', '60', { saved: null, source: 'DYNAMIC' }],
  ] as const
  for (const load of ['ON', 'OFF'] as const) {
    const { command } = await cloneAndInit(t, persistCase('mysql', settings, load), ['mysqld'])
    assert.deepEqual(command.args.slice(0, command.args.indexOf(STANDALONE)), [
      ...['--no-defaults', '--sql_mode=TRADITIONAL'],
      ...['--back_log=80', '--max_connections=151'],
    ])
  }
})

// The engine helper fails any read of a table or variable these servers do not have (persistence, `mysql.role_edges`,
// `print_identified_with_as_hex`).
for (const [name, flavor] of [
  ['mariadb', 'mariadb'],
  ['mysql 5.7', 'mysql'],
] as const)
  test(`${name}: a server without SET PERSIST freezes with its files and flags only`, async t => {
    const { bin } = ENGINES[flavor]
    const { command } = await cloneAndInit(t, persistCase(flavor, null), [bin, '--sql-mode=ANSI'])
    const own = command.args.indexOf(STANDALONE)
    const kept = ['--no-defaults', '--sql_mode=TRADITIONAL', '--sql-mode=ANSI']
    assert.deepEqual(command.args.slice(0, own), kept)
  })
