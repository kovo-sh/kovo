/**
 * Rung 1 (real engine) for per-fork cloned MySQL / MariaDB isolation (`lab-fork-mysql-server.ts`), against local
 * `mariadb:11.4` and `mysql:8.4.2` (never pulled): a live server `db` on a labelled `--internal` network holds two
 * databases (`app`, sibling `app2`), a routine and a trigger whose `DEFINER` is the app account, a table-level grant
 * on the sibling, an app account on the image's default auth plugin (`mysql_native_password` on MariaDB,
 * `caching_sha2_password` on MySQL) and a read-only config file bind.
 *
 * Through the REAL adapter (`inspectClonedServerSpec` -> `freezeServerS0` -> `startForkIsolation`), a probe container
 * ONLY on the fork bridge reaches the clone by the live alias `db` with the live passwords: the sibling database, the
 * routine, the trigger, the table grant and the auth plugin all hold there; passwordless and wrong-password root are
 * refused over TCP; destructive fork statements (rows, `DROP DATABASE`, `ALTER USER`) never reach the live server; the
 * live address is unreachable from the bridge. A primary bind of the live config file is admitted only when both
 * sides are read-only; one mounting a packaged socket dir is refused. `stopForkIsolation` + `dropServerS0` leave zero
 * containers, volumes or networks the code under test created.
 *
 * Gate: the live case runs only with `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing daemon or image FAILS it; unset, it
 * is a named skip even when the daemon and images exist (never in merge gates). Every
 * setup container runs non-root, `--cap-drop ALL`, `no-new-privileges`, on internal networks only (SANDBOX-RULE);
 * every resource carries the run label and `t.after` reaps whatever is left.
 *
 * @landing-docker-images mariadb:11.4 mysql:8.4.2
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { promisify } from 'node:util'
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
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { hostForkIo } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { labRunLabels } from './helpers/lab-run-labels.ts'
import { noSiblings } from './helpers/fork-db-ports.ts'
import { listDockerSqliteFiles } from '../src/server/lab-proxy.ts'
import { clonedOrThrow } from './helpers/volume-clone-results.ts'

const execFileAsync = promisify(execFile)
const REQUIRE_DOCKER = process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'

interface Flavor {
  readonly image: string
  readonly engine: 'mysql' | 'mariadb'
  readonly client: string
  readonly admin: string
  readonly envPrefix: 'MARIADB' | 'MYSQL'
  readonly plugin: string
}

const FLAVORS: readonly Flavor[] = [
  {
    image: 'mariadb:11.4',
    engine: 'mariadb',
    client: 'mariadb',
    admin: 'mariadb-admin',
    envPrefix: 'MARIADB',
    plugin: 'mysql_native_password',
  },
  {
    image: 'mysql:8.4.2',
    engine: 'mysql',
    client: 'mysql',
    admin: 'mysqladmin',
    envPrefix: 'MYSQL',
    plugin: 'caching_sha2_password',
  },
]

/** A saved value whose second line reads as another setting (`init_replica`: no client session runs it). */
const PERSISTED_LINES = 'SET @a = 1;\nb\tc'

/** The official images' `mysql` uid:gid. */
const DB_USER = '999:999'

/** Why `image` cannot run here (no daemon, or the image is not cached), or `null` when it can. */
async function gapOf(image: string): Promise<string | null> {
  try {
    await execFileAsync('docker', ['info', '--format', '{{json .ServerVersion}}'], {
      timeout: 10_000,
    })
  } catch (err) {
    return `no docker daemon (${(err as Error).message.split('\n')[0]})`
  }
  try {
    await execFileAsync('docker', ['image', 'inspect', image], { timeout: 10_000 })
    return null
  } catch {
    return `${image} not cached locally (never pulled here)`
  }
}

function scratchDir(t: TestContext, prefix: string): string {
  const root = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(root, { recursive: true })
  const dir = mkdtempSync(join(root, prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const raw = async (args: readonly string[], signal?: AbortSignal): Promise<string> =>
  (await execFileAsync('docker', [...args], { signal, maxBuffer: 64 * 1024 * 1024 })).stdout

const docker: DockerRunner = async (args, signal, role) => {
  assertSandboxRuleArgv(args, role ?? 'lab')
  return raw(args, signal)
}

async function liveForkRoundTrip(t: TestContext, flavor: Flavor): Promise<void> {
  const runId = `kfmi-${flavor.engine}-${process.pid}-${Date.now().toString(36)}`
  const label = `dev.kovo.run=${runId}`
  const ids = async (kind: 'container' | 'volume' | 'network'): Promise<string[]> =>
    (
      await raw([
        kind,
        'ls',
        ...(kind === 'container' ? ['-a', '--format', '{{.Names}}'] : ['--format', '{{.Name}}']),
        ...['--filter', `label=${label}`],
      ])
    )
      .split('\n')
      .filter(Boolean)
  t.after(async () => {
    const containers = await ids('container')
    if (containers.length > 0)
      await raw(['container', 'rm', '--force', '--volumes', ...containers]).catch(() => '')
    const volumes = await ids('volume')
    if (volumes.length > 0) await raw(['volume', 'rm', '--force', ...volumes]).catch(() => '')
    const networks = await ids('network')
    if (networks.length > 0) await raw(['network', 'rm', ...networks]).catch(() => '')
  })
  const signal = AbortSignal.timeout(280_000)
  const hardened = [
    ...['--user', DB_USER, '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges'],
    ...['--log-driver', 'json-file'],
  ]
  const labels = labRunLabels(runId)
  const liveNet = `kovo-lab-livenet-${runId}`
  await docker(
    ['network', 'create', '--driver', 'bridge', '--internal', ...labels, liveNet],
    signal,
  )
  const cfgDir = scratchDir(t, 'kfmi-cfg-')
  chmodSync(cfgDir, 0o755)
  const cfgFile = join(cfgDir, 'kovo.cnf')
  // MySQL's `clone` plugin comes from the file: `--initialize` does not know the setting saved for it below.
  const plugin = flavor.engine === 'mysql' ? 'plugin-load-add=mysql_clone.so\n' : ''
  writeFileSync(
    cfgFile,
    `[mysqld]\nmax_connections=77\ninit_connect="SET NAMES utf8mb4"\n${plugin}`,
  )
  chmodSync(cfgFile, 0o644)
  const liveDb = `kovo-lab-livemy-${runId}`
  const p = flavor.envPrefix
  await docker(
    [
      ...['run', '-d', '--pull=never', '--name', liveDb, '--network', liveNet],
      ...['--network-alias', 'db', ...hardened, ...labels],
      ...['--mount', `type=bind,source=${cfgFile},target=/etc/mysql/conf.d/kovo.cnf,readonly`],
      // The live fixture's data is read through its client only: RAM-backed, its init never waits on host fsyncs.
      ...['--tmpfs', '/var/lib/mysql:uid=999,gid=999,mode=0750'],
      ...['--env', `${p}_ROOT_PASSWORD=root_pw`, '--env', `${p}_DATABASE=app`],
      ...['--env', `${p}_USER=app`, '--env', `${p}_PASSWORD=app_pw`, '--', flavor.image],
    ],
    signal,
  )
  const rootSql = async (sql: string): Promise<string> =>
    (
      await docker(
        [
          ...['exec', '--env', 'MYSQL_PWD=root_pw', liveDb, flavor.client],
          ...['--user=root', '--batch', '--raw', '--skip-column-names', `--execute=${sql}`],
        ],
        signal,
      )
    ).trim()
  // The entrypoint's own init server never listens on TCP: a TCP answer is the final server.
  for (let ready = false; !ready;) {
    signal.throwIfAborted()
    const ping = [liveDb, flavor.admin, '--protocol=TCP', '-h127.0.0.1', '--user=root', 'ping']
    ready = await docker(['exec', '--env', 'MYSQL_PWD=root_pw', ...ping], signal).then(
      () => rootSql('SELECT 1').then(out => out === '1'),
      () => false,
    )
    if (!ready) await new Promise(resolve => setTimeout(resolve, 500))
  }
  await rootSql(
    [
      'CREATE DATABASE app2',
      "CREATE TABLE app.t (id INT PRIMARY KEY, v VARCHAR(32)); INSERT INTO app.t VALUES (1, 'live-only')",
      'CREATE TABLE app.audit (n INT)',
      "CREATE TABLE app2.s (v VARCHAR(32)); INSERT INTO app2.s VALUES ('sibling')",
      "CREATE DEFINER = 'app'@'%' TRIGGER app.t_ai AFTER INSERT ON app.t FOR EACH ROW INSERT INTO app.audit VALUES (NEW.id)",
      "CREATE DEFINER = 'app'@'%' PROCEDURE app.rows_of_t() SELECT COUNT(*) FROM app.t",
      "GRANT SELECT, INSERT ON app2.s TO 'app'@'%'",
      // Saved in the data dir only (`mysqld-auto.cnf`): no option file or flag names it.
      ...(flavor.engine === 'mysql'
        ? [
            "SET PERSIST sql_mode = 'ANSI_QUOTES'",
            `SET PERSIST init_replica = '${PERSISTED_LINES}'`,
            'SET PERSIST clone_max_concurrency = 4',
            // Last: a replica's own settings, which would refuse the `S_0` restore if it kept them.
            'SET PERSIST server_id = 4021',
            'SET PERSIST super_read_only = ON',
          ]
        : []),
      // Running only: no file, flag or saved setting names them.
      ...['SET GLOBAL transaction_read_only = ON', 'SET GLOBAL read_only = ON'],
    ].join('; '),
  )
  const liveIp = JSON.parse(
    await docker(['inspect', '--format', '{{json .NetworkSettings.Networks}}', liveDb], signal),
  )[liveNet].IPAddress as string
  assert.match(liveIp, /^\d+\.\d+\.\d+\.\d+$/)

  const stateDir = scratchDir(t, 'kfmi-state-')
  const supervisor = new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid })
  const exec = {
    run: (argv: readonly string[], s: AbortSignal) => docker([...argv], s),
    listSqliteFiles: listDockerSqliteFiles,
    readSession: HERMETIC_READS,
  }
  const io: ForkIo = hostForkIo({ docker, exec, supervisor })
  const adapter = flavor.engine === 'mysql' ? MYSQL_ADAPTER : MARIADB_ADAPTER
  const live: MysqlLiveConnection = {
    engine: flavor.engine,
    container: liveDb,
    user: 'app',
    database: 'app',
    auth: { kind: 'password_env', password: 'app_pw' },
  }
  const spec = await inspectClonedServerSpec(adapter, exec, {
    live,
    networkNames: [liveNet],
    fronts: () => [],
    signal,
  })
  assert.equal(spec.flavor, flavor.engine)
  assert.equal(spec.user, DB_USER)
  assert.equal(spec.dataDirectory, '/var/lib/mysql')
  assert.ok(spec.networks[0]?.aliases.includes('db'))
  assert.equal(spec.login.user, 'root', 'the attested root password runs every read and the dump')
  assert.equal(spec.accounts.kind, 'dumped_grants')
  // A primary sharing the live config file: admitted only while both sides are read-only.
  const configMount = (readOnly: boolean) => ({
    kind: 'bind' as const,
    source: cfgFile,
    target: '/srv/app/db.cnf',
    readOnly,
  })
  const shared = (primaryMounts: Parameters<typeof hasSharedPgMount>[1]['primaryMounts']) =>
    attestedShare(
      hasSharedPgMount(
        exec,
        {
          primaryMounts,
          livePgMounts: spec.mounts,
          otherMounts: [],
          mountCache: new LabForkMountCache(),
          unixSocketDirs: spec.socketDirs,
          signal,
        },
        adapter.packagedSocketDirs,
      ),
    )
  assert.equal(await shared([configMount(true)]), false, 'mutually read-only config is not shared')
  assert.equal(await shared([configMount(false)]), true, 'a writable side is shared')
  const socketDir = { kind: 'bind' as const, source: cfgDir, target: '/run/mysqld', readOnly: true }
  assert.equal(await shared([socketDir]), true, 'a packaged socket dir is refused')

  const s0 = clonedOrThrow(
    await freezeServerS0(adapter, io, { runId, spec, identities: [live], signal }),
  )
  const ledger: ForkLedger = { runId, created: [] }
  const iso = clonedOrThrow(
    await startForkIsolation(
      io,
      {
        runId,
        servers: [s0],
        peers: [],
        resolver: { kind: 'engine_internal' },
        ...noSiblings(liveNet),
        readyTimeoutMs: 90_000,
        signal,
      },
      ledger,
    ),
  )
  const clone = iso.clones[0]?.container ?? assert.fail('no clone')
  type Login = { readonly user: string; readonly password: string | null; readonly host?: string }
  /** One idle client container, ONLY on `network`; every statement is its own `exec`ed client process. */
  const probeOn = async (network: string, name: string): Promise<string> => {
    await docker(
      [
        ...['run', '-d', '--pull=never', '--name', name, '--network', network, ...hardened],
        ...[...labels, '--entrypoint', 'sleep', '--', flavor.image, 'infinity'],
      ],
      signal,
    )
    return name
  }
  const probes = new Map([
    [iso.network, await probeOn(iso.network, `kovo-lab-probefork-${runId}`)],
    [liveNet, await probeOn(liveNet, `kovo-lab-probelive-${runId}`)],
  ])
  const clientOn = async (network: string, login: Login, sql: string): Promise<string> =>
    (
      await docker(
        [
          'exec',
          ...(login.password === null ? [] : ['--env', `MYSQL_PWD=${login.password}`]),
          ...[probes.get(network) ?? assert.fail(`no probe on ${network}`), flavor.client],
          ...[`--host=${login.host ?? 'db'}`, '--protocol=TCP', '--connect-timeout=5'],
          ...[
            `--user=${login.user}`,
            '--batch',
            '--raw',
            '--skip-column-names',
            `--execute=${sql}`,
          ],
        ],
        signal,
      )
    ).trim()
  const app = { user: 'app', password: 'app_pw' }
  const root = { user: 'root', password: 'root_pw' }
  const fork = (sql: string, login: Login = app): Promise<string> =>
    clientOn(iso.network, login, sql)

  // 1. The clone admits the live accounts with their live passwords and plugins; root never without its password.
  assert.equal(await fork('SELECT v FROM app.t'), 'live-only')
  assert.equal(await fork('SELECT v FROM app2.s'), 'sibling', 'sibling DB + table-level grant')
  assert.equal(await fork('CALL app.rows_of_t()'), '1', 'the routine and its DEFINER restored')
  const pluginSql = "SELECT plugin FROM mysql.user WHERE User = 'app' AND Host = '%'"
  assert.equal(await fork(pluginSql, root), flavor.plugin)
  assert.equal(await rootSql(pluginSql), flavor.plugin)
  await assert.rejects(fork('SELECT 1', { user: 'root', password: null }), 'passwordless root')
  await assert.rejects(fork('SELECT 1', { user: 'root', password: 'wrong' }), 'wrong root password')
  await assert.rejects(fork('SELECT 1', { user: 'app', password: 'wrong' }), 'wrong app password')
  const accountsSql =
    "SELECT GROUP_CONCAT(CONCAT(User, '@', Host) ORDER BY User, Host) FROM mysql.user"
  assert.equal(
    await fork(accountsSql, root),
    await rootSql(accountsSql),
    'exactly the live accounts',
  )

  // The live conf.d file is mounted into no clone: its settings came as arguments.
  const configSql = 'SELECT @@GLOBAL.max_connections, @@GLOBAL.init_connect, @@GLOBAL.sql_mode'
  assert.ok((await rootSql(configSql)).startsWith('77\tSET NAMES utf8mb4\t'))
  assert.equal(await fork(configSql, root), await rootSql(configSql))
  const refusalSql = 'SELECT @@GLOBAL.read_only, @@GLOBAL.transaction_read_only'
  assert.equal(await rootSql(refusalSql), '1\t1')
  assert.equal(await fork(refusalSql, root), '1\t1', 'SET GLOBAL write refusals ride')
  await assert.rejects(fork("INSERT INTO app.t VALUES (2, 'refused')"), /read.only/i)
  if (flavor.engine === 'mysql') {
    assert.equal(await fork('SELECT @@GLOBAL.clone_max_concurrency', root), '4', 'plugin setting')
    assert.equal(await fork('SELECT @@GLOBAL.sql_mode', root), 'ANSI_QUOTES', 'SET PERSIST rides')
    const linesSql = 'SELECT HEX(@@GLOBAL.init_replica)'
    const linesHex = Buffer.from(PERSISTED_LINES).toString('hex').toUpperCase()
    assert.equal(await fork(linesSql, root), linesHex, 'tabs and line breaks ride inside the value')
    const replicaSql = 'SELECT @@GLOBAL.super_read_only, @@GLOBAL.server_id'
    assert.equal(await rootSql(replicaSql), '1\t4021')
    assert.equal(await fork(replicaSql, root), '1\t4021', 'the clone is as read-only as live')
    await fork('SET GLOBAL super_read_only = OFF', root)
  }
  // The rest of the round trip writes to the fork only.
  await fork('SET GLOBAL read_only = OFF; SET GLOBAL transaction_read_only = OFF', root)

  // 2. Destructive fork statements stay in the fork (the trigger fires there only).
  await fork("INSERT INTO app.t VALUES (2, 'fork-only')")
  assert.equal(
    await fork('SELECT GROUP_CONCAT(n) FROM app.audit'),
    '2',
    'the trigger fired on the clone',
  )
  assert.equal(await fork('CALL app.rows_of_t()'), '2')
  await fork('DROP DATABASE app2', root)
  await fork("ALTER USER 'app'@'%' IDENTIFIED BY 'fork_mutated'", root)
  await assert.rejects(fork('SELECT 1'), 'the old password no longer opens the fork')
  assert.equal(await fork('SELECT 1', { user: 'app', password: 'fork_mutated' }), '1')
  assert.equal(await rootSql('SELECT GROUP_CONCAT(v ORDER BY id) FROM app.t'), 'live-only')
  assert.equal(await rootSql('SELECT COUNT(*) FROM app.audit'), '0')
  assert.equal(await rootSql('SELECT v FROM app2.s'), 'sibling', 'the live sibling DB survives')
  assert.equal(await clientOn(liveNet, app, 'SELECT 1'), '1', 'the live app password is unchanged')
  await assert.rejects(
    clientOn(liveNet, { user: 'app', password: 'fork_mutated' }, 'SELECT 1'),
    'the fork password never reaches live',
  )
  // 3. The live address is unreachable from the fork bridge.
  await assert.rejects(clientOn(iso.network, { ...app, host: liveIp }, 'SELECT 1'), liveIp)

  // 4. A component lives in the live data dir only: its saved setting ends the restore by name, never drops out.
  if (flavor.engine === 'mysql') {
    await rootSql(
      [
        ...['SET GLOBAL super_read_only = OFF', 'SET GLOBAL read_only = OFF'],
        ...['SET SESSION transaction_read_only = OFF', 'SET GLOBAL transaction_read_only = OFF'],
        "INSTALL COMPONENT 'file://component_validate_password'",
        'SET PERSIST validate_password.policy = LOW',
      ].join('; '),
    )
    const input = { live, networkNames: [liveNet], fronts: () => [], signal }
    const withComponent = await inspectClonedServerSpec(adapter, exec, input)
    await assert.rejects(
      freezeServerS0(adapter, io, { runId, spec: withComponent, identities: [live], signal }),
      /unknown variable 'validate_password\.policy=LOW'/,
    )
  }

  // 5. Teardown leaves nothing the code under test created (the test's own probes leave the bridge first).
  await docker(['rm', '--force', '--volumes', ...probes.values()], signal)
  await stopForkIsolation(io, ledger)
  assert.deepEqual(ledger.created, [])
  await dropServerS0(io, runId, s0)
  const gone = async (args: string[]): Promise<boolean> =>
    raw(args).then(
      () => false,
      () => true,
    )
  assert.ok(await gone(['container', 'inspect', clone]))
  assert.ok(await gone(['network', 'inspect', iso.network]))
  const ownedBy = (names: readonly string[]) =>
    names.filter(name => name !== liveDb && name !== liveNet)
  assert.deepEqual(ownedBy(await ids('container')), [], 'zero leaked containers')
  const volumes = await ids('volume')
  assert.deepEqual(
    volumes.filter(v => v.startsWith('kovo-lab-')),
    [],
    'zero leaked volumes',
  )
  assert.deepEqual(ownedBy(await ids('network')), [], 'zero leaked networks')
}

/** Opt-in only: unset, the live case is a named skip and never probes the daemon (keeps merge gates Docker-free). */
const OPT_IN_SKIP = 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run'

const gaps = REQUIRE_DOCKER ? await Promise.all(FLAVORS.map(flavor => gapOf(flavor.image))) : []
describe('per-fork cloned MySQL / MariaDB servers', { concurrency: true }, () => {
  for (const [at, flavor] of FLAVORS.entries()) {
    const gap = gaps[at] ?? null
    test(
      `live daemon (${flavor.image}): a fork reads and mutates only its clone; teardown leaves nothing`,
      { skip: REQUIRE_DOCKER ? false : OPT_IN_SKIP, timeout: 300_000 },
      async t => {
        assert.equal(gap, null, `KOVO_REQUIRE_DOCKER_TESTS=1 but ${gap}`)
        await liveForkRoundTrip(t, flavor)
      },
    )
  }
})
