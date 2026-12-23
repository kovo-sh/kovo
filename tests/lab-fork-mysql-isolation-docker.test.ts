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
 * The mounts a fork app launches with, on the same real engine (`lab-fork-app-mounts.ts`): a container DOES connect to a
 * live unix socket through a `readonly` bind (why no writable mount is ever shared), while in the fork's own clone of
 * that bind, or of a volume, the copied socket refuses, files are the fork's to write and the live source never changes.
 *
 * Gate: with `KOVO_REQUIRE_DOCKER_TESTS=1` a missing daemon or image FAILS the case; unset, it is a named skip. Every
 * setup container runs non-root, `--cap-drop ALL`, `no-new-privileges`, on internal networks only (SANDBOX-RULE);
 * every resource carries the run label and `t.after` reaps whatever is left.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { promisify } from 'node:util'
import { LAB_PROXY_IMAGE_DEFAULT } from '../src/server/lab-proxy.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import type {
  AttachForkVolumeClone,
  AttachMount,
} from '../src/server/runtime/lab/lab-attach-fork-launch.ts'
import {
  cloneForkAppMounts,
  reapForkClones,
} from '../src/server/runtime/lab/lab-fork-app-mounts.ts'
import {
  dropServerS0,
  freezeServerS0,
  inspectClonedServerSpec,
  startForkIsolation,
  stopForkIsolation,
} from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import type { ForkIo, ForkLedger } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import {
  MARIADB_ADAPTER,
  MYSQL_ADAPTER,
  type MysqlLiveConnection,
} from '../src/server/runtime/lab/lab-fork-mysql-server.ts'
import {
  hasSharedServerMount,
  unattestedHostMount,
} from '../src/server/runtime/lab/lab-fork-pg-mounts.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { fromTest } from './helpers/disposable.ts'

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
      await raw(['container', 'rm', '--force', ...containers]).catch(() => '')
    const volumes = await ids('volume')
    if (volumes.length > 0) await raw(['volume', 'rm', '--force', ...volumes]).catch(() => '')
    const networks = await ids('network')
    if (networks.length > 0) await raw(['network', 'rm', ...networks]).catch(() => '')
  })
  const signal = AbortSignal.timeout(280_000)
  const hardened = ['--user', DB_USER, '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges']
  const labels = ['--label', 'dev.kovo.lab=1', '--label', label]
  const liveNet = `kovo-lab-livenet-${runId}`
  await docker(
    ['network', 'create', '--driver', 'bridge', '--internal', ...labels, liveNet],
    signal,
  )
  const cfgDir = scratchDir(t, 'kfmi-cfg-')
  chmodSync(cfgDir, 0o755)
  const cfgFile = join(cfgDir, 'kovo.cnf')
  writeFileSync(cfgFile, '[mysqld]\nmax_connections=77\n')
  chmodSync(cfgFile, 0o644)
  const liveDb = `kovo-lab-livemy-${runId}`
  const p = flavor.envPrefix
  await docker(
    [
      ...['run', '-d', '--pull=never', '--name', liveDb, '--network', liveNet],
      ...['--network-alias', 'db', ...hardened, ...labels],
      ...['--mount', `type=bind,source=${cfgFile},target=/etc/mysql/conf.d/kovo.cnf,readonly`],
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
    ].join('; '),
  )
  const liveIp = JSON.parse(
    await docker(['inspect', '--format', '{{json .NetworkSettings.Networks}}', liveDb], signal),
  )[liveNet].IPAddress as string
  assert.match(liveIp, /^\d+\.\d+\.\d+\.\d+$/)

  const stateDir = scratchDir(t, 'kfmi-state-')
  const supervisor = new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid })
  const exec = { run: (argv: readonly string[], s: AbortSignal) => docker([...argv], s) }
  const io: ForkIo = { docker, exec, supervisor }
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
    networkName: liveNet,
    fronts: () => [],
    signal,
  })
  assert.equal(spec.flavor, flavor.engine)
  assert.equal(spec.user, DB_USER)
  assert.equal(spec.dataDirectory, '/var/lib/mysql')
  assert.ok(spec.aliases.includes('db'))
  assert.equal(spec.login.user, 'root', 'the attested root password runs every read and the dump')
  assert.equal(spec.accounts.kind, 'dumped_grants')
  // A primary sharing the live config file: admitted only while both sides are read-only.
  const configMount = (readOnly: boolean) => ({
    kind: 'bind' as const,
    source: cfgFile,
    target: '/srv/app/db.cnf',
    readOnly,
  })
  const shared = (primaryMounts: Parameters<typeof hasSharedServerMount>[1]['primaryMounts']) =>
    hasSharedServerMount(
      exec,
      { primaryMounts, livePgMounts: spec.mounts, unixSocketDirs: spec.socketDirs, signal },
      adapter.packagedSocketDirs,
    )
  assert.equal(await shared([configMount(true)]), false, 'mutually read-only config is not shared')
  assert.equal(await shared([configMount(false)]), true, 'a writable side is shared')
  const socketDir = { kind: 'bind' as const, source: cfgDir, target: '/run/mysqld', readOnly: true }
  assert.equal(await shared([socketDir]), true, 'a packaged socket dir is refused')

  const s0 = await freezeServerS0(adapter, io, { runId, spec, identities: [live], signal })
  const ledger: ForkLedger = { runId, created: [] }
  const iso = await startForkIsolation(
    io,
    {
      runId,
      servers: [s0],
      peers: [],
      resolver: { kind: 'engine_internal' },
      readyTimeoutMs: 90_000,
      signal,
    },
    ledger,
  )
  const clone = iso.clones[0]?.container ?? assert.fail('no clone')
  type Login = { readonly user: string; readonly password: string | null; readonly host?: string }
  const clientOn = async (network: string, login: Login, sql: string): Promise<string> =>
    (
      await docker(
        [
          ...['run', '--rm', '--pull=never', '--network', network, ...hardened, ...labels],
          ...(login.password === null ? [] : ['--env', `MYSQL_PWD=${login.password}`]),
          ...['--entrypoint', flavor.client, '--', flavor.image],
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

  // 4. Teardown leaves nothing the code under test created.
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

for (const flavor of FLAVORS) {
  const gap = await gapOf(flavor.image)
  test(
    `live daemon (${flavor.image}): a fork reads and mutates only its clone; teardown leaves nothing`,
    { skip: gap !== null && !REQUIRE_DOCKER ? gap : false, timeout: 300_000 },
    async t => {
      assert.equal(gap, null, `KOVO_REQUIRE_DOCKER_TESTS=1 but ${gap}`)
      await liveForkRoundTrip(t, flavor)
    },
  )
}

/** Connects to the unix socket `argv[1]` and prints `connected` or the error code. */
const CONNECT_JS =
  "const s=require('net').connect(process.argv[1],()=>{console.log('connected');s.end()});" +
  "s.on('error',e=>console.log(e.code))"

async function forkMountRoundTrip(t: TestContext): Promise<void> {
  const signal = AbortSignal.timeout(110_000)
  const runId = `kfmm-${process.pid}-${Date.now().toString(36)}`
  const label = `dev.kovo.run=${runId}`
  t.after(async () => {
    const left = (await raw(['volume', 'ls', '--quiet', '--filter', `label=${label}`])).split('\n')
    const volumes = left.filter(Boolean)
    if (volumes.length > 0) await raw(['volume', 'rm', '--force', ...volumes]).catch(() => '')
  })
  const dir = realpathSync(scratchDir(t, 'kfmm-'))
  chmodSync(dir, 0o755)
  const conf = join(dir, 'app.conf')
  writeFileSync(conf, 'live')
  chmodSync(conf, 0o644)
  const sock = join(dir, 'app.sock')
  await listenDisposableStream(fromTest(t), socket => socket.end(), { socketPath: sock })
  chmodSync(sock, 0o777)
  const image = LAB_PROXY_IMAGE_DEFAULT
  const node = async (mount: string, script: string, arg: string): Promise<string> =>
    (
      await docker(
        [
          ...['run', '--rm', '--pull=never', '--network', 'none', '--user', '1000:1000'],
          ...['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--read-only'],
          ...['--label', label, '--mount', mount, '--', image, 'node', '-e', script, arg],
        ],
        signal,
      )
    ).trim()

  // The premise: `readonly` never stops a connect, so admission refuses the bind while its socket exists.
  const shared = `type=bind,source=${dir},target=/srv/run,readonly`
  assert.equal(await node(shared, CONNECT_JS, '/srv/run/app.sock'), 'connected')
  const exec = { run: (argv: readonly string[], s: AbortSignal) => docker([...argv], s) }
  const bind: AttachMount = { kind: 'bind', source: dir, target: '/srv/run', readOnly: false }
  assert.match((await unattestedHostMount(exec, [bind], signal)) ?? '', /app\.sock is a socket/)

  const file: AttachMount = { kind: 'bind', source: conf, target: '/etc/app.conf', readOnly: false }
  assert.equal(await unattestedHostMount(exec, [file], signal), null, 'a regular file is attested')
  const liveVolume = `kovo-lab-livevol-${runId}`
  await docker(['volume', 'create', '--label', label, liveVolume], signal)
  await node(
    `type=volume,source=${liveVolume},target=/home/node`,
    "const s=require('net').createServer().listen('/home/node/v.sock',()=>process.exit(0))",
    '',
  )
  const volume: AttachMount = {
    ...{ kind: 'volume', name: liveVolume, target: '/home/node', readOnly: false },
  }

  const stateDir = scratchDir(t, 'kfmm-state-')
  const io = {
    docker,
    supervisor: new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid }),
  }
  const clones: AttachForkVolumeClone[] = []
  const own = await cloneForkAppMounts(
    io,
    {
      ...{ runId, writable: [bind, file, volume], forkUser: '1000:1000' },
      ...{ imageName: image, bindImage: image },
    },
    clones,
    signal,
  )
  const [dirClone = '', fileClone = '', volumeClone = ''] = own.map(o => o.value)
  assert.equal(await node(dirClone, CONNECT_JS, '/srv/run/app.sock'), 'ECONNREFUSED')
  assert.equal(await node(volumeClone, CONNECT_JS, '/home/node/v.sock'), 'ECONNREFUSED')
  const edit =
    "const f=require('fs'),p=process.argv[1];f.appendFileSync(p,'+fork');" +
    "console.log(f.readFileSync(p,'utf8'))"
  assert.equal(await node(dirClone, edit, '/srv/run/app.conf'), 'live+fork')
  assert.equal(await node(fileClone, edit, '/etc/app.conf'), 'live+fork')
  assert.equal(readFileSync(conf, 'utf8'), 'live', 'the live file never changes')

  await reapForkClones(io, runId, clones, run => run(), signal)
  const left = await raw(['volume', 'ls', '--format', '{{.Name}}', '--filter', `label=${label}`])
  assert.deepEqual(left.split('\n').filter(Boolean), [liveVolume], 'every clone is reaped')
}

{
  const gap = await gapOf(LAB_PROXY_IMAGE_DEFAULT)
  test(
    'live daemon: a socket connects through a readonly bind, never through a fork clone of it',
    { skip: gap !== null && !REQUIRE_DOCKER ? gap : false, timeout: 120_000 },
    async t => {
      assert.equal(gap, null, `KOVO_REQUIRE_DOCKER_TESTS=1 but ${gap}`)
      await forkMountRoundTrip(t)
    },
  )
}
