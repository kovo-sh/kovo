/**
 * Rung 1 (real engine) for per-fork cloned PostgreSQL isolation (`lab-fork-pg-server.ts`):
 *
 * - Scripted (always runs, < 1s, scripted engine exec boundary): the full freeze -> isolate -> relay -> stop
 *   choreography keeps the topology one-way by construction: the bridge is `--internal`, the clone lives ONLY on it
 *   and answers every live name, the relay is the only container on both networks and joins the bridge only after it
 *   proves it listens, and stop leaves nothing behind.
 * - Live daemon (runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`, and then fails closed when no `docker` / `podman`
 *   daemon, `postgres:16-alpine` or `node:24-bookworm-slim` is available locally; never pulls): a live server `db`
 *   on an `--internal` live network holds row `live-only`. A probe
 *   container ONLY on the fork bridge reads `live-only` through `host=db`, writes `fork-only`, drops the database and
 *   changes the `postgres` password, while the live server keeps exactly its row, its database and its password; the
 *   live network's names and every spelling of the live address are unreachable from the bridge; the clone admits the
 *   live password and refuses a wrong or absent one exactly as live does (same roles, same hashes, same pg_hba.conf),
 *   a LATIN1 database keeps its bytes, and a dump that would lose a byte (`SQL_ASCII`) fails the freeze,
 *   and a non-superuser live identity's clone admits only its own attested password; the relay forwards
 *   live network -> clone and refuses connections on its bridge address; a non-PostgreSQL sibling (`cache`) attested
 *   bridgeable is dual-homed onto the bridge (the fork dials it by its live alias while every live server spelling stays
 *   unreachable) and detached before stop reaps the bridge, clone, relay and volume.
 *
 * Every argv this test sends the engine for the code under test passes `assertSandboxRuleArgv` (SANDBOX-RULE): setup
 * containers run non-root with `--cap-drop ALL` and `no-new-privileges`, on internal networks only.
 *
 * @landing-docker-images postgres:16-alpine node:24-bookworm-slim
 */
import { connect } from 'node:net'
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { promisify } from 'node:util'
import { labForkIds } from '../src/server/core/ids/lab-ids.ts'
import { AttachRunIngress, exposeFork } from '../src/server/runtime/lab/lab-fork-ingress-proxy.ts'
import { openForkLifetime } from '../src/server/runtime/lab/lab-fork-lifetime.ts'
import { fromTest } from './helpers/disposable.ts'
import { CANNED_OK, withForkIngress } from './helpers/fork-ingress-engine.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import { LabForkMountCache } from '../src/server/runtime/lab/lab-fork-mount-cache.ts'
import { PG_ADAPTER } from '../src/server/runtime/lab/lab-fork-pg-server.ts'
import type {
  PgServerSpec,
  PgLiveConnection,
} from '../src/server/runtime/lab/lab-fork-pg-server.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import {
  freezeServerS0,
  inspectClonedServerSpec,
  type ForkIo,
  type ForkLedger,
  startForkIsolation,
  stopForkIsolation,
} from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { hostForkIo } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { flagValues, pgForkEngine } from './helpers/pg-fork-server-engine.ts'
import { closedSurvey } from './helpers/stack-survey.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { labRunLabels } from './helpers/lab-run-labels.ts'
import { kovoOwned } from './helpers/owner-labels.ts'
import { noSiblings } from './helpers/fork-db-ports.ts'
import { listDockerSqliteFiles } from '../src/server/lab-proxy.ts'
import { clonedOrThrow } from './helpers/volume-clone-results.ts'

/** The engine's id of `network`, by which a closed stack names it. */
const networkIdOf = async (docker: DockerRunner, network: string, signal: AbortSignal) =>
  (await docker(['network', 'inspect', '--format', '{{.ID}}', network], signal)).trim()

/** The PostgreSQL adapter's inspect / freeze (the route calls the generic core with its registered adapter). */
const inspectPgServerSpec = (
  exec: DbPlantExecutor,
  input: {
    readonly live: PgLiveConnection
    readonly networkNames: readonly string[]
    readonly fronts: (serverNames: readonly string[]) => readonly string[]
    readonly signal: AbortSignal
  },
) => inspectClonedServerSpec(PG_ADAPTER, exec, input)
const freezePgServerS0 = async (
  io: ForkIo,
  input: {
    readonly runId: string
    readonly spec: PgServerSpec
    readonly identities: readonly PgLiveConnection[]
    readonly signal: AbortSignal
  },
) => clonedOrThrow(await freezeServerS0(PG_ADAPTER, io, input))

const execFileAsync = promisify(execFile)
/** An isolated fork on the engine resolver (no run sinkhole). */
const ENGINE = { kind: 'engine_internal' } as const
const LOOPBACK = { scheme: 'http', host: '127.0.0.1', bind: '127.0.0.1' } as const
const PG_IMAGE = 'postgres:16-alpine'
const RELAY_IMAGE = 'node:24-bookworm-slim'
/** The official Alpine image's `postgres` uid:gid. */
const PG_USER = '70:70'

function scratchDir(t: TestContext, prefix: string): string {
  const root = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(root, { recursive: true })
  const dir = mkdtempSync(join(root, prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('scripted: the isolation topology is one-way by construction and stop leaves nothing', async t => {
  const liveNet = 'app-a_default'
  const engine = pgForkEngine({
    network: liveNet,
    servers: [{ container: 'app-a-db-1', aliases: ['db', 'postgres'] }],
  })
  const calls: string[][] = []
  const engineCli: DockerRunner = async (args, _signal, role) => {
    assertSandboxRuleArgv(args, role ?? 'lab')
    calls.push([...args])
    return engine.answer(args) ?? ''
  }
  const ingress = withForkIngress(fromTest(t), engineCli, CANNED_OK)
  const { docker } = ingress
  const exec = {
    run: async (argv: readonly string[]) => engine.answer(argv) ?? '',
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
  const stateDir = scratchDir(t, 'kfpi-')
  const supervisor = new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid })
  const io: ForkIo = hostForkIo({ docker, exec, supervisor })
  const live: PgLiveConnection = {
    engine: 'postgres',
    container: 'app-a-db-1',
    user: 'app',
    database: 'app',
    auth: { kind: 'container_local' },
  }
  const { signal } = t
  const spec = await inspectPgServerSpec(exec, {
    live,
    networkNames: [liveNet],
    fronts: () => [],
    signal,
  })
  const s0 = await freezePgServerS0(io, { runId: 'run-topo', spec, identities: [live], signal })
  const ledger: ForkLedger = { runId: 'run-topo', created: [] }
  const iso = clonedOrThrow(
    await startForkIsolation(
      io,
      {
        runId: 'run-topo',
        servers: [s0],
        peers: [],
        resolver: ENGINE,
        ...noSiblings(liveNet),
        readyTimeoutMs: 1_000,
        signal,
      },
      ledger,
    ),
  )
  const app = 'kovo-lab-fork-0011aabbccdd'
  const appHardening = [
    '--user',
    '65534:65534',
    '--cap-drop',
    'ALL',
    '--security-opt',
    'no-new-privileges',
    '--log-driver',
    'none',
  ]
  await docker(
    [
      ...['run', '-d', ...kovoOwned, '--name', app, '--network', iso.network],
      ...[...appHardening, '--', 'app-a'],
    ],
    signal,
  )
  const proxies = new AttachRunIngress(io, { kind: 'lab_proxy_default' }, {})
  const binding = await proxies.open('run-topo', signal)
  const lifetime = openForkLifetime(labForkIds.of('topo'), async () => ({
    kind: 'gone',
    faults: [],
  }))
  await exposeFork(
    io,
    {
      ...{
        runId: 'run-topo',
        forkId: labForkIds.of('topo'),
        container: app,
        forkNetwork: iso.network,
      },
      ...{ peers: [], bridges: iso.bridges, binding, port: 3000, originBase: LOOPBACK, signal },
    },
    ledger,
    lifetime,
  )
  const create = calls.find(a => a[0] === 'network' && a[1] === 'create')
  assert.ok(create?.includes('--internal'))
  assert.deepEqual(flagValues(create ?? [], '-o'), ['com.docker.network.bridge.inhibit_ipv4=true'])
  // Every long-lived container starts ONLY on the bridge; the proxy starts on its own and never on the live network.
  for (const run of calls.filter(a => a[0] === 'run' && !a.includes('--rm')))
    assert.deepEqual(flagValues(run, '--network'), [iso.network])
  const [proxy = []] = ingress.proxies
  assert.deepEqual(flagValues(proxy, '--network'), [...ingress.holders])
  for (const alias of ['db', 'postgres', 'app-a-db-1'])
    assert.ok(flagValues(engine.clones[0] ?? [], '--network-alias').includes(alias), alias)
  assert.deepEqual(engine.connects, [['network', 'connect', iso.network, binding.proxyContainer]])
  await lifetime.close()
  await stopForkIsolation(io, ledger)
  await proxies.drop('run-topo')
  assert.equal(ingress.holders.size, 0)
  assert.deepEqual(ledger.created, [])
  assert.deepEqual(engine.removedNetworks, [iso.network])
})

const engineBinary = async (): Promise<string | null> => {
  for (const bin of ['docker', 'podman']) {
    try {
      await execFileAsync(bin, ['info', '--format', '{{json .}}'])
      for (const image of [PG_IMAGE, RELAY_IMAGE])
        await execFileAsync(bin, ['image', 'inspect', image])
      return bin
    } catch {
      // Not this engine (or its images are absent locally): try the next.
    }
  }
  return null
}

/** Docker contracts stay opt-in: without `KOVO_REQUIRE_DOCKER_TESTS=1` the live case skips (no engine probe). */
const REQUIRE_DOCKER = process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'
const bin = REQUIRE_DOCKER ? await engineBinary() : null

test(
  'live daemon: a fork reads and mutates only its clone; the live server is unreachable',
  {
    skip: REQUIRE_DOCKER ? false : 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run',
  },
  async t => {
    // Under `KOVO_REQUIRE_DOCKER_TESTS=1` a missing engine or image fails closed instead of skipping.
    assert.ok(
      bin !== null,
      `KOVO_REQUIRE_DOCKER_TESTS=1 but no container engine with ${PG_IMAGE} and ${RELAY_IMAGE} is available locally`,
    )
    const engineBin = bin
    const raw = async (args: readonly string[], signal?: AbortSignal): Promise<string> =>
      (await execFileAsync(engineBin, [...args], { signal, maxBuffer: 64 * 1024 * 1024 })).stdout
    const docker: DockerRunner = async (args, signal, role) => {
      assertSandboxRuleArgv(args, role ?? 'lab')
      return raw(args, signal)
    }
    const runId = `kfpi-${process.pid}-${Date.now().toString(36)}`
    const label = `dev.kovo.run=${runId}`
    t.after(async () => {
      const ids = async (kind: string): Promise<string[]> =>
        (
          await raw([
            kind,
            'ls',
            ...(kind === 'container' ? ['-a'] : []),
            '-q',
            '--filter',
            `label=${label}`,
          ])
        )
          .split('\n')
          .filter(Boolean)
      const containers = await ids('container')
      if (containers.length > 0)
        await raw(['container', 'rm', '--force', '--volumes', ...containers]).catch(() => '')
      const volumes = await ids('volume')
      if (volumes.length > 0) await raw(['volume', 'rm', '--force', ...volumes]).catch(() => '')
      const networks = await ids('network')
      if (networks.length > 0) await raw(['network', 'rm', ...networks]).catch(() => '')
    })
    // No time limit of its own: the product bounds its waits, and the lane ends a suite that hangs.
    const { signal } = t
    const hardened = [
      ...['--user', PG_USER, '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges'],
      ...['--log-driver', 'json-file'],
    ]
    const labels = labRunLabels(runId)
    const liveNet = `kovo-lab-livenet-${runId}`
    await docker(
      ['network', 'create', '--driver', 'bridge', '--internal', ...labels, liveNet],
      signal,
    )
    const liveDb = `kovo-lab-livepg-${runId}`
    await docker(
      [
        ...[
          'run',
          '-d',
          '--pull=never',
          '--name',
          liveDb,
          '--network',
          liveNet,
          '--network-alias',
          'db',
        ],
        ...hardened,
        ...labels,
        ...['--env', 'POSTGRES_PASSWORD=live_pw', '--env', 'POSTGRES_DB=app', '--', PG_IMAGE],
      ],
      signal,
    )
    const liveSql = async (sql: string, db = 'app'): Promise<string> =>
      (
        await docker(['exec', liveDb, 'psql', '-U', 'postgres', '-d', db, '-Atc', sql], signal)
      ).trim()
    /** A live database in `encoding` whose one row ends in the single byte 0xE9. */
    const createEncoded = async (db: string, encoding: string): Promise<void> => {
      const locale = "TEMPLATE template0 LC_COLLATE 'C' LC_CTYPE 'C'"
      await liveSql(`CREATE DATABASE ${db} ENCODING '${encoding}' ${locale}`)
      const value = `convert_from('\\x636166e9', '${encoding}')`
      await liveSql(`CREATE TABLE t (v varchar(4)); INSERT INTO t VALUES (${value})`, db)
    }
    for (let ready = false; !ready;) {
      signal.throwIfAborted()
      ready = await docker(
        ['exec', liveDb, 'pg_isready', '--host=127.0.0.1', '--quiet'],
        signal,
      ).then(
        () => true,
        () => false,
      )
      if (ready) break
      // A server that exited never answers.
      const running = await docker(['inspect', '--format', '{{.State.Running}}', liveDb], signal)
      assert.equal(running.trim(), 'true', `${liveDb} runs`)
      await new Promise(resolve => setTimeout(resolve, 250))
    }
    await liveSql("CREATE TABLE t (v text); INSERT INTO t VALUES ('live-only')")
    await createEncoded('legacy', 'LATIN1')
    const liveIp = JSON.parse(
      await docker(['inspect', '--format', '{{json .NetworkSettings.Networks}}', liveDb], signal),
    )[liveNet].IPAddress as string
    assert.match(liveIp, /^\d+\.\d+\.\d+\.\d+$/)

    const stateDir = scratchDir(t, 'kfpi-live-')
    const supervisor = new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid })
    const exec = {
      run: (argv: readonly string[], s: AbortSignal) => docker([...argv], s),
      listSqliteFiles: listDockerSqliteFiles,
      readSession: HERMETIC_READS,
    }
    const io: ForkIo = hostForkIo({ docker, exec, supervisor })
    const live: PgLiveConnection = {
      engine: 'postgres',
      container: liveDb,
      user: 'postgres',
      database: 'app',
      auth: { kind: 'password_env', password: 'live_pw' },
    }
    const spec = await inspectPgServerSpec(exec, {
      live,
      networkNames: [await networkIdOf(docker, liveNet, signal)],
      fronts: () => [],
      signal,
    })
    assert.ok(spec.networks[0]?.aliases.includes('db'))
    assert.equal(spec.user, PG_USER)
    assert.deepEqual(spec.rolePasswords, { kind: 'dumped_hashes' })
    const s0 = await freezePgServerS0(io, { runId, spec, identities: [live], signal })
    // This run's own `kovo-ext` relay (host-stamped `dev.kovo.role=ext-sidecar`) the app dials as `cache`: attested
    // bridgeable, dual-homed onto the fork bridge (no live compose sibling ever is).
    const sibling = `kovo-lab-cache-${runId}`
    const cacheJs = "require('net').createServer(c=>c.end('cache-ok')).listen(6379)"
    await docker(
      [
        ...['run', '-d', '--pull=never', '--name', sibling, '--network', liveNet],
        ...[
          '--network-alias',
          'cache',
          ...hardened,
          ...labels,
          '--label',
          'dev.kovo.role=ext-sidecar',
        ],
        ...['--', RELAY_IMAGE],
        ...['node', '-e', cacheJs],
      ],
      signal,
    )
    // The app whose fork this is: the stack closes around it, over the live network's own id.
    const app = `kovo-lab-app-${runId}`
    const appLabels = [...labels, '--label', 'dev.kovo.service=app']
    const launch = ['run', '-d', ...appLabels, '--pull=never', '--name', app, '--network', liveNet]
    const appId = (
      await docker([...launch, ...hardened, '--', RELAY_IMAGE, 'sleep', '600'], signal)
    ).trim()
    const networkId = await networkIdOf(docker, liveNet, signal)
    const primary = { name: app, id: appId }
    const survey = await closedSurvey(exec, { runId, primary, servers: [s0], signal })
    assert.deepEqual([survey.refused, survey.siblings], [[], []])
    assert.deepEqual(
      survey.peers.map(p => [p.name, p.aliases]),
      [[sibling, ['cache']]],
    )
    const ledger: ForkLedger = { runId, created: [] }
    const iso = clonedOrThrow(
      await startForkIsolation(
        io,
        {
          runId,
          servers: [s0],
          peers: survey.peers,
          resolver: ENGINE,
          ...noSiblings(networkId),
          readyTimeoutMs: 60_000,
          signal,
        },
        ledger,
      ),
    )
    const dialCache = (): Promise<string> =>
      docker(
        [
          ...['run', '--rm', '--pull=never', '--network', iso.network, ...hardened, ...labels],
          ...['--', RELAY_IMAGE, 'node', '-e'],
          "require('net').connect(6379,'cache').on('data',d=>process.stdout.write(d))",
        ],
        signal,
      )
    assert.equal(
      (await dialCache()).trim(),
      'cache-ok',
      'the fork reaches the sibling by its live alias',
    )
    const clone = iso.clones[0]?.container ?? assert.fail('no clone')
    // The run's proxy forwards host loopback -> clone (standing in for a fork app on the bridge).
    const proxies = new AttachRunIngress(io, { kind: 'lab_proxy_default' }, {})
    t.after(() => proxies.drop(runId))
    const binding = await proxies.open(runId, signal)
    const lifetime = openForkLifetime(labForkIds.of('live'), async () => ({
      kind: 'gone',
      faults: [],
    }))
    t.after(() => lifetime.close())
    const exposed = await exposeFork(
      io,
      {
        ...{
          runId,
          forkId: labForkIds.of('live'),
          container: clone,
          forkNetwork: iso.network,
          peers: [],
        },
        ...{ bridges: iso.bridges, binding, port: 5432, originBase: LOOPBACK, signal },
      },
      ledger,
      lifetime,
    )

    const probe = async (network: string, conninfo: string, sql: string): Promise<string> =>
      (
        await docker(
          [
            ...['run', '--rm', '--pull=never', '--network', network, ...hardened, ...labels],
            ...[
              '--entrypoint',
              'psql',
              '--',
              PG_IMAGE,
              `${conninfo} connect_timeout=3`,
              '-Atc',
              sql,
            ],
          ],
          signal,
        )
      ).trim()
    const fork = (sql: string, db = 'app'): Promise<string> =>
      probe(iso.network, `host=db user=postgres password=live_pw dbname=${db}`, sql)

    // 0. The clone authenticates exactly like the live server (its own pg_hba.conf, its own role hashes): the live
    //    password is admitted, a wrong or absent password and the offline bootstrap superuser are refused on both.
    assert.equal(await fork('SELECT 1'), '1')
    assert.equal(
      await probe(liveNet, 'host=db user=postgres password=live_pw dbname=app', 'SELECT 1'),
      '1',
    )
    for (const network of [iso.network, liveNet])
      for (const conninfo of [
        'host=db user=postgres password=wrong_pw dbname=app',
        'host=db user=postgres dbname=app',
      ])
        await assert.rejects(probe(network, conninfo, 'SELECT 1'), `${network}: ${conninfo}`)
    // The clone holds exactly the live roles (its bootstrap role IS the live one: no extra superuser).
    const roles =
      "SELECT string_agg(rolname, ',' ORDER BY rolname) FROM pg_roles WHERE rolname !~ '^pg_'"
    assert.equal(await fork(roles), await liveSql(roles))

    // 1. The fork's `db` is the clone: live data, fork-only writes.
    assert.equal(await fork('SELECT v FROM t ORDER BY v'), 'live-only')
    const legacyBytes =
      "SELECT encode(convert_to(v, 'LATIN1'), 'hex'), getdatabaseencoding() FROM t"
    assert.equal(await fork(legacyBytes, 'legacy'), '636166e9|LATIN1')
    await fork("INSERT INTO t VALUES ('fork-only')")
    assert.equal(await fork("SELECT string_agg(v, ',' ORDER BY v) FROM t"), 'fork-only,live-only')
    assert.equal(await liveSql("SELECT string_agg(v, ',' ORDER BY v) FROM t"), 'live-only')
    // The host reaches the clone through `fork.sock` (a PostgreSQL SSLRequest is answered `S` or `N`) ...
    const answered = await new Promise<string>((resolve, reject) => {
      const socket = connect(Number(new URL(exposed.origin).port), '127.0.0.1', () =>
        socket.write(Buffer.from([0, 0, 0, 8, 4, 210, 22, 47])),
      )
      socket.once('data', data => (socket.destroy(), resolve(data.toString('latin1'))))
      socket.once('error', reject).once('close', () => reject(new Error('closed unanswered')))
    })
    assert.match(answered, /^[SN]/)
    // ... and accepts nothing on its bridge address.
    const proxyForkIp = JSON.parse(
      await docker(
        ['inspect', '--format', '{{json .NetworkSettings.Networks}}', binding.proxyContainer],
        signal,
      ),
    )[iso.network].IPAddress as string
    await assert.rejects(
      probe(
        iso.network,
        `host=${proxyForkIp} user=postgres password=live_pw dbname=app`,
        'SELECT 1',
      ),
    )

    // 2. Every live spelling is unreachable from the bridge.
    const [a = 0, b = 0, c = 0, d = 0] = liveIp.split('.').map(Number)
    const decimal = String(((a << 24) >>> 0) + (b << 16) + (c << 8) + d)
    const hexIp = `0x${[a, b, c, d].map(n => n.toString(16).padStart(2, '0')).join('')}`
    for (const host of [
      `db.${liveNet}`,
      liveDb + `.${liveNet}`,
      liveIp,
      decimal,
      hexIp,
      `::ffff:${liveIp}`,
    ])
      await assert.rejects(
        probe(iso.network, `host=${host} user=postgres password=live_pw dbname=app`, 'SELECT 1'),
        host,
      )

    // 3. Destructive fork statements stay in the fork.
    await fork("ALTER ROLE postgres PASSWORD 'fork_mutated'", 'postgres')
    const mutated = 'host=db user=postgres password=fork_mutated dbname=postgres'
    await assert.rejects(fork('SELECT 1'), 'the old password no longer opens the fork')
    await assert.rejects(
      probe(liveNet, mutated, 'SELECT 1'),
      'the fork password never reaches live',
    )
    await probe(iso.network, mutated, 'DROP DATABASE app WITH (FORCE)')
    assert.equal(
      await probe(iso.network, mutated, "SELECT count(*) FROM pg_database WHERE datname = 'app'"),
      '0',
    )
    assert.equal(await liveSql("SELECT count(*) FROM pg_database WHERE datname = 'app'"), '1')
    const livePassword = await docker(
      [
        ...[
          'exec',
          '--env',
          'PGPASSWORD=live_pw',
          liveDb,
          'psql',
          '--host=127.0.0.1',
          '-U',
          'postgres',
        ],
        ...['-d', 'app', '-Atc', 'SELECT v FROM t'],
      ],
      signal,
    )
    assert.equal(livePassword.trim(), 'live-only')

    // 4. Stop reaps the bridge, the clone and the clone volume, and the run's drop its proxy; only S_0 stays for the run. The sibling
    //    is detached first and keeps running on the live network alone.
    await lifetime.close()
    await stopForkIsolation(io, ledger)
    await proxies.drop(runId)
    assert.deepEqual(ledger.created, [])
    const siblingNets = JSON.parse(
      await docker(['inspect', '--format', '{{json .NetworkSettings.Networks}}', sibling], signal),
    )
    assert.deepEqual(Object.keys(siblingNets), [liveNet])
    const gone = async (args: string[]): Promise<boolean> =>
      raw(args).then(
        () => false,
        () => true,
      )
    assert.ok(await gone(['network', 'inspect', iso.network]))
    assert.ok(await gone(['container', 'inspect', clone]))
    assert.ok(await gone(['container', 'inspect', binding.proxyContainer]))
    const leftVolumes = (await raw(['volume', 'ls', '-q', '--filter', `label=${label}`]))
      .split('\n')
      .filter(Boolean)
    assert.deepEqual(leftVolumes, [s0.volume])

    // A config edit no reload has read yet: the clone starts with what the live server runs, not with the files.
    await liveSql("ALTER SYSTEM SET work_mem = '5MB'")
    await liveSql('SELECT pg_reload_conf()')
    while ((await liveSql('SHOW work_mem')) !== '5MB') signal.throwIfAborted()
    await liveSql('ALTER SYSTEM RESET work_mem')
    await liveSql("ALTER SYSTEM SET max_wal_size = '77MB'")
    const appConf = `COPY (SELECT 'app.region = eu') TO PROGRAM 'cat >> "$PGDATA/postgresql.auto.conf"'`
    await liveSql(appConf)
    const pending = await inspectPgServerSpec(exec, {
      live,
      networkNames: [liveNet],
      fronts: () => [],
      signal,
    })
    const pendingArgs = pending.passthroughArgs.filter(arg =>
      /^(?:work_mem|max_wal_size|app\.region)=/.test(arg),
    )
    assert.deepEqual(pendingArgs, ['max_wal_size=1024', 'app.region=eu', 'work_mem=5120'])
    await liveSql('ALTER SYSTEM RESET ALL')

    // 5. A live identity without `pg_authid` (settings readable, not a superuser): the dump carries no hashes, so only
    //    its own attested password is set; every other role admits no password on the clone (never wider than live).
    await liveSql("CREATE ROLE app_rw LOGIN PASSWORD 'rw_pw'; GRANT pg_read_all_settings TO app_rw")
    await liveSql('GRANT ALL ON t TO app_rw')
    await liveSql('GRANT ALL ON t TO app_rw', 'legacy')
    const rw: PgLiveConnection = {
      ...live,
      user: 'app_rw',
      auth: { kind: 'password_env', password: 'rw_pw' },
    }
    const rwSpec = await inspectPgServerSpec(exec, {
      live: rw,
      networkNames: [liveNet],
      fronts: () => [],
      signal,
    })
    assert.deepEqual(rwSpec.rolePasswords, { kind: 'attested_identities' })
    // Nor may it read `pg_file_settings`: the config files' settings come from `pg_settings`.
    const buffers = rwSpec.passthroughArgs.filter(arg => arg.startsWith('shared_buffers='))
    assert.equal(buffers.length, 1, rwSpec.passthroughArgs.join(' '))
    const rwS0 = await freezePgServerS0(io, { runId, spec: rwSpec, identities: [rw], signal })
    const rwLedger: ForkLedger = { runId, created: [] }
    const rwIso = clonedOrThrow(
      await startForkIsolation(
        io,
        {
          runId,
          servers: [rwS0],
          peers: [],
          resolver: ENGINE,
          ...noSiblings(liveNet),
          readyTimeoutMs: 60_000,
          signal,
        },
        rwLedger,
      ),
    )
    assert.equal(
      await probe(
        rwIso.network,
        'host=db user=app_rw password=rw_pw dbname=app',
        'SELECT v FROM t',
      ),
      'live-only',
    )
    for (const conninfo of [
      'host=db user=app_rw password=wrong_pw dbname=app',
      'host=db user=postgres password=live_pw dbname=app',
      'host=db user=postgres dbname=app',
    ])
      await assert.rejects(probe(rwIso.network, conninfo, 'SELECT 1'), conninfo)
    await stopForkIsolation(io, rwLedger)
    assert.deepEqual(rwLedger.created, [])

    // 6. A byte with no known encoding cannot be converted: the live server fails the dump, never a corrupted clone.
    await createEncoded('raw_bytes', 'SQL_ASCII')
    await assert.rejects(
      freezePgServerS0(io, { runId, spec, identities: [live], signal }),
      /invalid byte sequence for encoding "UTF8": 0xe9/,
    )
  },
)
