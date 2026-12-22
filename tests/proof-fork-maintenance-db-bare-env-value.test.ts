/**
 * Fork discovery expands each Postgres server to its sibling databases, which always include the image's `postgres`
 * maintenance DB. An env value that merely equals `postgres` outside spec syntax (an ORM dialect, a client name, a
 * compose service host, a libpq host, a driver-suffixed URL scheme, a database name under a non-slot key) is never
 * read to choose: the fork forks every sibling as ONE tuple (formerly `db_connections_ambiguous`, post-merge P0
 * pmr-94ea79b975f8), keeps the env verbatim, and runs ONLY on its own `kovo-lab-forknet-*` `--internal` bridge, where a
 * clone of the live server answers every name the live one answers (`postgres`, `db`, its container name and short
 * id). The proof reads the container run args the router actually launched: the fork, the clone and the one-way
 * ingress relay (live network -> fork, never the reverse).
 *
 * Because the live server is not on the fork's network, an env naming it any other way (its IPv4, a pooler, a
 * `hostaddr`, a socket dir) needs no env check: the fork launches with that env verbatim and still only sees its
 * bridge. Negative: a primary mounting a PostgreSQL socket dir (or a live server's mount source) could reach the live
 * server over a unix socket, so the fork refuses (`db_env_unrewritable`) and drops its DB fork before any launch.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import type { Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor, writeLabRunRecord } from '../src/server/lab-runner.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import { expandPostgresSiblingDatabases } from '../src/server/runtime/lab/lab-db-postgres-siblings.ts'
import {
  LabForkRouter,
  selectForkDbConnections,
} from '../src/server/runtime/lab/lab-fork-router.ts'
import type { LabForkTemplate } from '../src/server/runtime/lab/lab-fork-router.ts'
import { LAB_FORK_SOCKET_FILE } from '../src/server/runtime/lab/lab-proxy-relay.ts'
import type {
  LabUniverseForkHandle,
  LabUniverseMembers,
  LabUniversePort,
} from '../src/server/runtime/lab/lab-runner-types.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { fromTest } from './helpers/disposable.ts'
import { flagValues, pgForkEngine } from './helpers/pg-fork-server-engine.ts'

const SERVER = 'kovo-lab-db-0011aabbcc'
const LIVE_NET = 'kovo-lab-runfork-0011aabb'
const PRIMARY = { name: 'kovo-lab-app-aabbccdd00', id: 'a'.repeat(64) }

const appConn = (user: string): Extract<DbConnection, { readonly user: string }> => ({
  engine: 'postgres',
  container: SERVER,
  user,
  database: 'app',
  auth: { kind: 'container_local' },
})

const ENV_BASE = { DATABASE_URL: 'postgres://app:pw@db:5432/app' }
const BARE_POSTGRES_VALUES: readonly Readonly<Record<string, string>>[] = [
  { DB_DIALECT: 'postgres' },
  { DB_CLIENT: 'postgres' },
  { DB_HOST: 'postgres' },
  { PGHOST: 'postgres' },
  { SQLALCHEMY_URL: 'postgresql+psycopg://u:p@postgres:5432/app' },
  { APP_DB_NAME: 'postgres' },
]

/**
 * A booted run whose live server holds `app` (POSTGRES_DB) and the always-present `postgres` maintenance DB and
 * answers `postgres` / `db` on the run network; discovery is the real sibling expansion over a stub psql, the fork
 * template carries `env` / `extraEnv` (and `mountArgs`), and `fork.sock` answers every health probe.
 */
async function bootedRun(
  t: TestContext,
  input: {
    readonly user: string
    readonly env: Record<string, string>
    readonly extraEnv: Record<string, string>
    readonly mountArgs?: readonly string[]
  },
) {
  const stateDir = mkdtempSync(join(tmpdir(), 'kpfm-s-'))
  const proxyDir = mkdtempSync(join(tmpdir(), 'kpfm-d-'))
  t.after(() => {
    rmSync(stateDir, { recursive: true, force: true })
    rmSync(proxyDir, { recursive: true, force: true })
  })
  const engine = pgForkEngine({
    network: LIVE_NET,
    servers: [{ container: SERVER, aliases: ['postgres', 'db', 'app-db-1'] }],
  })
  const calls: string[][] = []
  const siblings = (argv: readonly string[]): string | undefined => {
    const sql = argv.at(-1) ?? ''
    if (!sql.includes('pg_catalog.pg_database')) return undefined
    const database = argv.find(a => a.startsWith('--dbname='))?.slice('--dbname='.length)
    return JSON.stringify(['app', 'postgres'].filter(n => n !== database).map(n => ({ n })))
  }
  const docker: DockerRunner = async args => {
    calls.push([...args])
    return engine.answer(args) ?? ''
  }
  const exec = {
    run: async (argv: readonly string[]) => {
      calls.push([...argv])
      return engine.answer(argv) ?? siblings(argv) ?? assert.fail(argv.join(' '))
    },
  }
  const supervisor = new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid })
  writeLabRunRecord(stateDir, {
    version: 1,
    runId: 'run-pf',
    networkName: LIVE_NET,
    containerNames: [PRIMARY.name],
    containerIds: [PRIMARY.id],
    volumes: [],
    startedAt: Date.now(),
    updatedAt: Date.now(),
    pid: process.pid,
  })
  await listenDisposableStream(
    fromTest(t),
    (socket: Socket) => socket.once('data', () => socket.end('HTTP/1.0 200 OK\r\n\r\n')),
    { socketPath: join(proxyDir, LAB_FORK_SOCKET_FILE) },
  )
  const started: LabUniverseMembers[] = []
  const drops: string[] = []
  let members: LabUniverseMembers | null = null
  const handle = (): LabUniverseForkHandle => ({
    forkId: 'kovo-fork-00112233aabbccdd',
    backend: 'postgres_template',
    connections: members ?? assert.fail('checkout before start'),
    dispose: async () => void drops.push('kovo-fork-00112233aabbccdd'),
  })
  const universe: Pick<LabUniversePort, 'start' | 'checkout'> = {
    start: async (_runId, live) => {
      started.push(live)
      const [head, ...rest] = live.map((conn, at) =>
        conn.engine === 'sqlite' ? conn : { ...conn, database: `kovo_fork_${at}` },
      )
      members = [head!, ...rest]
      return { kind: 'warm', backend: 'postgres_template', standby: 1 }
    },
    checkout: () => ({
      kind: 'forked',
      handle: handle(),
      checkoutMs: 0,
      backend: 'postgres_template',
    }),
  }
  const template: LabForkTemplate = {
    runArgs: {
      containerName: PRIMARY.name,
      networkName: LIVE_NET,
      runId: 'run-pf',
      serviceName: 'app',
      imageName: 'kovo-lab-img-app-aabbccdd00:local',
      cmd: ['node', '/app/server.js'],
      internalPort: 3000,
      mountArgs: [...(input.mountArgs ?? [])],
      env: input.env,
      extraEnv: input.extraEnv,
      memoryLimit: '512m',
      cpus: '1.0',
      pidsLimit: 128,
      user: '10001:10001',
      resolver: { kind: 'engine_internal', reason: 'sinkhole_not_bound' },
      networkIdentity: { kind: 'service_aliases' },
    },
    primaryContainer: PRIMARY,
    primaryData: { kind: 'none' },
    proxyDir,
    internalPort: 3000,
    healthPath: '/health',
    healthTimeoutMs: 3_000,
  }
  const router = new LabForkRouter({
    docker,
    exec,
    discover: async (_runId, signal) => {
      const expanded = await expandPostgresSiblingDatabases([appConn(input.user)], exec, signal)
      assert.deepEqual(expanded.gaps, [])
      return { kind: 'discovered', conns: expanded.conns }
    },
    volumes: { clone: () => assert.fail('a postgres fork never clones the primary volume') },
    supervisor,
    universe,
    templateFor: runId => (runId === 'run-pf' ? template : undefined),
    dbFronts: () => () => [],
    relayImage: { kind: 'lab_proxy_default' },
  })
  t.after(() => router.disposeAll())
  return { router, engine, calls, started, drops }
}

const nameOf = (argv: readonly string[]): string => argv[argv.indexOf('--name') + 1] ?? ''
const envOf = (argv: readonly string[]): string[] => [
  ...flagValues(argv, '-e'),
  ...flagValues(argv, '--env'),
]

for (const user of ['postgres', 'app']) {
  for (const extra of BARE_POSTGRES_VALUES) {
    const [[key, value]] = Object.entries(extra) as [[string, string]]
    test(`fork of app DB (user=${user}) with ${key}=${value} launches isolated on its own bridge, env verbatim`, async t => {
      for (const [env, extraEnv] of [
        [{ ...ENV_BASE, ...extra }, {}],
        [ENV_BASE, { ...extra }],
      ] as const) {
        const h = await bootedRun(t, { user, env: { ...env }, extraEnv: { ...extraEnv } })
        const outcome = await h.router.portFor('run-pf').fork(AbortSignal.timeout(4_000))
        assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
        if (outcome.kind !== 'forked') return
        assert.deepEqual(
          h.started.map(live => live.map(c => (c.engine === 'sqlite' ? c.file : c.database))),
          [['app', 'postgres']],
          'the fork tuple is every sibling of the server, maintenance DB included',
        )
        const [forkNet] = h.engine.networks
        assert.match(forkNet ?? '', /^kovo-lab-forknet-[0-9a-f]{12}$/)
        // The launched fork: ONLY the fork bridge, every env entry verbatim, no `/etc/hosts` pin.
        const [run] = h.engine.forkApps
        assert.ok(run && h.engine.forkApps.length === 1)
        assertSandboxRuleArgv(run, 'lab')
        assert.equal(nameOf(run), outcome.fork.containerName)
        assert.deepEqual(flagValues(run, '--network'), [forkNet])
        assert.ok(
          !run.includes('--add-host') && !run.includes('--dns') && !run.includes('--publish'),
        )
        for (const [k, v] of Object.entries({ ...env, ...extraEnv }))
          assert.ok(envOf(run).includes(`${k}=${v}`), `${k}=${v} rides verbatim`)
        // The clone: ONLY the fork bridge, answering every attested live name (`postgres` included).
        const [clone] = h.engine.clones
        assert.ok(clone && h.engine.clones.length === 1)
        assertSandboxRuleArgv(clone, 'lab')
        assert.deepEqual(flagValues(clone, '--network'), [forkNet])
        const aliases = flagValues(clone, '--network-alias')
        for (const alias of ['postgres', 'db', 'app-db-1', SERVER])
          assert.ok(aliases.includes(alias), `the clone answers ${alias}`)
        assert.deepEqual(outcome.fork.connections, [
          { ...appConn(user), container: nameOf(clone) },
          { ...appConn(user), database: 'postgres', container: nameOf(clone) },
        ])
        // The relay: started on the live network only, dialing the fork's bridge address, then joined to it.
        const [relay] = h.engine.relays
        assert.ok(relay && h.engine.relays.length === 1)
        assertSandboxRuleArgv(relay, 'relay')
        assert.deepEqual(flagValues(relay, '--network'), [LIVE_NET])
        assert.deepEqual(JSON.parse(relay.at(-1) ?? ''), {
          listenPort: 3000,
          targetHost: '10.89.0.10',
          targetPort: 3000,
        })
        assert.deepEqual(h.engine.connects, [['network', 'connect', forkNet, nameOf(relay)]])
        assert.deepEqual(h.drops, [])
        await h.router.disposeRun('run-pf')
        assert.deepEqual(h.engine.removedNetworks, [forkNet])
        assert.deepEqual(h.drops, ['kovo-fork-00112233aabbccdd'])
      }
    })
  }
}

test('an env naming the live server by any other spelling still launches only on the fork bridge', async t => {
  const spellings: readonly Record<string, string>[] = [
    { DB_HOST: '172.18.0.2' },
    { DATABASE_URL: 'postgres://app:pw@pgbouncer:6432/app' },
    { DATABASE_URL: 'postgres://app:pw@db/app?hostaddr=10.0.0.9' },
    { DATABASE_URL: 'postgres:///app?host=%2Fvar%2Frun%2Fpostgresql' },
    { PGHOST: `db.${LIVE_NET}` },
  ]
  for (const extra of spellings) {
    const h = await bootedRun(t, { user: 'app', env: { ...ENV_BASE, ...extra }, extraEnv: {} })
    const outcome = await h.router.portFor('run-pf').fork(AbortSignal.timeout(4_000))
    assert.equal(outcome.kind, 'forked', JSON.stringify(extra))
    const [run] = h.engine.forkApps
    assert.deepEqual(flagValues(run ?? [], '--network'), h.engine.networks)
    for (const [k, v] of Object.entries(extra))
      assert.ok(envOf(run ?? []).includes(`${k}=${v}`), 'verbatim')
    await h.router.disposeRun('run-pf')
  }
})

test('negative: a primary sharing a PostgreSQL socket dir or live mount source is refused before any launch', async t => {
  for (const mountArgs of [
    ['--mount', 'type=volume,source=kovo-lab-pgsock-0011,target=/var/run/postgresql'],
    ['--mount', 'type=volume,source=kovo-lab-pgsock-0011,target=/run'],
    ['--mount', `type=volume,source=${SERVER}-data,target=/srv/peek,readonly`],
    ['--mount', 'type=npipe,source=x,target=/x'],
  ]) {
    const h = await bootedRun(t, { user: 'app', env: ENV_BASE, extraEnv: {}, mountArgs })
    assert.deepEqual(
      await h.router.portFor('run-pf').fork(AbortSignal.timeout(4_000)),
      { kind: 'unavailable', reason: 'db_env_unrewritable' },
      JSON.stringify(mountArgs),
    )
    assert.deepEqual(h.engine.networks, [], 'no fork bridge')
    assert.deepEqual(h.engine.forkApps, [], 'no fork launched')
    assert.deepEqual(h.drops, ['kovo-fork-00112233aabbccdd'], 'the checked-out DB fork is dropped')
    await h.router.disposeRun('run-pf')
  }
  // Clean twin: an unrelated app data volume shares nothing with the live server.
  const twin = await bootedRun(t, {
    user: 'app',
    env: ENV_BASE,
    extraEnv: {},
    mountArgs: ['--mount', 'type=volume,source=kovo-lab-data-app-0011,target=/app/uploads'],
  })
  const outcome = await twin.router.portFor('run-pf').fork(AbortSignal.timeout(4_000))
  assert.equal(outcome.kind, 'forked')
  await twin.router.disposeRun('run-pf')
})

test('selection: every sibling of one server is ONE tuple (never ambiguous)', async () => {
  const conns = [appConn('app'), { ...appConn('app'), database: 'postgres' }]
  assert.deepEqual(selectForkDbConnections(conns), { kind: 'selected', live: conns })
})
