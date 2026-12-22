/**
 * Per-fork cloned PostgreSQL servers (`lab-fork-pg-server.ts`, hermetic, < 2s, scripted engine exec boundary):
 *
 * - `inspectPgServerSpec` reads the live server's image, `SHOW port` / `data_directory` / `unix_socket_directories`,
 *   the data directory owner (never root), the most specific mount covering the data directory and every attested
 *   name of the server and its fronts on the live network; an unattestable fact throws.
 * - `freezePgServerS0` dumps with `pg_dumpall --no-role-passwords` and restores into a labelled `S_0` volume inside a
 *   hardened `--rm --network none` init container (`initdb` as `kovo_bootstrap_su`, `trust`); a failed restore reaps
 *   the init container and the volume, and the host dump file never outlives the call.
 * - `startForkPgIsolation` / `stopForkPgIsolation`: every container / volume is named write-ahead, the ledger records
 *   each resource, and stop reaps them all (newest first) on success AND after a partial start.
 * - `startForkIngressRelay`: a `relay` container on the live network (loopback publish in attach mode) that proves it
 *   listens before it joins the fork bridge, dialing the fork's attested bridge address.
 * - `hasSharedPgMount`: socket dirs and shared mount sources refuse; unrelated app volumes pass.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor, readLabRunRecord } from '../src/server/lab-runner.ts'
import type { AttachMount } from '../src/server/runtime/lab/lab-attach-fork-launch.ts'
import {
  freezePgServerS0,
  hasSharedPgMount,
  inspectPgServerSpec,
  startForkIngressRelay,
  startForkPgIsolation,
  stopForkPgIsolation,
} from '../src/server/runtime/lab/lab-fork-pg-server.ts'
import type {
  ForkPgLedger,
  PgLiveConnection,
  PgServerS0,
} from '../src/server/runtime/lab/lab-fork-pg-server.ts'
import { releaseLabNetworkSubnet } from '../src/server/runtime/lab/lab-proxy-container-args.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import {
  PG_FORK_ENGINE_DATA_DIR,
  PG_FORK_ENGINE_IMAGE,
  flagValues,
  pgForkEngine,
} from './helpers/pg-fork-server-engine.ts'

const LIVE_NET = 'app-a_default'
const LIVE: PgLiveConnection = {
  engine: 'postgres',
  container: 'app-a-db-1',
  user: 'app',
  database: 'app',
  auth: { kind: 'password_env', password: 'pw' },
}
const signal = (): AbortSignal => AbortSignal.timeout(5_000)

function harness(
  t: TestContext,
  opts: {
    readonly mounts?: readonly Record<string, unknown>[]
    readonly fail?: (argv: readonly string[]) => boolean
    readonly answer?: (argv: readonly string[]) => string | undefined
  } = {},
) {
  const stateDir = mkdtempSync(join(tmpdir(), 'kfps-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const engine = pgForkEngine({
    network: LIVE_NET,
    servers: [{ container: LIVE.container, aliases: ['db', 'postgres'], mounts: opts.mounts }],
    fronts: [{ container: 'kovo-lab-dbtap-0011', aliases: ['db', 'pg-primary'] }],
  })
  const calls: string[][] = []
  const docker: DockerRunner = async args => {
    calls.push([...args])
    if (opts.fail?.(args)) throw new Error(`engine: ${args.slice(0, 2).join(' ')} failed`)
    return opts.answer?.(args) ?? engine.answer(args) ?? ''
  }
  const exec = {
    run: async (argv: readonly string[]) => {
      calls.push([...argv])
      return engine.answer(argv) ?? assert.fail(argv.join(' '))
    },
  }
  const supervisor = new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid })
  return { io: { docker, exec, supervisor }, engine, calls, stateDir }
}

const fronts = (names: readonly string[]): readonly string[] =>
  names.includes(LIVE.container) ? ['kovo-lab-dbtap-0011'] : []

test('inspectPgServerSpec attests the live server and folds its fronts into the aliases', async t => {
  const h = harness(t)
  const spec = await inspectPgServerSpec(h.io.exec, {
    live: LIVE,
    networkName: LIVE_NET,
    fronts,
    signal: signal(),
  })
  assert.equal(spec.image, PG_FORK_ENGINE_IMAGE)
  assert.equal(spec.port, 5432)
  assert.equal(spec.user, '999:999')
  assert.equal(spec.dataDirectory, PG_FORK_ENGINE_DATA_DIR)
  assert.equal(spec.dataMount, PG_FORK_ENGINE_DATA_DIR)
  assert.deepEqual(spec.socketDirs, ['/var/run/postgresql'])
  for (const alias of ['db', 'postgres', 'pg-primary', LIVE.container, 'kovo-lab-dbtap-0011'])
    assert.ok(spec.aliases.includes(alias), alias)
  assert.deepEqual(spec.aliases, [...spec.aliases].sort())
  // Every argv ran admitted, through the live server's own client identity.
  for (const argv of h.calls) assertSandboxRuleArgv(argv, 'lab')
  // The most specific covering mount wins (a data dir beneath the image's VOLUME, PostgreSQL 18 layout).
  const nested = harness(t, {
    mounts: [
      { Type: 'volume', Name: 'v-root', Destination: '/var/lib', RW: true },
      { Type: 'volume', Name: 'v-pg', Destination: '/var/lib/postgresql', RW: true },
    ],
  })
  const nestedSpec = await inspectPgServerSpec(nested.io.exec, {
    live: LIVE,
    networkName: LIVE_NET,
    fronts: () => [],
    signal: signal(),
  })
  assert.equal(nestedSpec.dataMount, '/var/lib/postgresql')
})

test('inspectPgServerSpec fails closed on a root data dir owner, a foreign network, or an unaliasable name', async t => {
  const root = harness(t)
  const rootExec = {
    run: async (argv: readonly string[]) =>
      argv.includes('%u:%g') ? '0:0\n' : (root.engine.answer(argv) ?? ''),
  }
  const input = { live: LIVE, networkName: LIVE_NET, fronts: () => [], signal: signal() }
  await assert.rejects(inspectPgServerSpec(rootExec, input), /non-root/)
  const h = harness(t)
  await assert.rejects(
    inspectPgServerSpec(h.io.exec, { ...input, networkName: 'other_net' }),
    /0 endpoints on other_net/,
  )
  const bad = pgForkEngine({
    network: LIVE_NET,
    servers: [{ container: LIVE.container, aliases: ['db:5432'] }],
  })
  const badExec = { run: async (argv: readonly string[]) => bad.answer(argv) ?? '' }
  await assert.rejects(inspectPgServerSpec(badExec, input), /no fork can alias/)
})

async function specOf(h: ReturnType<typeof harness>) {
  return inspectPgServerSpec(h.io.exec, {
    live: LIVE,
    networkName: LIVE_NET,
    fronts,
    signal: signal(),
  })
}

test('freezePgServerS0 dumps without role passwords and restores in a hardened offline init container', async t => {
  const h = harness(t)
  const spec = await specOf(h)
  const s0 = await freezePgServerS0(h.io, { runId: 'run-s0', spec, signal: signal() })
  assert.match(s0.volume, /^kovo-lab-pgs0-[0-9a-f]{12}$/)
  const [dump] = h.engine.dumps
  assert.deepEqual(dump, [
    'exec',
    '--env',
    'PGPASSWORD=pw',
    LIVE.container,
    'pg_dumpall',
    '--no-role-passwords',
    '--no-password',
    '--username=app',
    '--database=app',
  ])
  const [init] = h.engine.s0Inits
  assert.ok(init)
  assertSandboxRuleArgv(init, 'lab')
  assert.deepEqual(flagValues(init, '--network'), ['none'])
  assert.deepEqual(flagValues(init, '--user'), ['999:999'])
  assert.ok(init.includes('--rm') && init.includes('--read-only') && init.includes('ALL'))
  assert.ok(init.includes('dev.kovo.run=run-s0') && init.includes('dev.kovo.role=pg-s0'))
  const mounts = flagValues(init, '--mount')
  assert.ok(mounts.includes(`type=volume,source=${s0.volume},target=${PG_FORK_ENGINE_DATA_DIR}`))
  const dumpMount = mounts.find(m => m.startsWith('type=bind,'))
  assert.match(dumpMount ?? '', /,target=\/kovo-pg-s0\.sql,readonly$/)
  assert.deepEqual(flagValues(init, '--env'), [
    `KOVO_PGDATA=${PG_FORK_ENGINE_DATA_DIR}`,
    'KOVO_PGPORT=5432',
  ])
  assert.equal(init[init.indexOf('--') + 1], PG_FORK_ENGINE_IMAGE)
  const script = init.at(-1) ?? ''
  assert.match(script, /initdb --username=kovo_bootstrap_su --auth=trust/)
  assert.match(script, /host all all all trust/)
  assert.match(script, /--set=ON_ERROR_STOP=1/)
  // The S_0 volume stays named for the run; the init container and the host dump file are gone.
  const record = readLabRunRecord(h.stateDir, 'run-s0')
  assert.deepEqual(record?.volumes, [s0.volume])
  assert.deepEqual(record?.containerNames, [])
  assert.deepEqual(
    readdirSync(h.stateDir).filter(f => f.startsWith('pg-fork-s0-')),
    [],
    'the host dump never outlives the freeze',
  )
})

test('freezePgServerS0 reaps the init container and the S_0 volume when the restore fails', async t => {
  const h = harness(t, {
    fail: argv => argv[0] === 'run' && argv.some(a => a.startsWith('kovo-lab-pgs0init-')),
  })
  const spec = await specOf(h)
  await assert.rejects(
    freezePgServerS0(h.io, { runId: 'run-s0', spec, signal: signal() }),
    /engine: run --rm failed/,
  )
  const [created] = h.engine.volumes
  assert.ok(created)
  assert.deepEqual(h.engine.removedVolumes, [created])
  const init = h.calls.find(a => a[0] === 'run')?.find(a => a.startsWith('kovo-lab-pgs0init-'))
  assert.ok(init && h.calls.some(a => a[0] === 'container' && a[1] === 'rm' && a.includes(init)))
  assert.equal(readLabRunRecord(h.stateDir, 'run-s0'), null, 'nothing stays named')
  assert.ok(!readdirSync(h.stateDir).some(f => f.startsWith('pg-fork-s0-')))
})

async function frozen(h: ReturnType<typeof harness>): Promise<PgServerS0> {
  return freezePgServerS0(h.io, { runId: 'run-iso', spec: await specOf(h), signal: signal() })
}

test('startForkPgIsolation runs a hardened clone only on a fresh --internal bridge; stop reaps everything', async t => {
  const h = harness(t)
  const s0 = await frozen(h)
  const ledger: ForkPgLedger = { runId: 'run-iso', created: [] }
  const iso = await startForkPgIsolation(
    h.io,
    { runId: 'run-iso', servers: [s0], readyTimeoutMs: 2_000, signal: signal() },
    ledger,
  )
  assert.match(iso.network, /^kovo-lab-forknet-[0-9a-f]{12}$/)
  const create = h.calls.find(a => a[0] === 'network' && a[1] === 'create')
  assert.ok(create)
  assertSandboxRuleArgv(create, 'lab')
  assert.ok(create.includes('--internal') && create.includes('dev.kovo.run=run-iso'))
  // The one lab-bridge path: IPv4 gateway inhibited and an allocator-pinned 10.220.0.0/18 block.
  assert.deepEqual(flagValues(create, '-o'), ['com.docker.network.bridge.inhibit_ipv4=true'])
  assert.match(flagValues(create, '--subnet')[0] ?? '', /^10\.220\.\d{1,3}\.\d{1,3}\/2[6-8]$/)
  assert.ok(flagValues(create, '--label').includes('dev.kovo.role=fork'))
  const [clone] = h.engine.clones
  assert.ok(clone)
  assertSandboxRuleArgv(clone, 'lab')
  assert.deepEqual(flagValues(clone, '--network'), [iso.network])
  assert.deepEqual(flagValues(clone, '--user'), ['999:999'])
  assert.ok(clone.includes('--read-only') && clone.includes('no-new-privileges:true'))
  assert.deepEqual(flagValues(clone, '--tmpfs'), ['/tmp', '/var/run/postgresql'])
  assert.deepEqual(flagValues(clone, '--network-alias'), s0.spec.aliases)
  assert.deepEqual(clone.slice(clone.indexOf('--') + 1), [
    PG_FORK_ENGINE_IMAGE,
    '-D',
    PG_FORK_ENGINE_DATA_DIR,
    '-p',
    '5432',
    '-c',
    'listen_addresses=*',
  ])
  const cloneName = clone[clone.indexOf('--name') + 1]!
  assert.deepEqual(iso.clones, [{ live: LIVE, container: cloneName }])
  // The clone volume is a copy of S_0 (an offline `cp -a` helper), mounted at the live data mount.
  const copy = h.calls.find(a => a[0] === 'run' && a.includes('cp'))
  assert.ok(
    copy?.some(a => a.startsWith(`type=volume,source=${s0.volume},`) && a.endsWith(',readonly')),
  )
  assert.ok(h.calls.some(a => a[0] === 'exec' && a[1] === cloneName && a[2] === 'pg_isready'))
  assert.deepEqual(
    ledger.created.map(r => r.kind),
    ['network', 'volume', 'container'],
  )
  const record = readLabRunRecord(h.stateDir, 'run-iso')
  assert.ok(record?.containerNames.includes(cloneName))
  assert.equal(record?.volumes.length, 2, 'S_0 + the clone volume')

  await stopForkPgIsolation(h.io, ledger)
  assert.deepEqual(ledger.created, [])
  assert.deepEqual(h.engine.removedNetworks, [iso.network])
  assert.equal(releaseLabNetworkSubnet(iso.network), false, 'stop returned the bridge subnet block')
  assert.ok(h.calls.some(a => a[0] === 'container' && a[1] === 'rm' && a.includes(cloneName)))
  assert.deepEqual(readLabRunRecord(h.stateDir, 'run-iso')?.volumes, [s0.volume])
  const rmCalls = h.calls.length
  await stopForkPgIsolation(h.io, ledger) // idempotent
  assert.equal(h.calls.length, rmCalls)
})

test('a partial start (clone run fails) leaves every created resource to stop, which reaps them all', async t => {
  const h = harness(t, {
    fail: argv => argv[0] === 'run' && argv.some(a => a.startsWith('kovo-lab-forkpg-')),
  })
  const s0 = await frozen(h)
  const ledger: ForkPgLedger = { runId: 'run-iso', created: [] }
  await assert.rejects(
    startForkPgIsolation(
      h.io,
      { runId: 'run-iso', servers: [s0], readyTimeoutMs: 2_000, signal: signal() },
      ledger,
    ),
    /engine: run -d failed/,
  )
  assert.deepEqual(
    ledger.created.map(r => r.kind),
    ['network', 'volume', 'container'],
    'the clone was named write-ahead before its run',
  )
  await stopForkPgIsolation(h.io, ledger)
  assert.deepEqual(ledger.created, [])
  assert.equal(h.engine.removedNetworks.length, 1)
  const record = readLabRunRecord(h.stateDir, 'run-iso')
  assert.deepEqual(record?.containerNames, [])
  assert.deepEqual(record?.volumes, [s0.volume])
})

test('a clone that never accepts connections fails the start at the deadline (fail closed)', async t => {
  const h = harness(t, { fail: argv => argv[0] === 'exec' && argv.includes('pg_isready') })
  const s0 = await frozen(h)
  const ledger: ForkPgLedger = { runId: 'run-iso', created: [] }
  await assert.rejects(
    startForkPgIsolation(
      h.io,
      { runId: 'run-iso', servers: [s0], readyTimeoutMs: 300, signal: signal() },
      ledger,
    ),
    /not ready after 300ms/,
  )
  await stopForkPgIsolation(h.io, ledger)
  assert.deepEqual(ledger.created, [])
})

test('startForkIngressRelay listens on the live network first, then joins the bridge, dialing the fork address', async t => {
  const h = harness(t)
  const s0 = await frozen(h)
  const ledger: ForkPgLedger = { runId: 'run-iso', created: [] }
  const iso = await startForkPgIsolation(
    h.io,
    { runId: 'run-iso', servers: [s0], readyTimeoutMs: 2_000, signal: signal() },
    ledger,
  )
  const app = 'kovo-lab-fork-0011aabbccdd'
  await h.io.docker(['run', '-d', '--name', app, '--network', iso.network], signal())
  const relay = await startForkIngressRelay(
    h.io,
    {
      runId: 'run-iso',
      liveNetwork: LIVE_NET,
      forkNetwork: iso.network,
      target: app,
      port: 3000,
      exposure: { kind: 'loopback_publish' },
      image: { kind: 'lab_proxy_default' },
      readyTimeoutMs: 2_000,
      signal: signal(),
    },
    ledger,
  )
  const [run] = h.engine.relays
  assert.ok(run)
  assertSandboxRuleArgv(run, 'relay')
  assert.deepEqual(flagValues(run, '--network'), [LIVE_NET])
  assert.deepEqual(flagValues(run, '--publish'), ['127.0.0.1:0:3000'])
  assert.deepEqual(flagValues(run, '--log-driver'), ['none'])
  assert.ok(run.includes('dev.kovo.role=fork-relay'))
  assert.deepEqual(JSON.parse(run.at(-1) ?? ''), {
    listenPort: 3000,
    targetHost: '10.89.0.10',
    targetPort: 3000,
  })
  const at = (pred: (a: string[]) => boolean): number => h.calls.findIndex(pred)
  const started = at(a => a[0] === 'run' && a.includes(relay.container))
  const probed = at(a => a[0] === 'exec' && a[1] === relay.container)
  const joined = at(a => a[0] === 'network' && a[1] === 'connect')
  assert.ok(started < probed && probed < joined, 'listening is proven before the bridge is joined')
  assert.deepEqual(h.engine.connects, [['network', 'connect', iso.network, relay.container]])
  assert.equal(ledger.created.at(-1)?.name, relay.container)
  await stopForkPgIsolation(h.io, ledger)
  assert.ok(h.calls.some(a => a[0] === 'container' && a[1] === 'rm' && a.includes(relay.container)))
})

test('startForkIngressRelay refuses a fork target without a private address on the bridge', async t => {
  const h = harness(t, {
    answer: argv =>
      argv[2] === '{{json .NetworkSettings.Networks}}'
        ? JSON.stringify({ 'kovo-lab-forknet-aa': { IPAddress: '8.8.8.8' } })
        : undefined,
  })
  const ledger: ForkPgLedger = { runId: 'run-iso', created: [] }
  await assert.rejects(
    startForkIngressRelay(
      h.io,
      {
        runId: 'run-iso',
        liveNetwork: LIVE_NET,
        forkNetwork: 'kovo-lab-forknet-aa',
        target: 'kovo-lab-fork-x',
        port: 3000,
        exposure: { kind: 'live_network' },
        image: { kind: 'lab_proxy_default' },
        readyTimeoutMs: 1_000,
        signal: signal(),
      },
      ledger,
    ),
    /no private IPv4/,
  )
  assert.deepEqual(ledger.created, [])
})

test('hasSharedPgMount refuses socket dirs and shared mount sources, admits unrelated app mounts', () => {
  const live: AttachMount[] = [
    { kind: 'volume', name: 'pgdata', target: '/var/lib/postgresql/data', readOnly: false },
    { kind: 'bind', source: '/srv/pg/conf', target: '/etc/postgresql', readOnly: true },
  ]
  const vol = (name: string, target: string): AttachMount => ({
    kind: 'volume',
    name,
    target,
    readOnly: false,
  })
  const bind = (source: string, target: string): AttachMount => ({
    kind: 'bind',
    source,
    target,
    readOnly: false,
  })
  for (const mount of [
    vol('sock', '/var/run/postgresql'),
    vol('sock', '/run/postgresql'),
    vol('sock', '/run'),
    vol('sock', '/var/run/postgresql/inner'),
    vol('sock', '/srv/pgsock'),
    vol('pgdata', '/mnt/peek'),
    bind('/srv/pg', '/mnt/conf'),
    bind('/srv/pg/conf/sub', '/mnt/conf'),
  ])
    assert.equal(hasSharedPgMount([mount], live, ['/srv/pgsock']), true, JSON.stringify(mount))
  for (const mount of [
    vol('uploads', '/app/uploads'),
    bind('/srv/checkout/app', '/srv/app'),
    bind('/srv/pgx', '/mnt/x'),
  ])
    assert.equal(hasSharedPgMount([mount], live, ['/srv/pgsock']), false, JSON.stringify(mount))
  assert.equal(hasSharedPgMount([], live, []), false)
})
