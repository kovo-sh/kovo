/**
 * P34 (`<5s`, `$0`, no Docker): a clone of a data volume is whole, or it is none.
 *
 * The real attach router, booted router and PostgreSQL fork isolation run over a scripted engine CLI edge, but every
 * clone helper goes through the real engine runner to a PATH shim that runs the real `cp -a`. The shim lists the live
 * volume, unlinks the test's `gone` files, then copies what it listed: the race window is hit on every run.
 *  - (a) A SQLite fork's clone holds the nested live file with its `-journal` / `-wal` / `-shm`: committed rows may be in no
 *    other place. Everything that writes the volume stands still while it is copied.
 *  - (b) Any vanished file, a journal of the live file too, says that something did not stand still: the clone fails.
 *  - (c) So does a PostgreSQL clone, and a patch swap's.
 */
import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'

import { labRunIds } from '../src/server/core/ids/lab-ids.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import { runEngineArgv } from '../src/server/runtime/lab/container-engine-runner.ts'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import {
  inspectClonedServerSpec,
  type ForkLedger,
  startForkIsolation,
} from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { PG_ADAPTER, type PgLiveConnection } from '../src/server/runtime/lab/lab-fork-pg-server.ts'
import { type LabForkTemplate } from '../src/server/runtime/lab/lab-fork-adapter-booted.ts'
import { copyIntoLabVolumeClone } from '../src/server/runtime/lab/lab-fork-volume-clone.ts'
import type { LabPrimaryVolume } from '../src/server/runtime/lab/lab-runner-base.ts'
import {
  CANNED_OK,
  serveForkSocket,
  withForkIngress,
  loopbackApp,
} from './helpers/fork-ingress-engine.ts'
import { clonedOrThrow, cloneFaultOf } from './helpers/volume-clone-results.ts'
import { fromTest, listenDisposable } from './helpers/disposable.ts'
import { idOf, pgForkEngine } from './helpers/pg-fork-server-engine.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { hostForkIo } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { sha256OfParts } from '../src/server/runtime/lab/lab-s0-universe.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { bareRefusal } from './helpers/bare-refusal.ts'
import {
  hostAttachForks,
  hostBootedForks,
  FRESH_STATE,
  noSiblings,
} from './helpers/fork-db-ports.ts'
import { putUp } from './helpers/lab-states.ts'
import { unwatchedForks } from './helpers/fork-sensor-watch.ts'

const RUN = 'run-p34'
const NETWORK = 'app-a_default'
const PRIMARY = { name: 'kovo-lab-app-aabbccdd00', id: idOf('kovo-lab-app-aabbccdd00') }
const VOLUME: LabPrimaryVolume = {
  kind: 'volume',
  volumeName: 'app-a_data',
  volumeNonce: 'aa11',
  dataDir: '/app/data',
  baselineVolume: null,
  user: '10001:10001',
}
const LIVE_MOUNT = `type=volume,source=${VOLUME.volumeName},target=${VOLUME.dataDir}`
const LIVE_SQLITE: DbConnection = {
  engine: 'sqlite',
  container: PRIMARY.id,
  file: '/app/data/sub/app.db',
}
const LIVE_PG: PgLiveConnection = {
  engine: 'postgres',
  container: 'app-a-db-1',
  user: 'app',
  database: 'app',
  auth: { kind: 'password_env', password: 'pw' },
}
const SIDECARS = ['sub/app.db-journal', 'sub/app.db-wal', 'sub/app.db-shm']
const KEPT = ['app.key', 'sub/app.db', 'sub/other.db', 'uploads/doc.pdf']
/** Each vanishes from a SQLite app's volume while it is copied. */
const UNRELATED = [
  'sub/other.db-journal',
  'app.db-journal',
  'sub/app.db',
  'sub/app.db-journal.bak',
  'uploads/doc.pdf',
]
const REFUSED = { kind: 'unavailable', reason: 'fork_volume_clone_failed' } as const
const signal = (): AbortSignal => AbortSignal.timeout(10_000)

/** The container CLI edge of one clone helper (see the file header); its stderr names container paths. */
const SHIM = `#!${process.execPath}
const fs = require('node:fs'), path = require('node:path'), { spawnSync } = require('node:child_process')
const dir = path.dirname(process.argv[1]), a = process.argv.slice(2)
const [src, dst] = a.flatMap((v, i) => a[i - 1] === '--mount' ? [Object.fromEntries(v.split(',').map(kv => kv.split('=')))] : [])
const filled = path.join(dir, 'clones', src.source)
const from = fs.existsSync(filled) ? filled : path.join(dir, 'live'), to = path.join(dir, 'clones', dst.source)
const listed = fs.readdirSync(from, { recursive: true, withFileTypes: true })
for (const f of JSON.parse(fs.readFileSync(path.join(dir, 'gone'), 'utf8'))) if (from !== filled) fs.rmSync(path.join(from, f))
fs.mkdirSync(to, { recursive: true })
for (const d of listed) if (d.isDirectory()) fs.mkdirSync(path.join(to, path.relative(from, d.parentPath), d.name), { recursive: true })
let status = 0
for (const d of listed) if (!d.isDirectory()) {
  const rel = path.relative(from, path.join(d.parentPath, d.name))
  const out = spawnSync('cp', ['-a', '--', from + '/./' + rel, path.join(to, rel)], { encoding: 'utf8', env: { ...process.env, LC_ALL: 'C' } })
  fs.writeSync(2, out.stderr.replaceAll(from, '/kovo-baseline'))
  status ||= out.status
}
process.exit(status)
`

/** The live volume on disk, whose `gone` files vanish mid-copy, behind the engine CLI. */
function bench(t: TestContext, gone: readonly string[]) {
  const dir = mkdtempSync(join(tmpdir(), 'kp34-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  for (const file of new Set([...KEPT, ...SIDECARS, ...gone])) {
    mkdirSync(join(dir, 'live', file, '..'), { recursive: true })
    writeFileSync(join(dir, 'live', file), file)
  }
  writeFileSync(join(dir, 'gone'), JSON.stringify(gone))
  writeFileSync(join(dir, 'docker'), SHIM)
  chmodSync(join(dir, 'docker'), 0o755)
  const env = {
    ...process.env,
    PATH: `${dir}:${process.env.PATH ?? ''}`,
    DOCKER_HOST: 'unix:///run/kovo-test/docker.sock',
  }
  /** Runs a clone helper for real; `rest` answers every other argv. */
  const edge =
    (rest: (argv: readonly string[]) => string): DockerRunner =>
    async (argv, s) =>
      argv[0] === 'run' && argv.some(a => a.startsWith('kovo-lab-volclone-'))
        ? runEngineArgv(argv, s, 'lab', env)
        : rest(argv)
  const cloned = (): string[] => {
    const root = join(dir, 'clones')
    const names = existsSync(root) ? readdirSync(root) : []
    const [name, ...more] = names.filter(volume => !volume.includes('-opaques0-'))
    assert.ok(name !== undefined && more.length === 0, 'exactly one fork clone was filled')
    assert.equal(names.length, 2, 'from the one S_0 volume')
    return readdirSync(join(root, name), { recursive: true, withFileTypes: true })
      .filter(d => d.isFile())
      .map(d => join(d.parentPath, d.name).slice(join(root, name).length + 1))
      .sort()
  }
  return { dir, edge, cloned }
}

/** An attached stack whose primary's SQLite file sits in a subdirectory of its named volume. */
async function attached(t: TestContext, gone: readonly string[]) {
  const b = bench(t, gone)
  const { port } = await listenDisposable(t, (_req, res) => res.end('ok'))
  const engine = pgForkEngine({ network: NETWORK, servers: [] })
  const ports = (hostPort: string) => ({
    '3000/tcp': [{ HostIp: '127.0.0.1', HostPort: hostPort }],
  })
  const engineCli = b.edge(args => {
    const answered = engine.answer(args)
    if (answered !== undefined) return answered
    const [verb] = args
    if (verb === 'ps') return `${PRIMARY.id}\n`
    if (verb !== 'inspect') return ''
    if (args[4]?.startsWith('[{{json .ID}}'))
      return JSON.stringify([PRIMARY.id, ports('18080'), { 'com.docker.compose.project': 'app-a' }])
    if (args[4] === '{{json .}}')
      return JSON.stringify({
        ...{ Id: PRIMARY.id, Name: `/${PRIMARY.name}`, Image: `sha256:${'c'.repeat(64)}` },
        Config: { Env: ['NODE_ENV=production'], Cmd: ['node', 'server.js'], User: '1000:1000' },
        Mounts: [
          { Type: 'volume', Name: VOLUME.volumeName, Destination: VOLUME.dataDir, RW: true },
        ],
        NetworkSettings: { Ports: ports('18080'), Networks: { [NETWORK]: {} } },
      })
    if (args[4] === '{{json .NetworkSettings.Networks}}') return JSON.stringify({ [NETWORK]: {} })
    return ''
  })
  const { docker } = withForkIngress(fromTest(t), engineCli, loopbackApp(port))
  const router = hostAttachForks({
    watchForkSensors: unwatchedForks,
    s0: new S0Ledger(),
    docker,
    exec: {
      run: (argv, s) => docker([...argv], s),
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    },
    discover: async () => ({ kind: 'discovered', conns: [LIVE_SQLITE] }),
    supervisor: new ContainerSupervisor({ docker, stateDir: b.dir, ownerPid: process.pid }),
    healthTimeoutMs: 3_000,
    fsSentinelFor: () => undefined,
    relayImage: { kind: 'lab_proxy_default' },
    env: {},
  })
  t.after(() => router.disposeAll())
  const outcome = await router.portFor(RUN, 'http://127.0.0.1:18080').fork(signal(), FRESH_STATE)
  return { outcome, cloned: b.cloned }
}

/** A booted lab whose primary's SQLite file sits in a subdirectory of its data volume. */
async function booted(t: TestContext, gone: readonly string[]) {
  const b = bench(t, gone)
  const mountArgs = ['--mount', LIVE_MOUNT]
  const engine = pgForkEngine({ network: NETWORK, servers: [], primary: { ...PRIMARY, mountArgs } })
  const { docker } = withForkIngress(
    fromTest(t),
    b.edge(args => engine.answer(args) ?? ''),
    CANNED_OK,
  )
  const supervisor = new ContainerSupervisor({ docker, stateDir: b.dir, ownerPid: process.pid })
  const { server: forwarder } = await listenDisposable(t, (_req, res) => res.end())
  putUp(supervisor, RUN, {
    handle: {
      ...{ targetId: 'target', runId: RUN, networkName: NETWORK, containerName: PRIMARY.name },
      ...{ containerNames: [PRIMARY.name], containerIp: '127.0.0.1', imageName: '', origin: '' },
      ...{ baseUrls: {}, hostPort: 1, internalPort: 3000, healthPath: '/health' },
      ...{ sanitizedRepoDir: '', seededPersonas: [], startedAt: 1, stop: async () => undefined },
    },
    labConfig: {},
    primaryService: { name: 'app' },
    ...{ builtImages: [], containerNames: [PRIMARY.name], containerIds: [PRIMARY.id], volumes: [] },
    forwarder,
    proxyContainerName: '',
    proxyDir: '',
  })
  supervisor.persistState(RUN)
  await serveForkSocket(fromTest(t), b.dir, CANNED_OK)
  const template: LabForkTemplate = {
    runArgs: {
      ...{ containerName: PRIMARY.name, networkName: NETWORK, runId: RUN, serviceName: 'app' },
      ...{ imageName: 'kovo-lab-img-app-aabbccdd00:local', cmd: ['node', '/app/server.js'] },
      ...{ internalPort: 8080, mountArgs, env: { NODE_ENV: 'production' }, extraEnv: {} },
      ...{ memoryLimit: '512m', cpus: '1.0', pidsLimit: 128, user: VOLUME.user, readOnly: true },
      ...{
        writableTmpfs: [],
        networkAliases: ['app'],
        extraLabels: { 'dev.kovo.owner-pid': '4242' },
      },
      resolver: { kind: 'engine_internal', reason: 'sinkhole_not_bound' },
      networkIdentity: { kind: 'service_aliases' },
    },
    primaryContainer: PRIMARY,
    proxyContainer: 'kovo-lab-proxy-0011aabb',
    proxyDir: b.dir,
    liveOrigin: 'http://127.0.0.1:18080',
    internalPort: 3000,
    healthPath: '/health',
    healthTimeoutMs: 3_000,
  }
  const router = hostBootedForks({
    watchForkSensors: unwatchedForks,
    s0: new S0Ledger(),
    docker,
    exec: {
      run: (argv, s) => docker([...argv], s),
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    },
    discover: async () => ({ kind: 'discovered', conns: [LIVE_SQLITE] }),
    supervisor,
    templateFor: () => template,
    dbFronts: () => () => [],
    relayImage: { kind: 'lab_proxy_default' },
    forkResolverFor: () => ({ kind: 'engine_internal' }),
    fsSentinelFor: () => undefined,
  })
  t.after(() => router.disposeAll())
  return {
    outcome: await router.portFor(labRunIds.of(RUN)).fork(signal(), FRESH_STATE),
    cloned: b.cloned,
  }
}

for (const [label, fork] of [
  ['attached', attached],
  ['booted', booted],
] as const) {
  test(`${label} SQLite fork launches on a clone of the nested live file with its journals`, async t => {
    const { outcome, cloned } = await fork(t, [])
    assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
    assert.deepEqual(cloned(), [...KEPT, ...SIDECARS].sort())
  })

  test(`${label} SQLite fork is refused when any file vanishes mid-clone`, async t => {
    for (const file of [...SIDECARS, ...UNRELATED])
      assert.deepEqual(bareRefusal((await fork(t, [file])).outcome), REFUSED, file)
  })
}

test('a PostgreSQL server clone tolerates no vanished journal', async t => {
  const start = async (gone: readonly string[]) => {
    const b = bench(t, gone)
    const engine = pgForkEngine({
      network: NETWORK,
      servers: [{ container: LIVE_PG.container, aliases: ['db'] }],
    })
    const docker = b.edge(argv => engine.answer(argv) ?? '')
    const exec = {
      run: async (argv: readonly string[]) => engine.answer(argv) ?? '',
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    }
    const supervisor = new ContainerSupervisor({ docker, stateDir: b.dir, ownerPid: process.pid })
    const live = { live: LIVE_PG, networkNames: [NETWORK], fronts: () => [], signal: signal() }
    const spec = await inspectClonedServerSpec(PG_ADAPTER, exec, live)
    const volume = 'kovo-lab-pgs0-0011aabbccdd'
    const digest = sha256OfParts([volume])
    const layout = 'volume_root' as const
    const servers = [{ spec, volume, layout, adapter: PG_ADAPTER, digest }]
    const resolver = { kind: 'engine_internal' } as const
    const input = {
      runId: RUN,
      servers,
      peers: [],
      resolver,
      ...noSiblings(NETWORK),
      readyTimeoutMs: 3_000,
    }
    const ledger: ForkLedger = { runId: RUN, created: [] }
    return startForkIsolation(
      hostForkIo({ docker, exec, supervisor }),
      { ...input, signal: signal() },
      ledger,
    )
  }
  assert.equal(clonedOrThrow(await start([])).clones.length, 1, 'an undisturbed clone starts')
  for (const file of SIDECARS) await cloneFaultOf(start([file]), file)
})

test('a whole volume clone (a patch-swap) tolerates no vanished journal', async t => {
  for (const file of SIDECARS) {
    const copy = { into: VOLUME, fromVolume: 'app-a_base', imageName: 'app-a:latest', labels: [] }
    const docker = bench(t, [file]).edge(() => '')
    const fault = await cloneFaultOf(
      copyIntoLabVolumeClone(docker, { ...copy, context: 'p34 clone' }, signal()),
    )
    assert.ok(fault.detail.includes(file), file)
  }
})
