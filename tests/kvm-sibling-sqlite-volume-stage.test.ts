/**
 * `app-a` is a `front` that proxies to a backend on `network_mode: "service:front"`, whose SQLite file is on a named volume
 * of the backend alone. A fork must read the file where the backend keeps it: `S_0` is the copy frozen with the backend,
 * and the fork's database is the one its own clone of the backend mounts.
 *
 *   (1) `$0`, a `docker` CLI shim over a compose topology: where the file is found, and everything that still refuses;
 *   (2) `$0`, a scripted guest engine: the pod a VM template is captured from mounts the volume on the backend's clone;
 *   (3) with `KOVO_REQUIRE_DOCKER_TESTS=1`, on a real engine: the production attach router forks the whole stack.
 *
 * @landing-docker-images node:24-bookworm-slim
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { promisify } from 'node:util'
import { runEngineArgv } from '../src/server/runtime/lab/container-engine-runner.ts'
import type { DbConnection, DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { attachPrimaryData } from '../src/server/runtime/lab/lab-attach-fork-launch.ts'
import type { AttachForkTemplate } from '../src/server/runtime/lab/lab-attach-fork-launch.ts'
import { attachDbPlacement } from '../src/server/runtime/lab/lab-attach-sqlite-stage.ts'
import { discoverAttachLiveDbs } from '../src/server/runtime/lab/lab-fork-adapter-attach.ts'
import { forkVolumeIo, hostForkIo } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import type { ForkDbStaging } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { rewriteForkDbEnv } from '../src/server/runtime/lab/lab-fork-db-env.ts'
import { frozenCopyOf } from '../src/server/runtime/lab/lab-fork-stack-closure.ts'
import type {
  LiveContainerId,
  NonRootUidGid,
  S0VolumeName,
  SourceKey,
} from '../src/server/runtime/lab/lab-fork-stack-closure.ts'
import type { OpaqueSiblingS0 } from '../src/server/runtime/lab/lab-fork-opaque-sibling.ts'
import {
  attachSqliteData,
  frozenInSibling,
  launchedForkSql,
  unclonedHolderOf,
} from '../src/server/runtime/lab/lab-fork-sibling-sqlite.ts'
import type { AttachSqliteData } from '../src/server/runtime/lab/lab-fork-sibling-sqlite.ts'
import { snapshotPodOf } from '../src/server/runtime/lab/lab-fork-snapshot-pod.ts'
import type { SnapshotCandidate } from '../src/server/runtime/lab/lab-fork-snapshot.ts'
import { mintSqliteS0, sqliteS0Pairs } from '../src/server/runtime/lab/lab-fork-sqlite-s0.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import type { VmGuestEngine } from '../src/server/runtime/lab/vm/vm-guest-engine.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { FRESH_STATE, hostAttachForks } from './helpers/fork-db-ports.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import type { ShimContainer } from './helpers/sealed-egress-docker-shim.ts'
import { composeTopology, dockerShim } from './helpers/sealed-egress-lab.ts'

type Sqlite = Extract<DbConnection, { readonly engine: 'sqlite' }>

const flagValues = (argv: readonly string[], flag: string): string[] =>
  argv.flatMap((word, at) => (argv[at - 1] === flag ? [word] : []))
const UNSHAREABLE = { kind: 'refused', reason: 'sqlite_tmpfs_unshareable' } as const

// ---- (1) where the file is, and what refuses ----

const FULL = composeTopology({ project: 'app-a', hostPort: 3000, oneOff: 'absent' })
const [FRONT, WORKER] = FULL.containers as [ShimContainer, ShimContainer]
const CONFIG = { kind: 'volume', name: 'app-a_config', target: '/config' } as const
const BACKEND: ShimContainer = {
  ...{ ...WORKER, id: '1'.repeat(64), name: 'app-a-backend-1', service: 'backend', env: [] },
  ...{ networkMode: `container:${FRONT.id}`, mounts: [CONFIG] },
}
const LIVE: Sqlite = { engine: 'sqlite', container: BACKEND.id, file: '/config/app.db' }
const FRONT_REF = { id: FRONT.id, name: FRONT.name }
const BACKEND_REF = { id: BACKEND.id, name: BACKEND.name }
const SIBLING: AttachSqliteData = {
  ...{ kind: 'sibling_volume', container: BACKEND_REF },
  ...{ volumeName: CONFIG.name, dataDir: '/config' },
}

const templateOf = (mounts: AttachForkTemplate['mounts']): AttachForkTemplate => ({
  ...{ image: 'front:1', primaryContainer: FRONT_REF, env: { BACKEND_PORT: '8000' } },
  ...{ entrypoint: { kind: 'none' }, cmd: [], workdir: '', mounts, tmpfs: [] },
  user: { kind: 'non_root', user: '1000:1000' },
  quotas: {
    ...{ memoryBytes: { kind: 'unlimited' }, cpus: { kind: 'unlimited' } },
    pids: { kind: 'unlimited' },
  },
  ...{ networks: [FULL.network], internalPort: 3000 },
  originBase: { scheme: 'http', host: '127.0.0.1', bind: '127.0.0.1' },
})
const TEMPLATE = templateOf([])

/** How a fork of `template` replaces `live`, as the attach adapter decides it. */
const rewriteOf = (template: AttachForkTemplate, live: Sqlite, primaryData: AttachSqliteData) => {
  const pairs = sqliteS0Pairs(mintSqliteS0(live))
  assert.deepEqual(attachDbPlacement({ template, primaryData }, pairs, '/state', 'fork-1'), {
    kind: 'in_place',
  })
  const { env, primaryContainer } = template
  return rewriteForkDbEnv({ env, extraEnv: {}, pairs, primaryContainer, primaryData })
}

const stagingInSibling = (): Extract<ForkDbStaging, { kind: 'in_sibling' }> => {
  const rewrite = rewriteOf(TEMPLATE, LIVE, SIBLING)
  assert.ok(rewrite.kind === 'sibling_volume_clone')
  return { kind: 'in_sibling', rewrite }
}

test('a SQLite file on a volume of the backend is found there, by id or by name, and no env changes', async t => {
  const shim = dockerShim(t, { ...FULL, containers: [FRONT, BACKEND] })
  for (const container of [BACKEND.id, BACKEND.name]) {
    const live = { ...LIVE, container }
    const data = await attachSqliteData(shim, TEMPLATE, live, t.signal)
    assert.deepEqual(data, SIBLING)
    assert.deepEqual(rewriteOf(TEMPLATE, live, data), {
      ...{ kind: 'sibling_volume_clone', env: TEMPLATE.env, extraEnv: {} },
      ...{ sibling: SIBLING, liveFile: LIVE.file },
    })
  }
})

test('a file no volume of its container holds stays unshareable', async t => {
  const cases: readonly (readonly [string, Partial<ShimContainer>, string])[] = [
    ['tmpfs', { mounts: [], tmpfs: { '/config': '' } }, LIVE.file],
    ['tmpfs inside the volume', { tmpfs: { '/config/run': '' } }, '/config/run/app.db'],
    ['rootfs', { mounts: [] }, LIVE.file],
    ['beside the volume', {}, '/config-old/app.db'],
    ['bind', { mounts: [{ kind: 'bind', source: '/srv/config', target: '/config' }] }, LIVE.file],
    [
      'bind inside the volume',
      { mounts: [CONFIG, { kind: 'bind', source: '/srv/db', target: '/config/db' }] },
      '/config/db/app.db',
    ],
  ]
  for (const [what, patch, file] of cases) {
    const shim = dockerShim(t, { ...FULL, containers: [FRONT, { ...BACKEND, ...patch }] })
    const live = { ...LIVE, file }
    const data = await attachSqliteData(shim, TEMPLATE, live, t.signal)
    assert.deepEqual(data, { kind: 'none' }, what)
    assert.deepEqual(rewriteOf(TEMPLATE, live, data), UNSHAREABLE, what)
  }
  // The volume of one container says nothing about a file of another, nor about one outside it.
  for (const live of [
    { ...LIVE, container: WORKER.id },
    { ...LIVE, container: FRONT.id },
    { ...LIVE, file: '/config/../app.db' },
  ])
    assert.deepEqual(rewriteOf(TEMPLATE, live, SIBLING), UNSHAREABLE, JSON.stringify(live))
})

test('an inspect that answers another container, or a read-only volume, names no data', async t => {
  const shim = dockerShim(t, { ...FULL, containers: [FRONT, BACKEND] })
  const inspect = ['inspect', '--type', 'container', '--format', '{{json .}}', BACKEND.id]
  const doc = JSON.parse(await shim.run(inspect, t.signal)) as { Mounts: { RW: boolean }[] }
  const answering = (answer: object) => ({ run: async () => JSON.stringify(answer) })
  const readOnly = { ...doc, Mounts: doc.Mounts.map(m => ({ ...m, RW: false })) }
  for (const [answer, data] of [
    [doc, SIBLING],
    [readOnly, { kind: 'none' }],
    [{ ...doc, Id: WORKER.id, Name: '/other' }, { kind: 'none' }],
  ] as const)
    assert.deepEqual(await attachSqliteData(answering(answer), TEMPLATE, LIVE, t.signal), data)
})

test('a backend no fork holds a clone of refuses the target for good', async t => {
  const shim = dockerShim(t, { ...FULL, containers: [FRONT, BACKEND] })
  const input = {
    ...{ runId: 'run-sib', primary: FRONT_REF, signal: t.signal },
    staging: stagingInSibling(),
  }
  const refused = await unclonedHolderOf(shim, {
    ...input,
    siblings: [{ id: WORKER.id as LiveContainerId }],
  })
  assert.ok(refused?.kind === 'standing', JSON.stringify(refused))
  assert.equal(refused.reason, UNSHAREABLE.reason)
  const siblings = [WORKER, BACKEND].map(({ id }) => ({ id: id as LiveContainerId }))
  assert.equal(await unclonedHolderOf(shim, { ...input, siblings }), null)
})

test('a file of the primary is planned as before, and no other container is read', async t => {
  const exec = { run: async () => assert.fail('nothing to inspect') }
  const volume = { ...CONFIG, subpath: null, readOnly: false }
  for (const container of [FRONT.id, FRONT.name]) {
    const live = { ...LIVE, container }
    const onVolume = templateOf([volume])
    const data = await attachSqliteData(exec, onVolume, live, t.signal)
    assert.deepEqual(data, attachPrimaryData(onVolume, live))
    assert.deepEqual(data, {
      ...{ kind: 'volume', volumeName: CONFIG.name, volumeNonce: '', dataDir: '/config' },
      ...{ baselineVolume: null, user: '1000:1000' },
    })
    const none = await attachSqliteData(exec, TEMPLATE, live, t.signal)
    assert.deepEqual(none, { kind: 'none' })
    const pairs = sqliteS0Pairs(mintSqliteS0(live))
    const started = { template: TEMPLATE, primaryData: none }
    assert.equal(attachDbPlacement(started, pairs, '/state', 'fork-1').kind, 'host_staged')
  }
})

// ---- (2) S_0 and the pod ----

const UNLIMITED = { kind: 'unlimited' } as const
const S0_VOLUME = 'kovo-lab-opaques0-1'
const DIGEST = 'd'.repeat(64)
const frozenBackend: OpaqueSiblingS0 = {
  ...{ live: BACKEND_REF, image: 'backend:1', user: '1001:1001' },
  launch: {
    ...{ env: {}, entrypoint: { kind: 'none' }, cmd: [], workdir: '', tmpfs: [] },
    quotas: { memoryBytes: UNLIMITED, cpus: UNLIMITED, pids: UNLIMITED },
  },
  netnsOwner: { kind: 'primary' },
  inheritedLabels: [],
  mounts: [
    { kind: 'volume', name: CONFIG.name, subpath: null, target: '/config', readOnly: false },
  ],
  readiness: { kind: 'process_up' },
}
const KEY = `volume:${CONFIG.name}` as SourceKey
/** The one copy of the volume, as every clone of the run is made from. */
const SOURCES = new Map([
  [
    KEY,
    frozenCopyOf(
      {
        ...{ kind: 'copied_volume', key: KEY, liveVolume: CONFIG.name, allHoldersRoot: false },
        ownerUser: '1001:1001' as NonRootUidGid,
      },
      S0_VOLUME as S0VolumeName,
    ),
  ],
])
const RELAY = 'relay:1'

/** A guest's engine that runs whatever it is given; a `docker` on `PATH` stands for both ends of a volume stream. */
function scriptedEngine(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'ksq-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const log = join(dir, 'streams')
  writeFileSync(join(dir, 'docker'), `#!/bin/sh\necho "$*" >> '${log}'\nexec cat > /dev/null\n`)
  chmodSync(join(dir, 'docker'), 0o755)
  const env = { ...process.env, PATH: `${dir}${delimiter}${process.env.PATH ?? ''}` }
  const calls: string[][] = []
  const docker: DockerRunner = async argv => {
    assertSandboxRuleArgv(argv, 'lab')
    calls.push([...argv])
    if (argv[0] === 'run' && flagValues(argv, '--name')[0]?.startsWith('kovo-lab-s0read-'))
      return DIGEST
    if (argv[0] !== 'inspect') return ''
    if (argv.includes('{{.State.Status}}')) return 'running'
    if (argv.some(word => word.startsWith('[{{json .State.Pid}}')))
      return JSON.stringify([42, { pod: { IPAddress: '10.220.0.9' } }])
    return JSON.stringify({ Status: 'running', ExitCode: 0 })
  }
  const io = hostForkIo({
    ...{ docker, exec: { run: argv => docker([...argv]), readSession: HERMETIC_READS } },
    supervisor: new ContainerSupervisor({ docker, stateDir: dir, ownerPid: process.pid }),
  })
  const runOf = (image: string): string[] =>
    calls.find(argv => argv[0] === 'run' && argv.includes('--detach') && argv.includes(image)) ??
    assert.fail(`${image} was never run`)
  return { io, env, docker, calls, runOf, streams: () => readFileSync(log, 'utf8') }
}

/** The run's SQLite `S_0`, off the copy frozen with the backend. */
const sqliteS0 = (
  engine: ReturnType<typeof scriptedEngine>,
  signal: AbortSignal,
  siblings = [frozenBackend],
) =>
  frozenInSibling(forkVolumeIo(engine.io), {
    ...{ runId: 'run-sib', helperImage: RELAY, signal, siblings, sources: SOURCES },
    ...{ s0: mintSqliteS0(LIVE), staging: stagingInSibling() },
  })

test('S_0 is the volume frozen with the backend, read as its user: the live file is never opened', async t => {
  const engine = scriptedEngine(t)
  const s0 = await sqliteS0(engine, t.signal)
  assert.deepEqual(s0.live, LIVE)
  const copy = { kind: 'sibling_volume', liveVolume: CONFIG.name, volume: S0_VOLUME }
  assert.deepEqual([s0.copy, s0.digest], [copy, DIGEST])
  const [read, ...others] = engine.calls
  assert.ok(read && others.length === 0)
  assert.deepEqual(flagValues(read, '--user'), ['1001:1001'])
  const [mount = ''] = flagValues(read, '--mount')
  assert.ok(mount.startsWith(`type=volume,source=${S0_VOLUME},volume-subpath=kovo-clone`), mount)

  const elsewhere = {
    ...frozenBackend,
    mounts: [{ ...frozenBackend.mounts[0]!, target: '/other' }],
  }
  for (const siblings of [[], [elsewhere]])
    await assert.rejects(sqliteS0(engine, t.signal, siblings), /S_0 holds no copy of \/config/)
})

test('a fork whose backend clone does not run has no database to answer with', () => {
  const sql = { kind: 'in_sibling', live: BACKEND_REF, file: LIVE.file } as const
  const siblings = [{ live: BACKEND_REF, container: 'clone-1' }]
  assert.deepEqual(launchedForkSql(sql, { siblings }), {
    kind: 'sql',
    connections: [{ engine: 'sqlite', container: 'clone-1', file: LIVE.file }],
    gaps: [],
  })
  assert.throws(() => launchedForkSql(sql, { siblings: [] }), /no clone of app-a-backend-1 runs/)
})

test('the pod mounts the volume on the clone of the backend, and its database is read there', async t => {
  const engine = scriptedEngine(t)
  const { origin } = await listenDisposable(t, (_req, res) => void res.end('ok'))
  const candidate = {
    ...{ runId: 'run-sib', io: engine.io, env: engine.env, relayImage: RELAY },
    ...{ peers: [], sentinelSpec: undefined },
    s0: {
      sql: { kind: 'sqlite', s0: await sqliteS0(engine, t.signal) },
      ...{ siblings: [frozenBackend], sources: SOURCES, appNetworks: ['net-app-a'] },
      app: { user: '1000:1000', mounts: [] },
    },
    target: {
      ...{ image: 'front:1', env: {}, extraEnv: {}, forkUser: '1000:1000', mounts: [] },
      primaryUser: { kind: 'non_root', user: '1000:1000' },
      ...{ primary: FRONT_REF, internalPort: 3000, healthPath: '/', healthTimeoutMs: 4_000 },
      originBase: TEMPLATE.originBase,
      planDb: () => ({ kind: 'launch', staging: stagingInSibling() }),
      runArgs: (run: {
        containerName: string
        isolation: { network: string }
        volume: unknown
        staged: unknown
      }) => {
        assert.deepEqual([run.volume, run.staged], [{ kind: 'live_mounts' }, { kind: 'none' }])
        return [
          ...['run', '--detach', '--name', run.containerName, '--network', run.isolation.network],
          ...['--user', '1000:1000', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges'],
          ...['--log-driver', 'none', 'front:1'],
        ]
      },
    },
  } as unknown as SnapshotCandidate
  const guestEngine = {
    ...{ docker: engine.docker, endpoint: { kind: 'guest' }, env: engine.env, appOrigin: origin },
    routeApp: async () => undefined,
  } as unknown as VmGuestEngine
  const images = new Map(['front:1', 'backend:1', RELAY].map(ref => [ref, ref]))
  const guest = {} as Parameters<typeof snapshotPodOf>[1]
  const pod = await snapshotPodOf(candidate, guest, []).start(guestEngine, t.signal, images)

  assert.ok(
    engine.streams().includes(`source=${S0_VOLUME},`),
    'the frozen volume entered the guest',
  )
  const [front, backend] = [engine.runOf('front:1'), engine.runOf('backend:1')]
  const [[app], [clone]] = [flagValues(front, '--name'), flagValues(backend, '--name')]
  assert.deepEqual(flagValues(front, '--mount'), [])
  assert.deepEqual(flagValues(backend, '--network'), [`container:${app}`])
  assert.deepEqual(flagValues(backend, '--user'), ['1001:1001'])
  const [mount = '', ...others] = flagValues(backend, '--mount')
  assert.deepEqual(others, [])
  assert.match(mount, /^type=volume,source=kovo-[^,]+,target=\/config,volume-subpath=kovo-clone$/)
  assert.deepEqual(pod.containers, [app, clone])
  assert.deepEqual(pod.sql, {
    kind: 'sql',
    connections: [{ engine: 'sqlite', container: clone, file: LIVE.file }],
    gaps: [],
  })
})

// ---- (3) a real engine ----

const IMAGE = 'node:24-bookworm-slim'
const exec = promisify(execFile)
const raw = async (...args: string[]): Promise<string> =>
  (await exec('docker', args, { maxBuffer: Infinity })).stdout.trim()

/** `/` answers the notes, `/add` adds one first; every write stays in the WAL. */
const BACKEND_JS = `
const { DatabaseSync } = require('node:sqlite')
const db = new DatabaseSync(process.env.DB_FILE)
db.exec('PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, body TEXT)')
require('http').createServer((req, res) => {
  if (req.url === '/add') db.exec("INSERT INTO notes (body) VALUES ('added')")
  res.end(JSON.stringify(db.prepare('SELECT body FROM notes ORDER BY id').all().map(r => r.body)))
}).listen(8000, '127.0.0.1')`
const FRONT_JS = `
require('http').createServer((req, res) => {
  const up = require('http').get({ host: '127.0.0.1', port: 8000, path: req.url }, r => r.pipe(res))
  up.on('error', () => { res.statusCode = 502; res.end() })
}).listen(3000, '0.0.0.0')`

test('real engine: a fork of front holds the rows of its backend, and none of its writes reach the live file', async t => {
  if (process.env.KOVO_REQUIRE_DOCKER_TESTS !== '1')
    return t.skip('live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run')
  const tag = `sibsql-${randomBytes(4).toString('hex')}`
  const [front, backend, network, volume] = ['front', 'backend', 'net', 'config'].map(
    part => `${tag}-${part}`,
  ) as [string, string, string, string]
  const base = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(base, { recursive: true })
  const stateDir = mkdtempSync(join(base, 'sibsql-'))
  await using cleanup = new AsyncDisposableStack()
  cleanup.defer(() => rmSync(stateDir, { recursive: true, force: true }))
  await raw('network', 'create', network)
  cleanup.defer(async () => void (await raw('network', 'rm', network)))
  await raw('volume', 'create', volume)
  cleanup.defer(async () => void (await raw('volume', 'rm', '--force', volume)))
  cleanup.defer(async () => void (await raw('rm', '--force', '--volumes', front, backend)))
  const start = (name: string, service: string, js: string, ...where: string[]) =>
    raw(
      ...['run', '--detach', '--name', name, '--pull=never', '--user', '1000:1000'],
      ...['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--memory', '256m'],
      ...['--label', `com.docker.compose.project=${tag}`],
      ...['--label', `com.docker.compose.service=${service}`],
      ...['--label', 'com.docker.compose.oneoff=False', ...where, IMAGE, 'node', '-e', js],
    )
  const publish = ['--publish', '127.0.0.1::3000']
  const frontId = await start(front, 'front', FRONT_JS, '--network', network, ...publish)
  // The image ships this directory as uid 1000's, so its volume is too.
  const mount = ['--volume', `${volume}:/home/node`, '--env', 'DB_FILE=/home/node/app.db']
  await start(backend, 'backend', BACKEND_JS, '--network', `container:${frontId}`, ...mount)
  const origin = `http://${await raw('port', front, '3000/tcp')}`
  const signal = AbortSignal.timeout(110_000)
  const ask = async (at: string, path = '/') => (await fetch(at + path, { signal })).text()
  while ((await ask(origin).catch(() => '')) !== '[]') await delay(100, undefined, { signal })
  assert.equal(await ask(origin, '/add'), '["added"]')

  const { env } = process
  const docker: DockerRunner = (argv, on, role) => runEngineArgv(argv, on, role ?? 'lab', env)
  const run: DbPlantExecutor = {
    run: (argv, on) => docker([...argv], on),
    readSession: { kind: 'startup_one_shot' },
  }
  const router = hostAttachForks({
    ...{ docker, exec: run, env, healthTimeoutMs: 60_000, s0: new S0Ledger() },
    relayImage: { kind: 'lab_proxy_default' },
    ...{ fsSentinelFor: () => undefined, watchForkSensors: async () => async () => undefined },
    discover: (at, on, attested) => discoverAttachLiveDbs(run, at, on, attested),
    supervisor: new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid }),
  })
  cleanup.defer(() => router.disposeAll())
  const port = router.portFor(tag, origin)
  const forkability = await port.forkability(signal)
  assert.ok(forkability.kind === 'attested', JSON.stringify(forkability))
  assert.equal(forkability.value.kind, 'forkable', JSON.stringify(forkability))
  const outcome = await port.fork(signal, FRESH_STATE)
  assert.ok(outcome.kind === 'forked', JSON.stringify(outcome))
  const { fork } = outcome
  assert.ok(fork.sql.kind === 'bound')
  const [conn] = fork.sql.connections
  assert.ok(conn.engine === 'sqlite' && conn.file === '/home/node/app.db')
  const inspect = async (format: string) => raw('inspect', '--format', format, conn.container)
  assert.notEqual(conn.container, backend)
  assert.equal(
    await inspect('{{.HostConfig.NetworkMode}}'),
    `container:${await raw('inspect', '--format', '{{.Id}}', fork.containerName)}`,
  )
  const [cloned] = JSON.parse(await inspect('{{json .Mounts}}')) as { Name: string }[]
  assert.ok(cloned && cloned.Name !== volume)
  assert.equal(await raw('inspect', '--format', '{{len .Mounts}}', fork.containerName), '0')

  const { connections, dbExecutor } = fork.sql
  assert.equal(connections.length, 1)
  const count = [
    ...['exec', '--env', 'NODE_OPTIONS=', conn.container, 'node', '--experimental-sqlite', '-e'],
    `const { DatabaseSync } = require('node:sqlite')
     const db = new DatabaseSync('${conn.file}', { readOnly: true })
     console.log(db.prepare('SELECT count(*) AS n FROM notes').get().n)`,
  ]
  assert.equal((await dbExecutor.run(count, signal)).trim(), '1', 'S_0 holds the rows of the WAL')
  assert.equal(await ask(fork.origin, '/add'), '["added","added"]')
  assert.equal((await dbExecutor.run(count, signal)).trim(), '2', 'the clone serves this very file')
  assert.equal(await ask(origin), '["added"]', 'the live file is untouched')
  await fork.dispose()
  await router.disposeRun(tag)
  const left = await raw('ps', '--all', '--quiet', '--filter', `label=dev.kovo.run=${tag}`)
  const volumes = await raw('volume', 'ls', '--quiet', '--filter', `label=dev.kovo.run=${tag}`)
  assert.deepEqual([left, volumes], ['', ''])
})
