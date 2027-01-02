/**
 * DJ-S0 prewarm: one shared fork pool (`lab-fork-pool.ts`) under both adapters, its depth-1 standby, and the
 * abort / retry of its SQLite `S_0` freeze (hermetic, no Docker). The REAL freeze copies REAL SQLite files (volumes are
 * host directories, `host-volumes.ts`); every other container verb is a scripted CLI edge, and each fork's health probe
 * crosses a real loopback socket.
 *
 * - Single flight: `prewarm` and `fork` share ONE universe start (one discovery, one `S_0` freeze), SQLite and
 *   Postgres (`cloned_server`) alike.
 * - Standby: a fork racing the warming standby claims it (no second launch); a ready standby is handed out without
 *   any launch and refilled; a caller's abort hands a claimed launch back to the slot; a template swap discards the
 *   stale standby; the prewarm signal's abort disposes the idle one; `fork` without `prewarm` launches nothing extra.
 * - Teardown: `disposeRun` mid standby launch leaves no container, target file or SQLite file behind, a racing `fork`
 *   is `run_disposed`, and the same run id forks again afterwards (pause / resume).
 * - Freeze: teardown waits for an in-flight `S_0` copy, resumes the live stack, then removes the copy; an `S_0` volume the
 *   engine would not remove is removed by the next teardown.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { labRunIds, textOf } from '../src/server/core/ids/lab-ids.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor, writeLabRunRecord } from '../src/server/lab-runner.ts'
import type { DbConnection, DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import type { LabForkTemplate } from '../src/server/runtime/lab/lab-fork-adapter-booted.ts'
import type { LabForkOutcome } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import {
  CANNED_OK,
  serveForkSocket,
  withForkIngress,
  loopbackApp,
} from './helpers/fork-ingress-engine.ts'
import { fromTest, listenDisposable } from './helpers/disposable.ts'
import { pgForkEngine } from './helpers/pg-fork-server-engine.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { hostVolumes } from './helpers/host-volumes.ts'
import { hostAttachForks, hostBootedForks, FRESH_STATE } from './helpers/fork-db-ports.ts'
import { unwatchedForks } from './helpers/fork-sensor-watch.ts'

const RUN = 'run-fork-a'
const PRIMARY = { name: 'kovo-lab-app-aabbccdd00', id: 'a'.repeat(64) }
const NETWORK = 'kovo-lab-runfork-0011aabb'
const SIGNAL = (): AbortSignal => AbortSignal.timeout(8_000)

interface Deferred<T> {
  readonly promise: Promise<T>
  readonly resolve: (value: T) => void
}
function deferred<T = void>(): Deferred<T> {
  let resolve!: (value: T) => void
  const promise = new Promise<T>(r => (resolve = r))
  return { promise, resolve }
}

const rejectOnAbort = (signal: AbortSignal | undefined): Promise<never> =>
  new Promise((_, reject) => {
    if (signal === undefined) return
    if (signal.aborted) return reject(signal.reason as unknown)
    signal.addEventListener('abort', () => reject(signal.reason as unknown), { once: true })
  })

/** Yields to the event loop until `cond` holds (each round is one short timer tick). */
async function until(cond: () => boolean, what: string): Promise<void> {
  for (let round = 0; round < 800; round++) {
    if (cond()) return
    await new Promise(resolve => setTimeout(resolve, 5))
  }
  assert.fail(`never observed: ${what}`)
}

function scratch(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function seedLive(dir: string): Extract<DbConnection, { engine: 'sqlite' }> {
  const file = join(dir, 'app.db')
  const db = new DatabaseSync(file)
  db.exec(
    'CREATE TABLE notes (id INTEGER PRIMARY KEY, owner TEXT NOT NULL);' +
      "INSERT INTO notes (owner) VALUES ('tenant-a'), ('tenant-b');",
  )
  db.close()
  return { engine: 'sqlite', container: PRIMARY.id, file }
}

/** The files left in the live data dir (the live DB itself aside). */
const leftovers = (dir: string): string[] => readdirSync(dir).filter(name => name !== 'app.db')

const nameOf = (argv: readonly string[]): string => argv[argv.indexOf('--name') + 1] ?? ''
/** A fork's app container launch (its volume-clone helper is labelled `role=fork` too). */
const isForkRun = (argv: readonly string[]): boolean =>
  argv[0] === 'run' && nameOf(argv).startsWith('kovo-lab-fork-')

function runArgs(env: Record<string, string>, mountArgs: string[]): LabForkTemplate['runArgs'] {
  return {
    containerName: PRIMARY.name,
    networkName: NETWORK,
    runId: RUN,
    serviceName: 'app',
    imageName: 'kovo-lab-img-app-aabbccdd00:local',
    cmd: ['node', '/app/server.js'],
    internalPort: 3000,
    mountArgs,
    env,
    extraEnv: {},
    memoryLimit: '512m',
    cpus: '1.0',
    pidsLimit: 128,
    user: '10001:10001',
    readOnly: true,
    writableTmpfs: [],
    networkAliases: ['app'],
    extraLabels: { 'dev.kovo.owner-pid': '4242' },
    resolver: { kind: 'engine_internal', reason: 'sinkhole_not_bound' },
    networkIdentity: { kind: 'service_aliases' },
  }
}

type Engine = 'sqlite' | 'postgres'
const LIVE_VOLUME = 'kovo-lab-data-runforka-app-aa11'

/**
 * A booted lab's `bootedLabForks` over the REAL pool: SQLite on the primary's named data volume (`dataDir` is a host
 * temp dir), or one live Postgres server (`pgForkEngine`). `hold` parks every fork primary `run` until released (an
 * abort rejects it, like a killed engine CLI).
 */
async function bootedHarness(
  t: TestContext,
  engineKind: Engine,
  hooks: {
    /** Runs inside the helper that copies the live volume; `ended` settles once the engine is told to remove it. */
    readonly onCopy?: (ended: Promise<void>) => Promise<void>
    /** Sees every engine call that ends something, before it runs. */
    readonly onEnd?: (argv: readonly string[]) => void
  } = {},
) {
  const dataDir = scratch(t, 'kpw-data-')
  const stateDir = scratch(t, 'kpw-state-')
  const proxyDir = scratch(t, 'kpw-proxy-')
  const live = seedLive(dataDir)
  const pg = pgForkEngine({
    network: NETWORK,
    servers: [{ container: 'kovo-lab-db-0011aabbcc', aliases: ['db'] }],
    primary: { ...PRIMARY, mountArgs: [] },
  })
  // A SQLite lab's engine edge: no live server; every fork still gets its own bridge.
  const mountArgs = ['--mount', `type=volume,source=${LIVE_VOLUME},target=${dataDir}`]
  const bare = pgForkEngine({
    network: NETWORK,
    servers: [],
    primary: { ...PRIMARY, mountArgs },
  })
  const engineOf = engineKind === 'postgres' ? pg : bare
  const volumes = hostVolumes(t, stateDir, { [LIVE_VOLUME]: dataDir })
  const copyEnded = deferred()
  let pauses = 0
  const calls: string[][] = []
  const execCalls: string[][] = []
  const gate = { hold: false, release: deferred(), parked: 0 }
  const engineCli: DockerRunner = async (args, signal) => {
    calls.push([...args])
    if (isForkRun(args) && gate.hold) {
      gate.parked++
      await Promise.race([gate.release.promise, rejectOnAbort(signal)])
    }
    if (args.some(arg => arg.startsWith(`type=volume,source=${LIVE_VOLUME},`)) && !isForkRun(args))
      await hooks.onCopy?.(copyEnded.promise)
    if (args.includes('rm') && args.some(arg => arg.startsWith('kovo-lab-volclone-'))) {
      copyEnded.resolve()
      await new Promise(resolve => setImmediate(resolve)) // as long as any CLI takes at least
    }
    if (args[0] === 'volume' && args[1] === 'rm') hooks.onEnd?.(args)
    return volumes.answer(args) ?? engineOf.answer(args) ?? ''
  }
  const ingress = withForkIngress(fromTest(t), engineCli, CANNED_OK)
  const docker: DockerRunner = (args, signal, role) => {
    if (args[0] === 'pause') pauses += 1
    if (args[0] === 'unpause') hooks.onEnd?.(args)
    return ingress.docker(args, signal, role)
  }
  const supervisor = new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid })
  writeLabRunRecord(stateDir, {
    version: 1,
    runId: RUN,
    networkName: NETWORK,
    containerNames: [PRIMARY.name],
    containerIds: [PRIMARY.id],
    volumes: [],
    startedAt: Date.now(),
    updatedAt: Date.now(),
    pid: process.pid,
  })
  await serveForkSocket(fromTest(t), proxyDir, CANNED_OK)
  const exec: DbPlantExecutor = {
    run: async argv => (
      execCalls.push([...argv]),
      engineOf.answer(argv) ?? assert.fail(argv.join(' '))
    ),
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
  let template: LabForkTemplate =
    engineKind === 'postgres'
      ? {
          runArgs: runArgs({ DATABASE_URL: 'postgres://app:pw@db:5432/appdb' }, []),
          primaryContainer: PRIMARY,
          proxyContainer: 'kovo-lab-proxy-0011aabb',
          proxyDir,
          liveOrigin: 'http://127.0.0.1:18080',
          internalPort: 3000,
          healthPath: '/health',
          healthTimeoutMs: 3_000,
        }
      : {
          runArgs: runArgs({ DATABASE_URL: `file:${live.file}` }, mountArgs),
          primaryContainer: PRIMARY,
          proxyContainer: 'kovo-lab-proxy-0011aabb',
          proxyDir,
          liveOrigin: 'http://127.0.0.1:18080',
          internalPort: 3000,
          healthPath: '/health',
          healthTimeoutMs: 3_000,
        }
  const LIVE_PG: DbConnection = {
    engine: 'postgres',
    container: 'kovo-lab-db-0011aabbcc',
    user: 'app',
    database: 'appdb',
    auth: { kind: 'container_local' },
  }
  let discoveries = 0
  /** Every fork app container the router joined to the run's sensors, and whether its release ran (`E5`). */
  const watches: { container: string; reapedFirst: boolean | null }[] = []
  const router = hostBootedForks({
    watchForkSensors: async ({ runId, app }) => {
      assert.equal(runId, RUN)
      const container = app.name
      const watch = { container, reapedFirst: null as boolean | null }
      watches.push(watch)
      const release = async () => {
        watch.reapedFirst = reaped(container)
      }
      return { kind: 'watched', release }
    },
    s0: new S0Ledger(),
    docker,
    exec,
    discover: async () => {
      discoveries++
      return { kind: 'discovered', conns: [engineKind === 'postgres' ? LIVE_PG : live] }
    },
    supervisor,
    templateFor: lab => (textOf(lab) === RUN ? template : undefined),
    dbFronts: () => () => [],
    relayImage: { kind: 'lab_proxy_default' },
    forkResolverFor: () => ({ kind: 'engine_internal' }),
    fsSentinelFor: () => undefined,
  })
  t.after(() => router.disposeAll())
  const launched = (): string[] => calls.filter(isForkRun).map(nameOf)
  function reaped(name: string): boolean {
    return calls.some(a => a[0] === 'container' && a[1] === 'rm' && a.includes(name))
  }
  return {
    router,
    watches,
    port: router.portFor(labRunIds.of(RUN)),
    calls,
    execCalls,
    gate,
    pg,
    dataDir,
    proxyDir,
    live,
    launched,
    reaped,
    discoveries: () => discoveries,
    frozen: () => pauses,
    volumesLeft: volumes.left,
    swap: (patch: Partial<LabForkTemplate['runArgs']>) => {
      template = { ...template, runArgs: { ...template.runArgs, ...patch } }
    },
  }
}

const forkedOf = (outcome: LabForkOutcome) => {
  assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
  if (outcome.kind !== 'forked') throw new Error('unreachable')
  return outcome.fork
}

test('booted SQLite: prewarm and fork share one S_0; the warming standby is claimed, the ready one handed out', async t => {
  const h = await bootedHarness(t, 'sqlite')
  const standby = new AbortController()
  const prewarmed = h.port.prewarm(standby.signal)
  const first = forkedOf(await h.port.fork(SIGNAL(), FRESH_STATE))
  assert.deepEqual(await prewarmed, { kind: 'ready' }, 'the standby went to a live claimant')
  assert.equal(h.discoveries(), 1, 'one discovery for prewarm + fork')
  assert.equal(h.frozen(), 1, 'the live app stood still once, for one S_0')
  assert.equal(h.launched()[0], first.containerName, 'the fork claimed the warming standby launch')
  // The claim refilled the standby: wait for it, then a fork is handed that ready container with no launch of its own.
  await until(() => h.launched().length >= 2, 'the standby refill')
  await new Promise(resolve => setTimeout(resolve, 20))
  const before = h.launched().length
  const second = forkedOf(await h.port.fork(SIGNAL(), FRESH_STATE))
  assert.ok(
    h.launched().slice(1, before).includes(second.containerName),
    'a ready standby is handed out: launched before the call',
  )
  // At least one standby per held fork: how many more depends on how close together the checkouts came.
  await until(() => h.launched().length >= 4, 'two held forks: two standbys at least')
  assert.equal(h.frozen(), 1, 'still one S_0')
  // The prewarm signal's abort disposes the idle refills before the run is disposed.
  await new Promise(resolve => setTimeout(resolve, 20))
  const held = [first.containerName, second.containerName]
  const idle = h.launched().filter(name => !held.includes(name))
  standby.abort()
  await until(() => idle.every(h.reaped), 'the idle standbys reaped')
  assert.ok(
    !h.reaped(first.containerName) && !h.reaped(second.containerName),
    'checked-out forks live on',
  )
  await h.router.disposeRun(labRunIds.of(RUN))
  for (const name of h.launched()) assert.ok(h.reaped(name), `${name} reaped`)
  assert.deepEqual([leftovers(h.dataDir), h.volumesLeft()], [[], []], 'nothing of S_0 is left')
  assert.deepEqual(
    readdirSync(h.proxyDir).filter(f => f.startsWith('fork-')),
    [],
  )
})

test('booted SQLite: each fork joins the run sensors once ready and leaves them before its own teardown (E5)', async t => {
  const h = await bootedHarness(t, 'sqlite')
  const fork = forkedOf(await h.port.fork(SIGNAL(), FRESH_STATE))
  assert.deepEqual(
    h.watches.map(w => w.container),
    [fork.containerName],
    'the handed-out fork app container is watched before the router returns it',
  )
  await fork.dispose()
  assert.equal(
    h.watches[0]?.reapedFirst,
    false,
    'watch_remove goes out before the container is removed',
  )
  assert.ok(h.reaped(fork.containerName))
})

test('booted SQLite: a caller abort leaves its boot in the stock; the first boot done serves the caller still waiting', async t => {
  const h = await bootedHarness(t, 'sqlite')
  h.gate.hold = true
  void h.port.prewarm(new AbortController().signal)
  await until(() => h.gate.parked === 1, 'the standby launch parked')
  const caller = new AbortController()
  const claimed = h.port.fork(caller.signal, FRESH_STATE)
  const cold = h.port.fork(SIGNAL(), FRESH_STATE)
  await until(() => h.gate.parked === 3, 'a boot for each caller beside the spare')
  const parked = h.launched()
  caller.abort(new Error('caller gave up'))
  await assert.rejects(claimed, /caller gave up/)
  h.gate.release.resolve()
  const coldFork = forkedOf(await cold)
  // The other boots became ready standbys: the next fork takes one without a launch of its own.
  await new Promise(resolve => setTimeout(resolve, 50))
  const next = forkedOf(await h.port.fork(SIGNAL(), FRESH_STATE))
  const served = new Set([coldFork.containerName, next.containerName])
  assert.deepEqual([parked.length, served.size], [3, 2])
  assert.ok(
    [...served].every(name => parked.includes(name)),
    'both callers got a boot parked before the abort',
  )
  await h.router.disposeRun(labRunIds.of(RUN))
  assert.deepEqual([leftovers(h.dataDir), h.volumesLeft()], [[], []])
})

test('booted SQLite: a template swap discards the stale standby; fork without prewarm launches no standby', async t => {
  const h = await bootedHarness(t, 'sqlite')
  const env = { DATABASE_URL: `file:${h.live.file}` }
  const plain = forkedOf(await h.port.fork(SIGNAL(), FRESH_STATE))
  await new Promise(resolve => setTimeout(resolve, 50))
  assert.deepEqual(h.launched(), [plain.containerName], 'no unsolicited standby without prewarm')
  await h.port.prewarm(new AbortController().signal)
  const [, stale] = h.launched()
  assert.ok(stale)
  h.swap({ env: { ...env, FEATURE: 'b' } })
  const swapped = forkedOf(await h.port.fork(SIGNAL(), FRESH_STATE))
  assert.notEqual(swapped.containerName, stale, 'the stale standby is never handed out')
  const run = h.calls.find(a => a[0] === 'run' && nameOf(a) === swapped.containerName)
  assert.ok(run?.includes('FEATURE=b'), 'the fork launched on the swapped template')
  await until(() => h.reaped(stale), 'the stale standby reaped')
  await h.router.disposeRun(labRunIds.of(RUN))
  assert.deepEqual([leftovers(h.dataDir), h.volumesLeft()], [[], []])
})

test('booted SQLite: disposeRun mid standby launch leaks nothing and the same run id forks again', async t => {
  const h = await bootedHarness(t, 'sqlite')
  h.gate.hold = true
  const prewarmed = h.port.prewarm(new AbortController().signal)
  await until(() => h.gate.parked === 1, 'the standby launch parked')
  const disposed = h.router.disposeRun(labRunIds.of(RUN))
  assert.deepEqual(await h.port.fork(SIGNAL(), FRESH_STATE), {
    kind: 'unavailable',
    reason: 'run_disposed',
  })
  assert.deepEqual(
    await h.port.prewarm(new AbortController().signal), // returns at once while disposing
    { kind: 'unavailable', reason: 'run_disposed' },
  )
  await disposed
  assert.deepEqual(await prewarmed, { kind: 'unavailable', reason: 'run_disposed' })
  assert.equal(h.gate.parked, 1, 'nothing launched while disposing')
  for (const name of h.launched()) assert.ok(h.reaped(name), `${name} reaped`)
  assert.deepEqual([leftovers(h.dataDir), h.volumesLeft()], [[], []], 'nothing of S_0 is left')
  assert.deepEqual(
    readdirSync(h.proxyDir).filter(f => f.startsWith('fork-')),
    [],
  )
  // Resume: the run id starts over (a second discovery and `S_0`), never "already started".
  h.gate.hold = false
  const resumed = forkedOf(await h.port.fork(SIGNAL(), FRESH_STATE))
  assert.equal(h.discoveries(), 2)
  assert.equal(h.frozen(), 2)
  await h.router.disposeRun(labRunIds.of(RUN))
  assert.ok(h.reaped(resumed.containerName))
  assert.deepEqual([leftovers(h.dataDir), h.volumesLeft()], [[], []])
})

test('booted Postgres: prewarm and fork share one server freeze; the standby is a cloned_server fork', async t => {
  const h = await bootedHarness(t, 'postgres')
  assert.deepEqual(await h.port.prewarm(new AbortController().signal), { kind: 'ready' })
  assert.equal(h.pg.dumps.length, 1)
  const [standby] = h.launched()
  const fork = forkedOf(await h.port.fork(SIGNAL(), FRESH_STATE))
  assert.equal(fork.backend, 'cloned_server')
  assert.equal(fork.containerName, standby, 'the ready standby is handed out')
  await until(() => h.launched().length >= 2, 'the standby refill')
  assert.equal(h.pg.dumps.length, 1, 'the server is frozen once per run')
  assert.equal(h.discoveries(), 1)
  await h.router.disposeRun(labRunIds.of(RUN))
  for (const name of h.launched()) assert.ok(h.reaped(name), `${name} reaped`)
  assert.deepEqual(
    [...h.pg.removedVolumes].sort(),
    [...h.pg.volumes].sort(),
    'clones + S_0 removed',
  )
})

test('booted Postgres: an unavailable standby launch resolves prewarm unavailable, never ready, and never refills', async t => {
  const h = await bootedHarness(t, 'postgres')
  // The live launch names the run's sinkhole but the fork bridge has none: every fork is `fork_peers_unattested`.
  h.swap({
    resolver: {
      kind: 'lab_sinkhole',
      ip: '10.220.63.14',
    } as LabForkTemplate['runArgs']['resolver'],
  })
  const unattested = {
    kind: 'unavailable',
    reason: 'fork_peers_unattested',
    detail: 'the sinkhole of the run is not armed',
  } as const
  assert.deepEqual(await h.port.prewarm(new AbortController().signal), unattested)
  assert.deepEqual(h.launched(), [], 'no standby fork armed')
  // No refill spin loop: refill stays disabled, and only a re-armed prewarm asks the engine again.
  const settled = h.calls.length
  await new Promise(resolve => setTimeout(resolve, 50))
  assert.equal(h.calls.length, settled, 'no further engine call after the unavailable standby')
  assert.deepEqual(await h.port.prewarm(new AbortController().signal), unattested)
  assert.deepEqual(h.launched(), [], 'still no standby fork')
  assert.deepEqual(
    h.pg.dumps,
    [],
    'refused before the live server was dumped, however often it is asked',
  )
  await h.router.disposeRun(labRunIds.of(RUN))
  assert.deepEqual([...h.pg.removedVolumes].sort(), [...h.pg.volumes].sort(), 'S_0 removed')
})

test('booted SQLite: a launch refused after S_0 was attested forkable keeps what the host saw', async t => {
  const h = await bootedHarness(t, 'sqlite')
  await forkedOf(await h.port.fork(SIGNAL(), FRESH_STATE)).dispose()
  h.swap({
    resolver: {
      kind: 'lab_sinkhole',
      ip: '10.220.63.14',
    } as LabForkTemplate['runArgs']['resolver'],
  })
  assert.deepEqual(await h.port.fork(SIGNAL(), FRESH_STATE), {
    kind: 'unavailable',
    reason: 'fork_peers_unattested',
    detail: 'the sinkhole of the run is not armed',
  })
})

test('freeze: teardown racing an in-flight S_0 copy waits for it, resumes the app, then removes the copy', async t => {
  const freezing = deferred()
  const order: string[] = []
  const h = await bootedHarness(t, 'sqlite', {
    onCopy: async ended => {
      freezing.resolve()
      // An engine told to remove a helper still lets it finish writing before it exits.
      await ended
      await new Promise(resolve => setTimeout(resolve, 20))
      order.push('copy-exited')
      throw new Error('the helper was removed')
    },
    onEnd: argv => order.push(argv[0] === 'unpause' ? 'resumed' : 'S_0 removed'),
  })
  const prewarmed = h.port.prewarm(new AbortController().signal)
  prewarmed.catch(() => undefined)
  await freezing.promise
  await h.router.disposeRun(labRunIds.of(RUN))
  await assert.rejects(prewarmed)
  assert.deepEqual(order, ['copy-exited', 'resumed', 'S_0 removed'])
  assert.deepEqual([leftovers(h.dataDir), h.volumesLeft()], [[], []], 'nothing outlives teardown')
})

test('freeze: an S_0 volume the engine would not remove is removed by the next teardown', async t => {
  let failures = 0
  const h = await bootedHarness(t, 'sqlite', {
    onEnd: argv => {
      if (argv[0] === 'volume' && failures-- > 0) throw new Error('engine: volume rm failed')
    },
  })
  await forkedOf(await h.port.fork(SIGNAL(), FRESH_STATE)).dispose()
  assert.equal(h.volumesLeft().length, 1, 'S_0 alone is left')
  failures = 1
  await assert.rejects(h.router.disposeRun(labRunIds.of(RUN)), /volume rm failed/)
  assert.equal(h.volumesLeft().length, 1)
  await h.router.disposeRun(labRunIds.of(RUN))
  assert.deepEqual([leftovers(h.dataDir), h.volumesLeft()], [[], []], 'teardown retried it')
})

// ---------------------------------------------------------------------------------------------------------------
// Attach mode: the same pool under `AttachLabForks`.

const ORIGIN = 'http://127.0.0.1:18080'

/**
 * The attach resolver, primary inspect, fork `run` on its own bridge and `rm`, plus REAL
 * copies of its SQLite volume; the live network holds only the primary (`network inspect`), so the fork's bridge carries no peer.
 */
function attachEngine(
  t: TestContext,
  dataDir: string,
  volumes: ReturnType<typeof hostVolumes>,
  forkHostPort: number,
  gate: { hold: boolean; parked: number },
) {
  const calls: string[][] = []
  const forkNetworks = new Map<string, string>()
  const run = async (args: readonly string[], signal?: AbortSignal): Promise<string> => {
    const [verb] = args
    calls.push([...args])
    const answered = volumes.answer(args)
    if (answered !== undefined) return answered
    if (verb === 'ps') return `${PRIMARY.id}\n`
    if (verb === 'volume' && args[1] === 'inspect')
      return JSON.stringify({
        Name: args.at(-1),
        Driver: 'local',
        Mountpoint: dataDir,
        Options: null,
      })
    if (verb === 'network' && args[1] === 'inspect')
      return JSON.stringify({ [PRIMARY.id]: { Name: PRIMARY.name } })
    if (verb === 'network' && args[1] === 'create') return `${args.at(-1)}-id\n`
    if (verb === 'inspect' && args[4] === '{{json .NetworkSettings.Networks}}') {
      const network = forkNetworks.get(args.at(-1) ?? '') ?? ''
      return JSON.stringify({ [network]: { IPAddress: '10.89.0.10' } })
    }
    if (verb === 'inspect' && args[4]?.startsWith('[{{json .ID}}')) {
      const ports = { '3000/tcp': [{ HostIp: '127.0.0.1', HostPort: '18080' }] }
      return JSON.stringify([PRIMARY.id, ports, { 'com.docker.compose.project': 'app-a' }])
    }
    if (verb === 'inspect' && args[4] === '{{json .}}')
      return JSON.stringify({
        Id: PRIMARY.id,
        Name: '/app-a-web-1',
        State: { Status: 'running', Running: true },
        Image: `sha256:${'c'.repeat(64)}`,
        Config: {
          Env: [`DATABASE_URL=file:${dataDir}/app.db`],
          Cmd: ['node', 'server.js'],
          User: '1000:1000',
        },
        // Sizes the two standbys: an unlimited primary is charged the 4 GiB ceiling each, too much for a 16 GiB host.
        HostConfig: { Memory: 512 * 1024 ** 2 },
        Mounts: [{ Type: 'volume', Name: 'app-a_data', Destination: dataDir, RW: true }],
        NetworkSettings: {
          Ports: { '3000/tcp': [{ HostIp: '127.0.0.1', HostPort: '18080' }] },
          Networks: { 'app-a_default': {} },
        },
      })
    if (verb === 'run' && args[1] === '--detach')
      forkNetworks.set(nameOf(args), args[args.indexOf('--network') + 1] ?? '')
    if (isForkRun(args) && gate.hold) {
      gate.parked++
      await rejectOnAbort(signal)
    }
    if (verb === 'run') return `${'d'.repeat(64)}\n`
    return ''
  }
  const { docker } = withForkIngress(fromTest(t), run as DockerRunner, loopbackApp(forkHostPort))
  const exec: DbPlantExecutor = {
    run: (args, signal) => docker([...args], signal),
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
  return { calls, docker, exec }
}

test('attach SQLite: prewarm + fork share one start; disposeRun mid standby launch leaks nothing; resume forks', async t => {
  const dataDir = scratch(t, 'kpw-attach-')
  const stateDir = scratch(t, 'kpw-attach-state-')
  const live = seedLive(dataDir)
  const health = await listenDisposable(t, (_req, res) => res.end('ok'))
  const gate = { hold: false, parked: 0 }
  const volumes = hostVolumes(t, stateDir, { 'app-a_data': dataDir })
  const engine = attachEngine(t, dataDir, volumes, health.port, gate)
  const supervisor = new ContainerSupervisor({
    docker: engine.docker,
    stateDir,
    ownerPid: process.pid,
  })
  const router = hostAttachForks({
    watchForkSensors: unwatchedForks,
    s0: new S0Ledger(),
    docker: engine.docker,
    exec: engine.exec,
    discover: async () => ({ kind: 'discovered', conns: [live] }),
    supervisor,
    healthTimeoutMs: 3_000,
    fsSentinelFor: () => undefined,
    relayImage: { kind: 'lab_proxy_default' },
    env: {},
  })
  t.after(() => router.disposeAll())
  const port = router.portFor('run-attach', ORIGIN)
  /** Origin resolutions: one per run start (each admission inspects the resolved primary again). */
  const inspects = (): number =>
    engine.calls.filter(a => a[0] === 'inspect' && a[4]?.startsWith('[{{json .ID}}')).length
  const launched = (): string[] =>
    engine.calls
      .filter(
        a => a[0] === 'run' && a[1] === '--detach' && !nameOf(a).startsWith('kovo-lab-sqlread-'),
      )
      .map(nameOf)

  const prewarmed = port.prewarm(new AbortController().signal)
  const first = forkedOf(await port.fork(SIGNAL(), FRESH_STATE))
  await prewarmed
  assert.equal(inspects(), 1, 'one primary inspect for prewarm + fork')
  assert.equal(launched()[0], first.containerName, 'the fork claimed the warming standby')
  await assert.rejects(
    router.portFor('run-attach', 'http://127.0.0.1:18081').fork(SIGNAL(), FRESH_STATE),
    /already attached to another origin/,
  )
  await until(() => launched().length >= 2, 'the standby refill')

  // Dispose mid launch: hold the next refills, take a ready standby, then dispose while they are parked.
  await new Promise(resolve => setTimeout(resolve, 50))
  gate.hold = true
  const ready = launched().slice(1)
  const second = forkedOf(await port.fork(SIGNAL(), FRESH_STATE))
  assert.ok(ready.includes(second.containerName))
  await until(() => gate.parked >= 1, 'a refill parked')
  await router.disposeRun('run-attach')
  for (const name of launched())
    assert.ok(
      engine.calls.some(a => a.includes(name) && a.includes('rm')),
      `${name} reaped`,
    )
  assert.deepEqual([leftovers(dataDir), volumes.left()], [[], []], 'nothing of S_0 is left')

  gate.hold = false
  const resumed = forkedOf(await port.fork(SIGNAL(), FRESH_STATE))
  assert.equal(inspects(), 2, 'the resumed run starts over')
  await router.disposeRun('run-attach')
  assert.ok(engine.calls.some(a => a.includes(resumed.containerName) && a.includes('rm')))
  assert.deepEqual([leftovers(dataDir), volumes.left()], [[], []])
})
