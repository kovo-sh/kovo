/**
 * The frozen `S_0` forkability of a run's target (`lab-s0-forkability.ts`, `lab-fork-pool.ts`): the real survey,
 * run state and routers over a real `docker` child process (`helpers/sealed-egress-docker-shim.ts`), which refuses
 * every `run` / `create`, so an attestation that started a trial container could not pass.
 *
 *   - An engine fault, a moving stack or a one-off container settles nothing, before and after `S_0`.
 *   - Only running services of the primary's own compose project prove a target `permanently_unforkable`, asked twice.
 *   - The value is deep-frozen, one per run whichever router attests it, and outlives `disposeRun` and `disposeAll`.
 */
import assert from 'node:assert/strict'
import { AsyncLocalStorage } from 'node:async_hooks'
import { createHash, randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { Server } from 'node:net'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { after, describe } from 'node:test'
import type { TestContext } from 'node:test'
import { startRunForkPrewarm } from '../src/server/orchestration/run-fork-prewarm.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { LabRunner } from '../src/server/lab-runner.ts'
import { LabForkMountCache } from '../src/server/runtime/lab/lab-fork-mount-cache.ts'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import {
  dsnAliasAnchors,
  inspectContainerMeta,
  readDsn,
} from '../src/server/runtime/lab/lab-db-anchor.ts'
import { discoverSqliteFiles, parseRamMounts } from '../src/server/runtime/lab/lab-db-discovery.ts'
import { AttachLabForks } from '../src/server/runtime/lab/lab-fork-adapter-attach.ts'
import type { AttachMount } from '../src/server/runtime/lab/lab-attach-fork-launch.ts'
import {
  admitIsolatedFork,
  findForkIsolation,
  primaryMountsOfArgs,
} from '../src/server/runtime/lab/lab-fork-pg-route.ts'
import { bootedLabForks } from '../src/server/runtime/lab/lab-fork-adapter-booted.ts'
import type {
  LabForkPort,
  LaunchedForkUniverse,
} from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { LabForkPool } from '../src/server/runtime/lab/lab-fork-pool.ts'
import type {
  ForkTemplateKey,
  StartedUniverse,
} from '../src/server/runtime/lab/lab-fork-pool-types.ts'
import type { LabForkLiveDbDiscovery } from '../src/server/runtime/lab/lab-fork-universe-discovery.ts'
import type { LabServiceLaunch } from '../src/server/runtime/lab/lab-launch-profile.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import type { LabFsSentinelMount } from '../src/server/runtime/lab/lab-runner-types.ts'
import { mintLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import type { S0Reading } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { createLabUniversePort } from '../src/server/runtime/lab/lab-universe-pool.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { bootedLabEngine } from './helpers/booted-lab-engine.ts'
import type { BootedLabEngine } from './helpers/booted-lab-engine.ts'
import type { ShimContainer, ShimTopology } from './helpers/sealed-egress-docker-shim.ts'
import { composeTopology, dockerShim } from './helpers/sealed-egress-lab.ts'
import type { DockerShim } from './helpers/sealed-egress-lab.ts'
import { withEnv } from './helpers/with-env.ts'
import {
  canonicalOrigin,
  S0Ledger,
  unsettled,
} from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { testStandbyDepth, boundForkUniverse, pooledLaunch } from './helpers/fork-db-ports.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'

// One opt-in for the whole file: its tests run concurrently.
const optIn = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
after(() => optIn[Symbol.dispose]())

const RUN = 'run-s0'
const ORIGIN = 'http://127.0.0.1:3000'
const UPLOADS = { kind: 'volume', name: 'app-a_uploads', target: '/app/uploads' } as const
const INFO_FAULT = {
  kind: 'exit',
  argvHas: ['info'],
  code: 1,
  stderr: 'Cannot connect to the Docker daemon',
} as const
const PS_FAULT = { ...INFO_FAULT, argvHas: ['ps', '--all'] } as const

/** `app-a` cut down to `services`; the ones in `uploads` also mount its uploads volume. */
function stack(services: readonly string[], uploads: readonly string[] = []): ShimTopology {
  const full = composeTopology({ project: 'app-a', hostPort: 3000, oneOff: 'present' })
  const containers = full.containers
    .filter(c => services.includes(c.service))
    .map(c => (uploads.includes(c.service) ? { ...c, mounts: [...c.mounts, UPLOADS] } : c))
  assert.equal(containers.length, services.length)
  return { ...full, containers }
}

const serviceOf = (topology: ShimTopology, service: string): ShimContainer =>
  topology.containers.find(c => c.service === service) ?? assert.fail(service)

const dockerOf =
  (t: TestContext, shim: DockerShim): DockerRunner =>
  (argv, signal) =>
    shim.run(argv, signal ?? t.signal)

function supervisorOf(t: TestContext, shim: DockerShim): ContainerSupervisor {
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-s0-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  return new ContainerSupervisor({ docker: dockerOf(t, shim), stateDir, ownerPid: process.pid })
}

/** `beside`, plus `web` with its uploads volume. */
const webBeside = (...beside: readonly ShimContainer[]): ShimTopology => {
  const web = stack(['web'], ['web'])
  return { ...web, containers: [...web.containers, ...beside] }
}

/** A `docker run` container that Compose never labelled. */
const plain = (name: string, rest: Partial<ShimContainer> = {}): ShimContainer => ({
  ...serviceOf(stack(['worker']), 'worker'),
  id: createHash('sha256').update(name).digest('hex'),
  name,
  lifecycle: { kind: 'plain', labels: {} },
  ...rest,
})

interface Surveyed {
  /** Runs before each engine command of the survey. */
  readonly before?: (argv: readonly string[], shim: DockerShim) => void
  readonly s0?: S0Ledger
  /** What the universe's start runs on the engine. */
  readonly start?: (docker: DockerRunner) => Promise<unknown>
}

/** The real run state over the real isolation survey of `topology`'s `web`; no fork ever launches. */
function surveyed(t: TestContext, topology: ShimTopology, opts: Surveyed = {}) {
  const shim = dockerShim(t, topology)
  const run: DockerShim['run'] = (argv, signal) => {
    opts.before?.(argv, shim)
    return shim.run(argv, signal)
  }
  const web = serviceOf(topology, 'web')
  const primaryMounts: AttachMount[] = web.mounts.map(m => ({ ...m, readOnly: false }))
  const mountCache = new LabForkMountCache()
  const admission = (signal: AbortSignal) => ({
    runId: RUN,
    networkName: topology.network,
    otherNetworks: [],
    primary: { name: web.name, id: web.id },
    primaryMounts,
    replacedMounts: [],
    servers: [],
    externalBridgePeerIds: new Set<string>(),
    mountCache,
    signal,
  })
  const io = {
    docker: dockerOf(t, shim),
    exec: { run: shim.run, readSession: HERMETIC_READS },
    supervisor: supervisorOf(t, shim),
  }
  const template = { present: true, origin: ORIGIN }
  const drops: string[] = []
  const state = new LabForkPool<StartedUniverse, ForkTemplateKey, LaunchedForkUniverse>({
    s0: opts.s0 ?? new S0Ledger(),
    label: 'lab fork',
    now: () => performance.now(),
    start: async (_runId, _signal, meter) => {
      await opts.start?.(meter.docker(async () => ''))
      return { kind: 'ready' }
    },
    exec: { run },
    survey: (_runId, _started, exec, signal) => findForkIsolation({ exec }, admission(signal)),
    originOf: () => template.origin,
    primaryIdOf: () => undefined,
    keyOf: () => (template.present ? { id: 'template' } : undefined),
    standbyDepth: testStandbyDepth(),
    launch: async (_runId, _started, _key, signal) => {
      const admitted = await admitIsolatedFork(io, admission(signal))
      return admitted.kind === 'admitted'
        ? { kind: 'unavailable', reason: 'fork_volume_clone_failed' }
        : assert.fail(`the launch was refused: ${admitted.reason}`)
    },
    dropStarted: async (_runId, started) => void drops.push(started?.kind ?? 'unstarted'),
  })
  t.after(() => state.disposeAll())
  const port: LabForkPort = {
    forkability: signal => state.forkability(RUN, signal),
    fork: signal => state.fork(RUN, signal),
    prewarm: signal => state.prewarm(RUN, signal),
  }
  return {
    shim,
    state,
    template,
    drops,
    port,
    admit: () => admitIsolatedFork(io, admission(t.signal)),
  }
}

const faultOf = (reading: S0Reading): string =>
  reading.kind === 'unsettled' ? reading.fault : assert.fail(JSON.stringify(reading.value))

function valueOf(reading: S0Reading) {
  assert.ok(reading.kind === 'attested', JSON.stringify(reading))
  assert.equal(reading.trialContainerSpawns, 0)
  return reading.value
}

/** The standing reason and the container ids of the topology that proves it. */
function standingOf(reading: S0Reading) {
  const value = valueOf(reading)
  assert.ok(value.kind === 'permanently_unforkable', JSON.stringify(value))
  const { standingReason: reason, topology } = value
  return { reason, topology }
}

const attested = (c: ShimContainer) => ({
  containerId: c.id,
  composeProject: c.project,
  composeService: c.service,
  composeOneOff: false,
})
const spawned = (shim: DockerShim) =>
  shim.calls().filter(argv => argv.includes('run') || argv.includes('create'))

const quiet = (t: TestContext): void => void t.mock.method(console, 'warn', () => undefined)

describe('S_0 forkability of a compose stack', { concurrency: true }, () => {
  test('R1: a failed docker info settles nothing at S_0, and never unfreezes a forkable target', async t => {
    quiet(t)
    const h = surveyed(t, stack(['web'], ['web']))
    h.shim.setFault(INFO_FAULT)
    assert.equal(faultOf(await h.port.forkability(t.signal)), 'fork_engine_locality_unattested')
    assert.deepEqual(await h.port.fork(t.signal), {
      kind: 'unavailable',
      reason: 'fork_engine_locality_unattested',
    })
    h.shim.setFault({ kind: 'none' })
    const first = await h.port.forkability(t.signal)
    assert.equal(valueOf(first).kind, 'forkable', 'the next caller asks again')

    // The locality settled for good; the containers are listed on every admission.
    h.shim.setFault(PS_FAULT)
    assert.equal((await h.admit()).kind, 'unavailable', 'a checkout is still re-admitted')
    assert.equal(await h.port.forkability(t.signal), first)
    assert.deepEqual(spawned(h.shim), [])
  })

  test('an uninspectable container and a replaced primary are faults of the moment', async t => {
    quiet(t)
    const topology = stack(['web', 'worker'], ['web'])
    const [web, worker] = [serviceOf(topology, 'web'), serviceOf(topology, 'worker')]
    const h = surveyed(t, topology)
    for (const { id } of [worker, web]) {
      h.shim.setFault({ kind: 'exit', argvHas: ['inspect', id], code: 1, stderr: 'i/o timeout' })
      assert.equal(faultOf(await h.port.forkability(t.signal)), 'fork_mounts_unattested')
    }
    h.shim.setFault({ kind: 'none' })
    const recreated = { ...web, id: 'f'.repeat(64) }
    h.shim.setTopology({ ...topology, containers: [recreated] })
    // The old primary's id is gone; its replacement shares the volume, which proves nothing about the target.
    assert.equal(faultOf(await h.port.forkability(t.signal)), 'fork_primary_drifted')
    const renamed = { ...web, name: `old_${web.name}`, state: 'created' as const }
    h.shim.setTopology({ ...topology, containers: [renamed, recreated] })
    assert.equal(faultOf(await h.port.forkability(t.signal)), 'fork_primary_drifted')
    const moved = { ...web, mounts: [{ ...UPLOADS, target: '/srv/uploads' }] }
    h.shim.setTopology({ ...topology, containers: [moved] })
    assert.equal(faultOf(await h.port.forkability(t.signal)), 'fork_primary_drifted')
  })

  test('a start whose primary was replaced is dropped, and the next caller starts afresh', async t => {
    quiet(t)
    const topology = stack(['web'], ['web'])
    const starts = { count: 0 }
    const h = surveyed(t, topology, { start: async () => void (starts.count += 1) })
    const recreated = { ...serviceOf(topology, 'web'), id: 'f'.repeat(64) }
    h.shim.setTopology({ ...topology, containers: [recreated] })
    assert.equal(faultOf(await h.port.forkability(t.signal)), 'fork_primary_drifted')
    assert.deepEqual([starts.count, h.drops], [1, ['ready']])
    h.shim.setFault(PS_FAULT) // any other fault keeps the started universe
    h.shim.setTopology(topology)
    assert.equal(faultOf(await h.port.forkability(t.signal)), 'fork_mounts_unattested')
    h.shim.setFault({ kind: 'none' })
    assert.equal(valueOf(await h.port.forkability(t.signal)).kind, 'forkable')
    assert.deepEqual([starts.count, h.drops], [2, ['ready']])
  })

  test('an unsettled or failed start drops its universe, so a retry never meets it', async t => {
    const universe = createLabUniversePort({ standby: 1 })
    const db: DbConnection = {
      ...{ engine: 'postgres', container: 'db', user: 'app', database: 'app' },
      auth: { kind: 'container_local' },
    }
    const outcomes = ['unsettled', 'failed', 'ready'] as const
    let starts = 0
    const exec = { run: () => assert.fail('no engine command'), readSession: HERMETIC_READS }
    const state = new LabForkPool<StartedUniverse, ForkTemplateKey, LaunchedForkUniverse>({
      ...{ s0: new S0Ledger(), originOf: () => ORIGIN, label: 'lab fork', now: () => 0, exec },
      primaryIdOf: () => undefined,
      start: async (runId, signal) => {
        await universe.start(runId, [db], exec, signal) // throws when the last one is still there
        const outcome = outcomes[starts++]
        if (outcome === 'failed') throw new Error('engine gone')
        return outcome === 'ready' ? { kind: 'ready' } : unsettled('pool_exhausted', 'not now')
      },
      survey: async () => ({ kind: 'forkable' }),
      keyOf: () => undefined,
      standbyDepth: testStandbyDepth(),
      launch: () => assert.fail('no fork launches'),
      dropStarted: runId => universe.disposeRun(runId),
    })
    t.after(() => state.disposeAll())
    assert.equal(faultOf(await state.forkability(RUN, t.signal)), 'pool_exhausted')
    await assert.rejects(state.fork(RUN, t.signal), /engine gone/)
    assert.equal(valueOf(await state.forkability(RUN, t.signal)).kind, 'forkable')
  })

  test('a frozen value answers for the origin it was attested of, never for another one', async t => {
    quiet(t)
    const h = surveyed(t, stack(['web', 'worker']))
    const first = await h.port.forkability(t.signal)
    assert.equal(standingOf(first).reason, 'fork_peers_unreachable')
    assert.deepEqual(h.drops, ['ready'], 'nothing forks an unforkable target: its universe goes')
    h.shim.setTopology(stack(['web']))
    h.template.origin = 'http://127.0.0.1:3001'
    assert.equal(valueOf(await h.port.forkability(t.signal)).kind, 'forkable', 'attested afresh')
    h.template.origin = 'http://127.0.0.1:3002'
    assert.equal(faultOf(await h.port.forkability(t.signal)), 'template_retargeting')
    assert.deepEqual(h.drops, ['ready', 'ready'], 'the idle universe of the old target is dropped')
    assert.equal(valueOf(await h.port.forkability(t.signal)).kind, 'forkable', 'attested afresh')
    h.template.origin = `${ORIGIN}/`
    assert.equal(await h.port.forkability(t.signal), first)
  })

  test('an origin spelled another way is the same target', async t => {
    const starts = { count: 0 }
    const h = surveyed(t, stack(['web']), {
      start: async () => {
        if (++starts.count === 1) h.template.origin = `${ORIGIN}/`
      },
    })
    const first = await h.port.forkability(t.signal)
    assert.equal(valueOf(first).kind, 'forkable')
    h.template.origin = 'HTTP://127.0.0.1:3000'
    assert.equal(await h.port.forkability(t.signal), first)
    assert.deepEqual([starts.count, h.drops], [1, []])
  })

  test('a retargeted run drops its universe only once nothing uses it', async t => {
    const template: { origin: string | undefined } = { origin: ORIGIN }
    const log: string[] = []
    const cold = Promise.withResolvers<void>()
    const dropping = Promise.withResolvers<void>()
    let forks = 0
    const state = new LabForkPool<StartedUniverse, ForkTemplateKey, LaunchedForkUniverse>({
      ...{ s0: new S0Ledger(), label: 'lab fork', now: () => 0 },
      exec: { run: () => assert.fail('no engine command') },
      originOf: () => template.origin,
      primaryIdOf: () => undefined,
      start: async () => {
        log.push('start')
        return { kind: 'ready' }
      },
      survey: async () => ({ kind: 'forkable' }),
      keyOf: () => ({ id: template.origin ?? '' }),
      standbyDepth: testStandbyDepth(),
      launch: async () => {
        const forkId = `fork-${++forks}`
        if (forks === 1) await cold.promise
        const dispose = async () => void log.push(`dispose ${forkId}`)
        return pooledLaunch(
          {
            ...{ forkId, origin: 'http://127.0.0.1:4000', containerName: forkId },
            ...{ backend: 'cloned_server', connections: [] as never },
            fsSentinel: { kind: 'not_mounted' },
          },
          dispose,
        )
      },
      dropStarted: async () => {
        log.push('drop')
        await dropping.promise
      },
    })
    t.after(() => state.disposeAll())
    const refused = { kind: 'unavailable', reason: 'template_retargeting' }
    const first = await state.forkability(RUN, t.signal)
    const launching = state.fork(RUN, t.signal)
    await new Promise(resolve => setImmediate(resolve))
    assert.equal(forks, 1, 'the cold launch is in flight')

    template.origin = 'http://127.0.0.1:3001'
    assert.deepEqual(await state.fork(RUN, t.signal), refused)
    assert.deepEqual(log, ['start'], 'a launch still uses the universe')
    template.origin = ORIGIN
    cold.resolve()
    const forked = await launching
    assert.ok(forked.kind === 'forked')
    assert.deepEqual(await state.prewarm(RUN, t.signal), { kind: 'ready' })

    template.origin = undefined
    assert.equal(faultOf(await state.forkability(RUN, t.signal)), 'template_retargeting')
    assert.deepEqual(log, ['start'], 'a target that is only away keeps its standby and universe')
    template.origin = 'http://127.0.0.1:3001'
    assert.deepEqual(await state.fork(RUN, t.signal), refused)
    assert.deepEqual(log, ['start', 'dispose fork-2'], 'its standby is released, its fork is not')
    await forked.fork.dispose()

    const retiring = state.fork(RUN, t.signal)
    await new Promise(resolve => setImmediate(resolve))
    assert.equal(log.at(-1), 'drop')
    template.origin = ORIGIN
    assert.equal(await state.forkability(RUN, t.signal), first, 'the frozen reading still answers')
    assert.deepEqual(await state.fork(RUN, t.signal), refused, 'no fork joins a dropped universe')
    dropping.resolve()
    assert.deepEqual(await retiring, refused)
    template.origin = 'http://127.0.0.1:3001'
    assert.equal(valueOf(await state.forkability(RUN, t.signal)).kind, 'forkable')
    assert.equal(log.filter(entry => entry === 'start').length, 2)
  })

  test('a target that moved while its universe started is never attested, and the next caller starts afresh', async t => {
    const s0 = new S0Ledger()
    const moved = 'http://127.0.0.1:3001'
    let starts = 0
    const h = surveyed(t, stack(['web']), {
      s0,
      start: async () => {
        if (++starts === 1) h.template.origin = moved
      },
    })
    assert.equal(faultOf(await h.port.forkability(t.signal)), 'template_retargeting')
    assert.equal(s0.get({ runId: RUN, origin: moved }), undefined)
    assert.deepEqual([starts, h.drops], [1, ['ready']])
    assert.equal(valueOf(await h.port.forkability(t.signal)).kind, 'forkable')
    assert.equal(starts, 2)
  })

  test('G6: a compose run container that is the only sharer or peer never freezes the target', async t => {
    quiet(t)
    const alone = stack(['web'])
    const beside = surveyed(t, stack(['web', 'migrate']))
    assert.equal(faultOf(await beside.port.forkability(t.signal)), 'fork_peers_unattested')
    beside.shim.setTopology(alone)
    assert.equal(valueOf(await beside.port.forkability(t.signal)).kind, 'forkable', 'it left')

    const sharing = surveyed(t, stack(['web', 'migrate'], ['web', 'migrate']))
    assert.equal(faultOf(await sharing.port.forkability(t.signal)), 'fork_mounts_unattested')
  })

  test('a standing sibling freezes the target unforkable, proven by standing containers only', async t => {
    quiet(t)
    const topology = stack(['web', 'worker', 'migrate'])
    const h = surveyed(t, topology)
    const [web, worker] = [serviceOf(topology, 'web'), serviceOf(topology, 'worker')]
    const proof = {
      kind: 'primary_with_peers',
      primary: attested(web),
      peers: [attested(worker)],
    }
    const first = await h.port.forkability(t.signal)
    assert.deepEqual(standingOf(first), { reason: 'fork_peers_unreachable', topology: proof })

    // R3: a disposed and resumed run keeps the value and asks the engine nothing more.
    const asked = h.shim.calls().length
    await h.state.disposeRun(RUN)
    assert.equal(await h.port.forkability(t.signal), first)
    const refused = { kind: 'unavailable', reason: 'fork_peers_unreachable' }
    assert.deepEqual(await h.port.fork(t.signal), refused)
    assert.deepEqual(await h.port.prewarm(t.signal), refused)
    assert.equal(h.shim.calls().length, asked)

    const shared = stack(['web', 'worker'], ['web', 'worker'])
    const mounts = standingOf(await surveyed(t, shared).port.forkability(t.signal))
    assert.deepEqual(mounts, { reason: 'live_mount_shared', topology: proof })
  })

  test('no container but a running service of the same compose project proves the target unforkable', async t => {
    quiet(t)
    const other = composeTopology({ project: 'app-b', hostPort: 3001, oneOff: 'absent' })
    const outsider = serviceOf(other, 'worker')
    const tap = plain('kovo-lab-dbtap-0a', {
      lifecycle: {
        kind: 'plain',
        labels: { 'dev.kovo.lab': '1', 'dev.kovo.run': RUN, 'dev.kovo.role': 'db-tap' },
      },
    })
    for (const peer of [plain('pooler'), outsider, tap]) {
      const h = surveyed(t, webBeside(peer))
      assert.equal(faultOf(await h.port.forkability(t.signal)), 'fork_peers_unattested', peer.name)
    }
    const backup = { ...serviceOf(stack(['worker']), 'worker'), state: 'exited' as const }
    for (const sharer of [plain('sidecar'), outsider, tap, backup]) {
      const h = surveyed(t, webBeside({ ...sharer, mounts: [UPLOADS] }))
      const label = `${sharer.name} (${sharer.state})`
      assert.equal(faultOf(await h.port.forkability(t.signal)), 'fork_mounts_unattested', label)
    }
  })

  test('a cited peer that vanished, stopped or was re-labelled by the second look proves nothing', async t => {
    quiet(t)
    const worker = serviceOf(stack(['worker']), 'worker')
    const relabelled = { ...worker, project: 'app-b' }
    const stopped = { ...worker, state: 'exited' as const }
    for (const next of [[], [relabelled], [stopped]]) {
      let looks = 0
      const h = surveyed(t, webBeside(worker), {
        before: (argv, shim) => {
          if (argv[0] === 'inspect' && argv.at(-1) === worker.id && argv.includes('--format'))
            looks += 1
          if (looks === 2) shim.setTopology(webBeside(...next))
        },
      })
      assert.equal(faultOf(await h.port.forkability(t.signal)), 'fork_peers_unattested')
      assert.equal(looks, 2)
    }
  })

  test('a remote engine cites the container whose bind it cannot place, or the primary for its own', async t => {
    quiet(t)
    const bind = { kind: 'bind', source: '/srv/data', target: '/data' } as const
    const worker = { ...serviceOf(stack(['worker']), 'worker'), mounts: [bind] }
    const topology = webBeside(worker)
    const web = attested(serviceOf(topology, 'web'))
    const h = surveyed(t, topology)
    h.shim.setEngineHost('some-other-host')
    assert.deepEqual(standingOf(await h.port.forkability(t.signal)), {
      reason: 'engine_unforkable',
      topology: { kind: 'primary_with_peers', primary: web, peers: [attested(worker)] },
    })
    const plainSharer = surveyed(t, webBeside(plain('sidecar', { mounts: [bind] })))
    plainSharer.shim.setEngineHost('some-other-host')
    assert.equal(faultOf(await plainSharer.port.forkability(t.signal)), 'fork_mounts_unattested')
    const alone = stack(['web'])
    const own = { ...serviceOf(alone, 'web'), mounts: [bind] }
    const primary = surveyed(t, { ...alone, containers: [own] })
    primary.shim.setEngineHost('some-other-host')
    assert.deepEqual(standingOf(await primary.port.forkability(t.signal)), {
      reason: 'engine_unforkable',
      topology: { kind: 'primary', primary: web },
    })
  })

  test("another project's sharer never hides the service of the primary's own project", async t => {
    quiet(t)
    const bind = { kind: 'bind', source: '/srv/data', target: '/data' } as const
    const other = composeTopology({ project: 'app-b', hostPort: 3001, oneOff: 'absent' })
    const outsider = { ...serviceOf(other, 'worker'), mounts: [UPLOADS] }
    const worker = { ...serviceOf(stack(['worker']), 'worker'), mounts: [bind] }
    const both = webBeside(outsider, worker)
    const [web, ...rest] = both.containers as [ShimContainer, ...ShimContainer[]]
    const topology = { ...both, containers: [{ ...web, mounts: [UPLOADS, bind] }, ...rest] }
    const proof = { kind: 'primary_with_peers', primary: attested(web), peers: [attested(worker)] }
    // The outsider shares by volume name, the worker by host path.
    assert.deepEqual(standingOf(await surveyed(t, topology).port.forkability(t.signal)), {
      ...{ reason: 'live_mount_shared', topology: proof },
    })
    // On a remote engine the worker's bind has no host path to compare at all.
    const remote = surveyed(t, both)
    remote.shim.setEngineHost('some-other-host')
    assert.deepEqual(standingOf(await remote.port.forkability(t.signal)), {
      ...{ reason: 'engine_unforkable', topology: proof },
    })
  })

  test('an unreadable booted mount argv is no mount, never a bind of the whole host', () => {
    for (const argv of [
      ['--mount', 'type=npipe,source=x,target=/x'],
      ['--mount', 'type=bind,source=relative,target=/x'],
      ['--mount'],
      ['-v', '/anonymous'],
      ['--mount=type=volume,source=v,target=/v'],
    ])
      assert.equal(primaryMountsOfArgs(argv).kind, 'unreadable', JSON.stringify(argv))
    const spec = 'type=volume,source=v,target=/v,readonly'
    assert.deepEqual(primaryMountsOfArgs(['--tmpfs', '/tmp:rw', '--mount', spec]), {
      kind: 'read',
      mounts: [{ kind: 'volume', name: 'v', target: '/v', readOnly: true }],
    })
  })

  test('the frozen value rejects a nested edit, and survives disposeAll', async t => {
    quiet(t)
    const h = surveyed(t, stack(['web', 'worker']))
    const first = await h.port.forkability(t.signal)
    const value = valueOf(first)
    assert.ok(value.kind === 'permanently_unforkable')
    assert.ok(value.topology.kind === 'primary_with_peers')
    const { peers, primary } = value.topology
    assert.throws(() => Object.assign(primary, { containerId: 'x' }), TypeError)
    assert.throws(() => (peers as unknown as unknown[]).push(primary), TypeError)
    assert.throws(() => Object.assign(first, { value: null }), TypeError)
    await h.state.disposeAll()
    assert.equal(await h.port.forkability(t.signal), first)
  })

  test('two pools over one ledger answer the first frozen value, even when both attest at once', async t => {
    const s0 = new S0Ledger()
    const [a, b] = [surveyed(t, stack(['web']), { s0 }), surveyed(t, stack(['web']), { s0 })]
    const [first, second] = await Promise.all([
      a.port.forkability(t.signal),
      b.port.forkability(t.signal),
    ])
    assert.equal(valueOf(first), valueOf(second))
  })

  test('the containers the universe start launched are counted', async t => {
    const h = surveyed(t, stack(['web']), {
      start: async docker => {
        await docker(['volume', 'create', 's0'], t.signal)
        await docker(['run', '--rm', 'postgres:16-alpine'], t.signal)
        await docker(['container', 'create', 'postgres:16-alpine'], t.signal)
      },
    })
    const reading = await h.port.forkability(t.signal)
    assert.equal(reading.kind === 'attested' && reading.trialContainerSpawns, 2)
  })

  test('R2 + R3: a patch swap after S_0 is template_retargeting; only the end of the run drops the value', async t => {
    const runId = `${RUN}-end`
    const h = surveyed(t, stack(['web']))
    const first = valueOf(await h.state.forkability(runId, t.signal))
    assert.equal(first.kind, 'forkable')
    h.template.present = false
    const retargeting = { kind: 'unavailable', reason: 'template_retargeting' }
    assert.deepEqual(await h.state.fork(runId, t.signal), retargeting)
    assert.deepEqual(await h.state.prewarm(runId, t.signal), retargeting)
    await h.state.disposeRun(runId)
    assert.equal(valueOf(await h.state.forkability(runId, t.signal)), first)

    await disposeRunScope(runId)
    const next = valueOf(await h.state.forkability(runId, t.signal))
    assert.ok(first.kind === 'forkable' && next.kind === 'forkable')
    assert.notEqual(next.s0Epoch, first.s0Epoch, 'a new run is attested afresh')
  })

  test('E1: the prewarm reports the one attestation with the containers it started', async t => {
    const h = surveyed(t, stack(['web']))
    const events: { readonly kind: string; readonly detail: unknown }[] = []
    await startRunForkPrewarm({
      runId: RUN,
      forkUniverse: boundForkUniverse(h.port),
      sourceKind: 'llm',
      runSignal: t.signal,
      now: () => 0,
      event: (kind, _message, detail) => void events.push({ kind, detail }),
    }).done
    const value = valueOf(await h.port.forkability(t.signal))
    assert.ok(value.kind === 'forkable')
    assert.deepEqual(
      events.filter(e => e.kind.startsWith('lab.fork.')),
      [
        {
          kind: 'lab.fork.s0_forkability_attested',
          detail: {
            runId: RUN,
            forkability: 'forkable',
            s0Epoch: value.s0Epoch,
            trial_container_spawns: 0,
          },
        },
      ],
    )
    assert.deepEqual(spawned(h.shim), [])
  })
})

/** A host-native server on a loopback port; `onConnect` runs for each connection it accepts. */
async function hostNative(t: TestContext, onConnect: () => void = () => undefined) {
  const server = createServer()
  server.on('connection', () => onConnect())
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const close = async () => {
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  }
  t.after(close)
  const { port } = server.address() as AddressInfo
  return { port, origin: `http://127.0.0.1:${port}`, close }
}

/** A universe pool no test here may reach. */
const NO_UNIVERSE = {
  start: () => assert.fail('no universe starts'),
  checkout: () => assert.fail('no fork is checked out'),
  disposeRun: async () => undefined,
}

describe('S_0 forkability through the coordinators', { concurrency: true }, () => {
  test('R2: a booted lab without a template is template_retargeting, and the next call looks again', async t => {
    const shim = dockerShim(t, stack(['web']))
    let asked = 0
    const router = bootedLabForks({
      watchForkSensors: async () => async () => undefined,
      s0: new S0Ledger(),
      docker: dockerOf(t, shim),
      exec: { run: shim.run, readSession: HERMETIC_READS },
      discover: () => assert.fail('no discovery without a template'),
      supervisor: supervisorOf(t, shim),
      universe: NO_UNIVERSE,
      templateFor: () => void (asked += 1),
      dbFronts: () => () => [],
      relayImage: { kind: 'lab_proxy_default' },
      forkResolverFor: () => ({ kind: 'engine_internal' }),
      fsSentinelFor: () => undefined,
    })
    t.after(() => router.disposeAll())
    const port = router.portFor(RUN)
    const refused = { kind: 'unavailable', reason: 'template_retargeting' }
    assert.equal(faultOf(await port.forkability(t.signal)), 'template_retargeting')
    assert.deepEqual(await port.fork(t.signal), refused)
    assert.deepEqual(await port.prewarm(t.signal), refused)
    assert.ok(asked >= 3, 'no call answered from an earlier one')
    assert.deepEqual(shim.calls(), [])
  })

  function attachPort(
    t: TestContext,
    topology: ShimTopology,
    origin = ORIGIN,
    /** What each discovery finds. */
    conns: readonly DbConnection[] | null = null,
  ) {
    const shim = dockerShim(t, topology)
    const router = new AttachLabForks({
      watchForkSensors: async () => async () => undefined,
      s0: new S0Ledger(),
      docker: dockerOf(t, shim),
      exec: { run: shim.run, readSession: HERMETIC_READS },
      discover: async () => {
        if (conns === null) return assert.fail('no discovery without a primary')
        return { kind: 'discovered', conns }
      },
      supervisor: supervisorOf(t, shim),
      universe: NO_UNIVERSE,
      healthTimeoutMs: 1_000,
      relayImage: { kind: 'lab_proxy_default' },
      fsSentinelFor: () => undefined,
      env: {},
    })
    t.after(() => router.disposeAll())
    return { shim, router, port: router.portFor(RUN, origin) }
  }

  test('a listener no container claims is never host-native on a connect alone', async t => {
    const server = await hostNative(t)
    const h = attachPort(t, stack(['web', 'worker']), server.origin)
    h.shim.setFault({ kind: 'exit', argvHas: ['ps'], code: 1, stderr: 'Cannot connect' })
    const faulted = await h.port.forkability(t.signal)
    assert.equal(faultOf(faulted), 'not_started')
    assert.match(faulted.kind === 'unsettled' ? faulted.detail : '', /Cannot connect/)
    await assert.rejects(h.port.fork(t.signal), /Cannot connect/)

    h.shim.setFault({ kind: 'none' })
    const reading = await h.port.forkability(t.signal)
    assert.equal(faultOf(reading), 'template_retargeting')
    assert.match(reading.kind === 'unsettled' ? reading.detail : '', /unidentified listener/)
    assert.deepEqual(await h.port.fork(t.signal), {
      kind: 'unavailable',
      reason: 'template_retargeting',
    })
  })

  test('a publisher on another loopback address is not behind the origin', async t => {
    const server = await hostNative(t)
    const topology = stack(['web'])
    const web = serviceOf(topology, 'web')
    const readAt = async (hostIps: readonly string[], origin: string) => {
      const ports = hostIps.map(hostIp => ({ container: 3000, host: server.port, hostIp }))
      const containers = [{ ...web, ports, env: [] }]
      const h = attachPort(t, { ...topology, containers }, origin, [])
      return h.port.forkability(t.signal)
    }
    const v6 = `http://[::1]:${server.port}`
    const localhost = `http://localhost:${server.port}`
    for (const hostIp of ['127.0.0.2', '::1', '::', '192.0.2.10']) {
      const reading = await readAt([hostIp], server.origin)
      assert.equal(faultOf(reading), 'template_retargeting', hostIp)
      assert.match(reading.kind === 'unsettled' ? reading.detail : '', /unidentified listener/)
    }
    // Bound in one family only, `localhost` may as well be a host process on the other one.
    for (const hostIp of ['127.0.0.1', '0.0.0.0', '::1', '::']) {
      const reading = await readAt([hostIp], localhost)
      assert.equal(faultOf(reading), 'template_retargeting', hostIp)
      assert.match(reading.kind === 'unsettled' ? reading.detail : '', /app-a-web-1 may hold/)
    }
    for (const [hostIps, origin] of [
      [[''], server.origin],
      [['127.0.0.1'], server.origin],
      [['0.0.0.0'], server.origin],
      [['::1'], v6],
      [['::'], v6],
      [[''], localhost],
      [['0.0.0.0', '::'], localhost],
      [['127.0.0.1', '::1'], localhost],
    ] as const)
      // The container resolved and its template was read: the next gate is the DB selection.
      assert.equal(
        faultOf(await readAt(hostIps, origin)),
        'db_discovery_incomplete',
        `${hostIps.join()} ${origin}`,
      )
  })

  test('two containers or two container ports that split localhost between them own nothing', async t => {
    const topology = stack(['web', 'worker'])
    const [web, worker] = [serviceOf(topology, 'web'), serviceOf(topology, 'worker')]
    const at = (container: number, hostIp: string) => ({ container, host: 3000, hostIp })
    for (const containers of [
      [{ ...web, ports: [at(3000, '127.0.0.1'), at(4000, '::1')] }],
      [
        { ...web, ports: [at(3000, '127.0.0.1')] },
        { ...worker, ports: [at(3000, '::1')] },
      ],
      // A narrower bind beside the owner takes the dials of its own address.
      [
        { ...web, ports: [at(3000, '')] },
        { ...worker, ports: [at(3000, '127.0.0.1')] },
      ],
    ]) {
      const h = attachPort(t, { ...topology, containers }, 'http://localhost:3000')
      assert.equal(faultOf(await h.port.forkability(t.signal)), 'template_retargeting')
    }
  })

  test('an empty listing freezes nothing while the port is free', async t => {
    const server = await hostNative(t)
    await server.close()
    const topology = stack(['web'])
    const h = attachPort(t, topology, server.origin)
    assert.equal(faultOf(await h.port.forkability(t.signal)), 'template_retargeting')
    const ports = [{ container: 3000, host: server.port }]
    const exited = { ...serviceOf(topology, 'web'), ports, state: 'exited' as const }
    h.shim.setTopology({ ...topology, containers: [exited] })
    assert.equal(faultOf(await h.port.forkability(t.signal)), 'template_retargeting')
  })

  test('a held port is never host-native beside a container configured to publish it, whatever its state', async t => {
    const seen = { onConnect: () => undefined as void }
    const server = await hostNative(t, () => seen.onConnect())
    const topology = stack(['web'])
    const ports = [{ container: 3000, host: server.port }]
    const web = { ...serviceOf(topology, 'web'), ports }
    const h = attachPort(t, topology, server.origin)
    const only = (c: ShimContainer) => h.shim.setTopology({ ...topology, containers: [c] })
    for (const state of ['created', 'restarting'] as const) {
      only({ ...web, state })
      assert.equal(faultOf(await h.port.forkability(t.signal)), 'template_retargeting', state)
    }
    // Nothing claims the port before the connect; a container does right after it.
    seen.onConnect = () => only(web)
    h.shim.setTopology({ ...topology, containers: [] })
    assert.equal(faultOf(await h.port.forkability(t.signal)), 'template_retargeting')
    seen.onConnect = () => undefined
    const elsewhere = [{ container: 3000, host: server.port, hostIp: '192.0.2.10' }]
    for (const c of [
      { ...web, state: 'exited' as const },
      { ...web, ports: elsewhere },
    ]) {
      const next = attachPort(t, { ...topology, containers: [c] }, server.origin)
      assert.equal(faultOf(await next.port.forkability(t.signal)), 'template_retargeting')
    }
    // On the host's own network a container listens without publishing anything.
    const onHost = { ...topology, network: 'host', containers: [{ ...web, ports: [] }] }
    const next = attachPort(t, onHost, server.origin)
    assert.equal(faultOf(await next.port.forkability(t.signal)), 'template_retargeting')
  })

  test('a connect that fails for any other reason than a refusal proves nothing about the port', async t => {
    const h = attachPort(t, { ...stack(['web']), containers: [] }, 'http://255.255.255.255:3000')
    const reading = await h.port.forkability(t.signal)
    assert.equal(faultOf(reading), 'not_started')
    assert.doesNotMatch(reading.kind === 'unsettled' ? reading.detail : '', /ECONNREFUSED/)
  })

  test('a container created or restarted to publish the origin, or a one-off holding it, is the stack moving', async t => {
    const topology = stack(['web', 'migrate'])
    const [web, migrate] = [serviceOf(topology, 'web'), serviceOf(topology, 'migrate')]
    const h = attachPort(t, topology)
    for (const state of ['created', 'restarting'] as const) {
      h.shim.setTopology({ ...topology, containers: [{ ...web, state }] })
      assert.equal(faultOf(await h.port.forkability(t.signal)), 'template_retargeting', state)
    }
    h.shim.setTopology({ ...topology, containers: [web, { ...migrate, ports: web.ports }] })
    assert.equal(faultOf(await h.port.forkability(t.signal)), 'template_retargeting')
  })

  test('containers of two compose projects behind one origin settle nothing, however steady', async t => {
    const a = stack(['web'])
    const b = composeTopology({ project: 'app-b', hostPort: 3000, oneOff: 'absent' })
    const [webA, webB] = [serviceOf(a, 'web'), serviceOf(b, 'web')]
    const oneOff = { ...webB, lifecycle: { kind: 'one_off', slug: 'ab' } } as const
    for (const other of [webB, oneOff]) {
      const h = attachPort(t, { ...a, containers: [webA, other] })
      const reading = await h.port.forkability(t.signal)
      assert.equal(faultOf(reading), 'template_retargeting')
      assert.match(reading.kind === 'unsettled' ? reading.detail : '', /app-a-web-1, .*may hold/)
    }
  })

  test('an attached stack no database is found in is never frozen, whatever its env and however steady', async t => {
    const full = stack(['web', 'cache'])
    const [web, cache] = [serviceOf(full, 'web'), serviceOf(full, 'cache')]
    const h = attachPort(t, full, ORIGIN, [])
    for (const containers of [
      [{ ...web, env: [] }],
      [{ ...web, env: ['PATH=/usr/bin:/bin'] }, cache],
      [{ ...web, env: ['REDIS_URL=redis://cache:6379'] }, cache],
      [{ ...web, env: ['NODE_ENV=production', 'DB_HOST=db'] }],
    ]) {
      h.shim.setTopology({ ...full, containers })
      const reading = await h.port.forkability(t.signal)
      assert.equal(faultOf(reading), 'db_discovery_incomplete')
      assert.equal(
        reading.kind === 'unsettled' && reading.detail,
        'attached stack has no attested forkable database',
      )
    }
    assert.deepEqual(await h.port.fork(t.signal), {
      kind: 'unavailable',
      reason: 'db_discovery_incomplete',
    })
  })

  /** A primary Kovo booted for `RUN`, as a realistic production image runs it. */
  const bootedContainer = (service: string, rest: Partial<ShimContainer> = {}): ShimContainer =>
    plain(`kovo-lab-${service}-0a`, {
      readonlyRootfs: true,
      env: ['NODE_ENV=production', 'PORT=3000'],
      cmd: ['node', 'server.js'],
      lifecycle: {
        kind: 'plain',
        labels: { 'dev.kovo.lab': '1', 'dev.kovo.run': RUN, 'dev.kovo.service': service },
      },
      ...rest,
    })
  const bootedTopology = (...containers: readonly ShimContainer[]): ShimTopology => ({
    ...stack(['web']),
    containers,
  })

  /** The launch record of each service of `RUN` in `topology`: read-only, and nothing writable mounted. */
  const servicesOf = ({ containers }: ShimTopology): LabServiceLaunch[] =>
    containers.flatMap(c => {
      const labels = c.lifecycle.kind === 'plain' ? c.lifecycle.labels : {}
      const service = labels['dev.kovo.run'] === RUN ? labels['dev.kovo.service'] : undefined
      if (service === undefined) return []
      const stateless = { readOnlyRootfs: true, writableMounts: [], sentinelWriteDirs: [] }
      return [{ service, containerId: c.id, ...stateless }]
    })

  /** The booted-lab router over `topology`, whose first container is the primary; `discover` answers each discovery. */
  function bootedPort(
    t: TestContext,
    topology: ShimTopology,
    discover: (nth: number, shim: DockerShim) => LabForkLiveDbDiscovery = () => NO_CONNS,
    launched: Partial<LabServiceLaunch> = {},
  ) {
    const shim = dockerShim(t, topology)
    const [{ name, id }] = topology.containers as [ShimContainer]
    let discoveries = 0
    const router = bootedLabForks({
      watchForkSensors: async () => async () => undefined,
      s0: new S0Ledger(),
      docker: dockerOf(t, shim),
      exec: { run: shim.run, readSession: HERMETIC_READS },
      discover: async () => discover(++discoveries, shim),
      supervisor: supervisorOf(t, shim),
      universe: NO_UNIVERSE,
      templateFor: () => ({
        runArgs: {
          ...{ containerName: name, networkName: topology.network, runId: RUN },
          ...{ serviceName: 'web', imageName: 'app-a:local', cmd: ['node', 'server.js'] },
          ...{ internalPort: 3000, mountArgs: [], env: {}, extraEnv: {}, user: '1000:1000' },
          ...{ memoryLimit: '512m', cpus: '1', pidsLimit: 256 },
          resolver: { kind: 'engine_internal', reason: 'sinkhole_not_bound' },
          networkIdentity: { kind: 'service_aliases' },
        },
        primaryContainer: { name, id },
        primaryData: { kind: 'none' },
        services: servicesOf(topology).map(s => (s.containerId === id ? { ...s, ...launched } : s)),
        ...{ proxyContainer: 'kovo-lab-proxy-0a', proxyDir: '/nonexistent' },
        ...{ liveOrigin: ORIGIN, internalPort: 3000 },
        ...{ healthPath: '/', healthTimeoutMs: 1_000 },
      }),
      dbFronts: () => () => [],
      relayImage: { kind: 'lab_proxy_default' },
      forkResolverFor: () => ({ kind: 'engine_internal' }),
      fsSentinelFor: () => undefined,
    })
    t.after(() => router.disposeAll())
    return { shim, port: router.portFor(RUN), discoveries: () => discoveries }
  }
  const NO_CONNS: LabForkLiveDbDiscovery = { kind: 'discovered', conns: [] }

  test('a stateless lab Kovo booted settles no_lab_db, whatever plain words its env and command hold', async t => {
    const web = bootedContainer('web')
    // Kovo's own proxy runs beside it, without a service label.
    const own = { 'dev.kovo.lab': '1', 'dev.kovo.run': RUN, 'dev.kovo.role': 'proxy' }
    const proxy = plain('kovo-lab-proxy-0a', { lifecycle: { kind: 'plain', labels: own } })
    // Neither another run's stopped container nor an unlabelled one is of this run.
    const labels = { 'dev.kovo.lab': '1', 'dev.kovo.run': 'run-other' }
    const others = [
      plain('kovo-lab-old', { state: 'exited', lifecycle: { kind: 'plain', labels } }),
      plain('stray', { state: 'exited' }),
    ]
    const h = bootedPort(t, bootedTopology(web, proxy, ...others))
    assert.deepEqual(standingOf(await h.port.forkability(t.signal)), {
      reason: 'no_lab_db',
      topology: { kind: 'primary', primary: { containerId: web.id, composeOneOff: false } },
    })
    assert.equal(h.discoveries(), 2, 'discovery is asked again between the two readings')
    assert.deepEqual(spawned(h.shim), [])
  })

  test('a booted container that is down, restarts or changes leaves "no database" unsettled', async t => {
    const web = bootedContainer('web')
    const step = bootedContainer('step', { state: 'exited' })
    const unsettledOver = async (
      topology: ShimTopology,
      discover?: Parameters<typeof bootedPort>[2],
    ): Promise<string> => {
      const reading = await bootedPort(t, topology, discover).port.forkability(t.signal)
      assert.equal(faultOf(reading), 'db_discovery_incomplete')
      return reading.kind === 'unsettled' ? reading.detail : ''
    }
    for (const state of ['created', 'exited', 'restarting'] as const) {
      const down = { ...step, state, exitCode: 1 }
      assert.match(await unsettledOver(bootedTopology(web, down)), /is not up/, state)
      assert.match(await unsettledOver(bootedTopology({ ...web, state }, step)), /is not up/, state)
    }
    // Settled at the first reading; another start, or another set of containers, by the second one.
    for (const [next, detail] of [
      [[web, { ...step, startedAt: '2026-01-01T00:00:09Z' }], /started or stopped during/],
      [[{ ...web, restartCount: 1 }, step], /started or stopped during/],
      [[web, { ...step, state: 'running' as const }], /step is a long-running sidecar/],
      [[web, { ...step, id: 'f'.repeat(64) }], /service step has no container of the run now/],
      [[web], /service step has no container of the run now/],
      [[web, step, bootedContainer('cache')], /cache-0a is no service the run launched/],
      [[step], /is no container of the run now/],
    ] as const) {
      const got = await unsettledOver(bootedTopology(web, step), (nth, shim) => {
        if (nth === 2) shim.setTopology(bootedTopology(...next))
        return NO_CONNS
      })
      assert.match(got, detail)
    }
  })

  test('a primary with a writable rootfs, or without a launch record, is never "no database"', async t => {
    const topology = bootedTopology(bootedContainer('web'))
    for (const [launched, detail] of [
      [{ readOnlyRootfs: false }, /^service web has a writable rootfs$/],
      [{ containerId: 'e'.repeat(64) }, /has no launch record$/],
    ] as const) {
      const { port } = bootedPort(t, topology, undefined, launched)
      const reading = await port.forkability(t.signal)
      assert.equal(faultOf(reading), 'db_discovery_incomplete')
      assert.match(reading.kind === 'unsettled' ? reading.detail : '', detail)
    }
  })

  test('a one-shot container that completed blocks nothing; one that failed does', async t => {
    const web = bootedContainer('web')
    const migrate = bootedContainer('migrate', { state: 'exited' })
    const settled = bootedPort(t, bootedTopology(web, migrate))
    assert.equal(standingOf(await settled.port.forkability(t.signal)).reason, 'no_lab_db')
    const failed = bootedPort(t, bootedTopology(web, { ...migrate, exitCode: 1 }))
    const reading = await failed.port.forkability(t.signal)
    assert.equal(faultOf(reading), 'db_discovery_incomplete')
    assert.match(
      reading.kind === 'unsettled' ? reading.detail : '',
      /migrate-0a of the run is not up/,
    )
  })

  /** A compose service of the booted lab; a `volumes` entry is `<name>:<target>[:ro]`. */
  interface ComposeService {
    readonly image?: string
    readonly environment?: Readonly<Record<string, string>>
    readonly volumes?: readonly string[]
    readonly user?: string
  }
  interface Booted {
    readonly services?: Readonly<Record<string, ComposeService>>
    readonly web?: ComposeService
    readonly migrateExit?: number
    readonly fsSentinelMount?: LabFsSentinelMount
    readonly healthTimeoutMs?: number
    /** Changes the engine once the lab is up. */
    readonly then?: (engine: BootedLabEngine) => void
  }

  /** A real `LabRunner` over the fake engine; `boot` starts a compose stack of `web`, a `migrate` step that exits, and `services`. */
  function labRunnerOf(t: TestContext) {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-s0-boot-'))
    const [repoDir, runId] = [join(dir, 'repo'), `run-s0-boot-${randomUUID()}`]
    mkdirSync(repoDir)
    writeFileSync(join(repoDir, 'server.js'), '')
    const engine = bootedLabEngine(t)
    const runner = new LabRunner({ docker: engine.docker, stateDir: join(dir, 'state') })
    t.after(async () => {
      await runner.stopAll()
      await disposeRunScope(runId)
      rmSync(dir, { recursive: true, force: true })
    })
    const app = { image: 'node:24-bookworm-slim', command: 'node /app/server.js' }
    const boot = async ({ services = {}, web, migrateExit = 0, ...rest }: Booted = {}) => {
      const all: Record<string, ComposeService> = {
        web: { ...app, ...web },
        migrate: app,
        ...services,
      }
      const names = Object.values(all).flatMap(s => (s.volumes ?? []).map(v => v.split(':')[0]))
      const volumes = Object.fromEntries(names.map(name => [name, {}]))
      const compose = { services: { ...all, web: { ...all.web, expose: ['8080'] } }, volumes }
      writeFileSync(join(repoDir, 'compose.yml'), JSON.stringify(compose))
      const { origin } = await runner.startLabTarget({
        ...{ runId, environment: 'local-lab', repoDir },
        ...(rest.fsSentinelMount ? { fsSentinelMount: rest.fsSentinelMount } : {}),
        labConfig: {
          ...{ enabled: true, healthPath: '/health', internalPort: 8080 },
          dockerComposeFile: 'compose.yml',
          ...(rest.healthTimeoutMs ? { healthTimeoutMs: rest.healthTimeoutMs } : {}),
        },
      })
      engine.containerOf('migrate').exitCode = migrateExit
      rest.then?.(engine)
      return origin
    }
    const read = () => runner.forkPortFor(runId, { kind: 'lab' }).forkability(t.signal)
    return { runner, runId, engine, boot, read }
  }

  async function bootedByRunner(t: TestContext, booted: Booted = {}): Promise<S0Reading> {
    const lab = labRunnerOf(t)
    await lab.boot(booted)
    return lab.read()
  }

  const incompleteOf = (reading: S0Reading): string => {
    assert.equal(faultOf(reading), 'db_discovery_incomplete')
    return reading.kind === 'unsettled' ? reading.detail : ''
  }
  const VALKEY = { image: 'valkey/valkey:8', volumes: ['vdata:/data'] }

  test('LabRunner: a strictly stateless lab settles no_lab_db, its completed one-shot step included', async t => {
    assert.equal(standingOf(await bootedByRunner(t)).reason, 'no_lab_db')
    const crashed = await bootedByRunner(t, { migrateExit: 1 })
    assert.match(incompleteOf(crashed), /is not up/)
    const web = { volumes: ['cfg:/etc-app:ro'] }
    assert.equal(standingOf(await bootedByRunner(t, { web })).reason, 'no_lab_db')
  })

  test("LabRunner: the host's own FS sentinel is no state of the app", async t => {
    const baseDir = mkdtempSync(join(tmpdir(), 'kovo-s0-sentinel-'))
    t.after(() => rmSync(baseDir, { recursive: true, force: true }))
    const fsSentinelMount = mintLabFsSentinel({ baseDir })
    const mounts = [{ Destination: fsSentinelMount.writeDir, RW: true }]
    const reading = await bootedByRunner(t, {
      fsSentinelMount,
      then: engine => void engine.containerOf('web').mounts.push(...mounts),
    })
    assert.equal(standingOf(reading).reason, 'no_lab_db')
  })

  test('LabRunner: a long-running or stateful service is never "no database", whatever its image is called', async t => {
    const environment = { REDIS_URL: 'redis://cache:6379' }
    const image = 'registry.example/app-b/thing:1'
    const oneShot = (engine: BootedLabEngine) => void (engine.containerOf('cache').exitCode = 0)
    const cases: readonly [Booted, RegExp][] = [
      [
        { web: { environment }, services: { cache: VALKEY } },
        /^service cache has writable mounts: \/data$/,
      ],
      [
        {
          services: {
            roach: {
              image: 'cockroachdb/cockroach:v24.1.0',
              volumes: ['roach:/cockroach/cockroach-data'],
            },
          },
        },
        /^service roach has writable mounts: \/cockroach\/cockroach-data$/,
      ],
      // Read-only and without a mount, a service that still runs may hold its data in memory.
      [{ services: { cache: { image } } }, /^service cache is a long-running sidecar$/],
      // A completed step that wrote to a volume left state behind.
      [
        { services: { cache: { ...VALKEY, image } }, then: oneShot },
        /^service cache has writable mounts: \/data$/,
      ],
      [{ services: { docs: { image: 'mongo:7' } } }, /^service docs has a writable rootfs$/],
    ]
    for (const [booted, detail] of cases)
      assert.match(incompleteOf(await bootedByRunner(t, booted)), detail)
  })

  test('LabRunner: a primary that can write a volume or its rootfs is never "no database"', async t => {
    // A labelled volume under a declared user; a tmpfs in its place under the lab's own.
    for (const user of [{ user: '1000:1000' }, {}]) {
      const reading = await bootedByRunner(t, { web: { volumes: ['vdata:/data'], ...user } })
      assert.equal(incompleteOf(reading), 'service web has writable mounts: /data')
    }
    const rootfs = await bootedByRunner(t, { web: { image: 'mongo:7' } })
    assert.equal(incompleteOf(rootfs), 'service web has a writable rootfs')
    // An image `VOLUME` is an anonymous writable mount no launch argv shows.
    const anonymous = await bootedByRunner(t, {
      then: engine =>
        void engine.containerOf('web').mounts.push({ Destination: '/var/lib/x', RW: true }),
    })
    assert.equal(incompleteOf(anonymous), 'service web has a writable mount: /var/lib/x')
  })

  test('a DSN whose query says where it dials is a typed gap, never "no alias"', async t => {
    const full = stack(['web', 'cache'])
    const [web, cache] = [serviceOf(full, 'web'), serviceOf(full, 'cache')]
    for (const query of ['host=db', 'socket=/run/mysqld/mysqld.sock']) {
      const env = [`DATABASE_URL=mysql://app:s3cret@cache/app?${query}`]
      const exec = {
        run: dockerShim(t, { ...full, containers: [{ ...web, env }, cache] }).run,
        readSession: HERMETIC_READS,
      }
      const meta = await inspectContainerMeta(exec, web.id, t.signal)
      const { anchored, gaps } = await dsnAliasAnchors(exec, [meta ?? assert.fail()], t.signal)
      assert.deepEqual([anchored, gaps.map(g => g.reason)], [[], ['dsn_unread']], query)
      assert.match(gaps[0]?.detail ?? '', /^DATABASE_URL of /)
      assert.doesNotMatch(gaps[0]?.detail ?? '', /s3cret/)
    }
  })

  test('an unread value of any form that names an outside container is a typed gap', async t => {
    const full = stack(['web', 'cache'])
    const [web, cache] = [serviceOf(full, 'web'), serviceOf(full, 'cache')]
    for (const [value, reasons] of [
      ['app:s3cret@tcp(cache:3306)/app', ['dsn_unread']],
      ['app:s3cret@tcp(elsewhere:3306)/app', []],
      ['/usr/local/bin:/usr/bin', []],
    ] as const) {
      const env = [`DB_DSN=${value}`]
      const exec = {
        run: dockerShim(t, { ...full, containers: [{ ...web, env }, cache] }).run,
        readSession: HERMETIC_READS,
      }
      const meta = await inspectContainerMeta(exec, web.id, t.signal)
      const { anchored, gaps } = await dsnAliasAnchors(exec, [meta ?? assert.fail()], t.signal)
      assert.deepEqual([anchored, gaps.map(g => g.reason)], [[], reasons], value)
      assert.doesNotMatch(gaps[0]?.detail ?? '', /s3cret/)
    }
  })

  test('a second discovery that finds a database or a gap, or an engine fault, leaves it unsettled', async t => {
    const web = bootedContainer('web')
    const conn: DbConnection = { engine: 'sqlite', container: web.id, file: '/data/app.db' }
    const gap = 'db_unreachable: db'
    const read = async (h: ReturnType<typeof bootedPort>): Promise<string> => {
      const reading = await h.port.forkability(t.signal)
      assert.equal(faultOf(reading), 'db_discovery_incomplete')
      return reading.kind === 'unsettled' ? reading.detail : ''
    }
    const second = (answer: LabForkLiveDbDiscovery) =>
      read(bootedPort(t, bootedTopology(web), nth => (nth === 1 ? NO_CONNS : answer)))
    assert.match(await second({ kind: 'discovered', conns: [conn] }), /a database came up/)
    const gaps = { kind: 'gaps', reason: 'db_discovery_incomplete', gaps: [gap] } as const
    assert.equal(await second(gaps), gap)
    const faulty = bootedPort(t, bootedTopology(web))
    faulty.shim.setFault({ kind: 'exit', argvHas: ['--all'], code: 1, stderr: 'engine gone' })
    assert.match(await read(faulty), /unattested: .*engine gone/s)
  })

  test('a query that names a socket or a service, in any letter case, leaves the value unread', () => {
    for (const name of ['socket', 'unix_socket', 'service', 'host', 'hostaddr', 'Host', 'Socket'])
      assert.deepEqual(readDsn(`mysql://cache/app?x=1&${name}=db`), { kind: 'unread' }, name)
    assert.equal(readDsn('mysql://cache/app?charset=utf8').kind, 'read')
  })

  test('an opaque origin names no target, so two of them never share a reading', () => {
    assert.equal(canonicalOrigin('HTTP://LOCALHOST:80/x'), 'http://localhost')
    for (const origin of ['file:///srv/app', 'data:text/plain,x', 'app-a://127.0.0.1:3000'])
      assert.throws(() => canonicalOrigin(origin), /opaque/, origin)
  })

  test('a run whose origin names no target is unsettled, never a rejection', async t => {
    const h = surveyed(t, stack(['web']))
    for (const origin of ['null', 'file:///srv/app']) {
      h.template.origin = origin
      assert.equal(faultOf(await h.port.forkability(t.signal)), 'not_started', origin)
      const refused = { kind: 'unavailable', reason: 'not_started' }
      assert.deepEqual(await h.port.fork(t.signal), refused, origin)
      assert.deepEqual(await h.port.prewarm(t.signal), refused, origin)
    }
    assert.deepEqual(h.shim.calls(), [], 'nothing starts for a target nobody can name')
    h.template.origin = ORIGIN
    assert.equal(valueOf(await h.port.forkability(t.signal)).kind, 'forkable')
  })

  /** A patch of the booted repo's (empty) `server.js`. */
  const PATCH = [
    ...['diff --git a/server.js b/server.js', '--- a/server.js', '+++ b/server.js'],
    ...['@@ -0,0 +1 @@', '+// patched', ''],
  ].join('\n')
  const primaryOf = (reading: S0Reading): string => {
    const { reason, topology } = standingOf(reading)
    assert.equal(reason, 'no_lab_db')
    return topology.kind === 'primary' ? topology.primary.containerId : assert.fail(topology.kind)
  }

  test('LabRunner: a patch swap of the primary has "no database" surveyed again', async t => {
    const lab = labRunnerOf(t)
    await lab.boot()
    const first = await lab.read()
    const booted = lab.engine.containerOf('web').id
    assert.equal(primaryOf(first), booted)
    await lab.runner.rebuildWithPatch(lab.runId, PATCH, t.signal)
    const patched = lab.engine.containerOf('web').id
    assert.notEqual(patched, booted)
    const second = await lab.read()
    assert.equal(primaryOf(second), patched)
    assert.equal(await lab.read(), second, 'one primary has one reading')

    // The next patch makes the app keep a database: a fork asked for first is never refused by the frozen reading.
    const next = PATCH.replace('@@ -0,0 +1 @@', '@@ -1 +1,2 @@\n // patched')
    await lab.runner.rebuildWithPatch(lab.runId, next, t.signal)
    lab.engine.containerOf('web').files.push('/tmp/app.db')
    const port = lab.runner.forkPortFor(lab.runId, { kind: 'lab' })
    const forked = await port.fork(t.signal)
    assert.deepEqual(forked, { kind: 'unavailable', reason: 'sqlite_tmpfs_unshareable' })
  })

  test('LabRunner: a failed patch swap leaves the launch profile of the container that still serves', async t => {
    for (const readBefore of [true, false]) {
      const lab = labRunnerOf(t)
      // The healthy boot shares this window with the failing swap: 1s ran out on a loaded host.
      await lab.boot({ healthTimeoutMs: 3_000 })
      const booted = lab.engine.containerOf('web').id
      const before = readBefore ? await lab.read() : null
      lab.engine.status = 503
      await assert.rejects(lab.runner.rebuildWithPatch(lab.runId, PATCH, t.signal))
      lab.engine.status = 200
      assert.equal(lab.engine.containerOf('web').id, booted, 'the patched container is removed')
      const after = await lab.read()
      assert.equal(primaryOf(after), booted)
      if (before !== null) assert.equal(after, before, 'the same primary keeps its reading')
    }
  })

  test('LabRunner: a SQLite file on the /tmp tmpfs or /dev/shm is a database no fork can share', async t => {
    for (const file of ['/tmp/app.db', '/dev/shm/app.db']) {
      const reading = await bootedByRunner(t, {
        then: engine => void engine.containerOf('web').files.push(file),
      })
      assert.equal(standingOf(reading).reason, 'sqlite_tmpfs_unshareable', file)
    }
  })

  test('SQLite discovery walks every tmpfs target, and /dev/shm unless the engine mounts none', async t => {
    const web = bootedContainer('web', { tmpfs: { '/tmp': 'rw,size=64m', '/run/app/': '' } })
    const shim = dockerShim(t, bootedTopology(web))
    const meta = await inspectContainerMeta(
      { run: shim.run, readSession: HERMETIC_READS },
      web.id,
      t.signal,
    )
    assert.ok(meta !== null)
    const roots: string[][] = []
    const exec = {
      run: async (argv: readonly string[]) => {
        roots.push(argv.slice(3, argv.indexOf('-xdev')))
        return '/tmp/app.db\n'
      },
      readSession: HERMETIC_READS,
    }
    const found = { kind: 'files', files: ['/tmp/app.db'], unsearchable: [] }
    assert.deepEqual(await discoverSqliteFiles(meta, exec, t.signal), found)
    const { tmpfs } = meta.ram
    await discoverSqliteFiles({ ...meta, ram: { tmpfs, shm: 'absent' } }, exec, t.signal)
    assert.deepEqual(roots, [
      ['/app', '/dev/shm', '/run/app', '/tmp'],
      ['/app', '/run/app', '/tmp'],
    ])
    assert.equal(parseRamMounts(null, 'none').shm, 'absent')
    assert.throws(() => parseRamMounts(['/tmp'], 'private'), /Tmpfs is not an object/)
  })

  test('a rootfs the engine mounts otherwise than its launch recorded leaves it unsettled', async t => {
    const reading = await bootedByRunner(t, {
      then: engine => void (engine.containerOf('web').readonlyRootfs = false),
    })
    assert.match(incompleteOf(reading), /^service web has another rootfs mode/)
  })

  test('LabRunner: a re-launch of the run on the same port never answers from the earlier boot', async t => {
    const lab = labRunnerOf(t)
    const first = await lab.boot()
    const settled = await lab.read()
    assert.equal(standingOf(settled).reason, 'no_lab_db')
    assert.equal(await lab.read(), settled, 'one boot has one reading')
    await lab.runner.stopLabTarget(lab.runId)
    // The port the kernel would pick for the next boot's origin is the one the first boot had.
    const listen = Server.prototype.listen
    const port = Number(new URL(first).port)
    const relaunch = new AsyncLocalStorage<true>() // no other test's listener is touched
    t.mock.method(Server.prototype, 'listen', function (this: Server, ...args: unknown[]) {
      const pick = relaunch.getStore() === true && args[0] === 0
      return Reflect.apply(listen, this, pick ? [port, ...args.slice(1)] : args)
    })
    const again = await relaunch.run(true, () => lab.boot({ services: { cache: VALKEY } }))
    assert.equal(again, first)
    assert.match(incompleteOf(await lab.read()), /^service cache has writable mounts/)
  })

  test('a DB holder named by a short id or a name is the primary it inspects as', async t => {
    const ports = [{ container: 3000, host: 3000 }]
    const web = plain('web', { ports, env: [] })
    const db = (container: string, file: string): DbConnection => ({
      ...{ engine: 'sqlite', container, file },
    })
    const conns = [db(web.id.slice(0, 12), '/data/a.db'), db(web.name, '/data/b.db')]
    const h = attachPort(t, { ...stack(['web']), containers: [web] }, ORIGIN, conns)
    assert.deepEqual(standingOf(await h.port.forkability(t.signal)), {
      reason: 'db_connections_ambiguous',
      topology: { kind: 'primary', primary: { containerId: web.id, composeOneOff: false } },
    })
  })

  test('an empty network or a one-off joiner is no standing network ambiguity', async t => {
    const full = stack(['web', 'worker', 'migrate'])
    const [web, worker, migrate] = ['web', 'worker', 'migrate'].map(s => serviceOf(full, s)) as [
      ShimContainer,
      ShimContainer,
      ShimContainer,
    ]
    const sqlite: DbConnection = { engine: 'sqlite', container: web.id, file: '/data/app.db' }
    const mail = (...members: readonly string[]) => [
      { name: 'app-a_mail', members: [web.id, ...members] },
    ]
    const h = attachPort(t, full, ORIGIN, [sqlite])
    for (const [containers, moreNetworks] of [
      [[web, worker], mail()],
      [[web, worker, migrate], mail(migrate.id)],
    ] as const) {
      h.shim.setTopology({ ...full, containers, moreNetworks })
      assert.equal(faultOf(await h.port.forkability(t.signal)), 'fork_peers_unattested')
    }
    h.shim.setTopology({ ...full, containers: [web, worker], moreNetworks: mail(worker.id) })
    assert.deepEqual(standingOf(await h.port.forkability(t.signal)), {
      reason: 'attach_network_ambiguous',
      topology: { kind: 'primary', primary: attested(web) },
    })
  })

  test("LabRunner: an attached origin's S_0 is kept through stopAll, and never answers for a booted lab", async t => {
    const runId = `${RUN}-shared`
    const { origin, port } = await hostNative(t)
    const full = stack(['web'])
    const web = { ...serviceOf(full, 'web'), env: [], ports: [{ container: 3000, host: port }] }
    const shim = dockerShim(t, { ...full, containers: [web] })
    const stateDir = mkdtempSync(join(tmpdir(), 'kovo-s0-runner-'))
    t.after(() => rmSync(stateDir, { recursive: true, force: true }))
    const engine = dockerOf(t, shim)
    // The shim runs nothing inside a container: this one holds two SQLite files no fork can tell apart.
    const docker: DockerRunner = async (argv, signal) =>
      argv[0] === 'exec' && argv.includes('find') ? '/app/a.db\n/app/b.db\n' : engine(argv, signal)
    const runner = new LabRunner({ docker, stateDir })
    t.after(() => disposeRunScope(runId))
    const attach = runner.forkPortFor(runId, { kind: 'attach_origin', origin })
    const first = await attach.forkability(t.signal)
    assert.equal(standingOf(first).reason, 'db_connections_ambiguous')
    const booted = runner.forkPortFor(runId, { kind: 'lab' })
    assert.equal(faultOf(await booted.forkability(t.signal)), 'template_retargeting')
    assert.deepEqual(await booted.fork(t.signal), {
      kind: 'unavailable',
      reason: 'template_retargeting',
    })
    await runner.stopAll()
    assert.equal(await attach.forkability(t.signal), first)
  })
})
