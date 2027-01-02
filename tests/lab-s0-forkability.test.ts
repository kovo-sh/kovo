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
import { labForkIds, labRunIds } from '../src/server/core/ids/lab-ids.ts'
import { RunLabCopy, startRunForkPrewarm } from '../src/server/orchestration/run-fork-prewarm.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { LabRunner } from '../src/server/lab-runner.ts'
import { LabForkMountCache } from '../src/server/runtime/lab/lab-fork-mount-cache.ts'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import { dsnAliasAnchors, readDsn } from '../src/server/runtime/lab/lab-db-anchor-peers.ts'
import { findSqlite, parseRamMounts } from '../src/server/runtime/lab/lab-db-discovery.ts'
import type { AttachMount } from '../src/server/runtime/lab/lab-attach-fork-launch.ts'
import {
  admitIsolatedFork,
  findForkIsolation,
} from '../src/server/runtime/lab/lab-fork-pg-route.ts'
import { primaryMountsOfArgs } from '../src/server/runtime/lab/lab-fork-mount-argv.ts'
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
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import type { LabFsSentinelMount } from '../src/server/runtime/lab/lab-runner-types.ts'
import { mintLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import type { S0Reading } from '../src/server/runtime/lab/lab-s0-forkability.ts'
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
import {
  testForkSizing,
  boundForkUniverse,
  pooledLaunch,
  hostAttachForks,
  hostBootedForks,
  FRESH_STATE,
} from './helpers/fork-db-ports.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import type { SqliteFileQuery } from '../src/server/runtime/lab/lab-sqlite-archive.ts'
import { searchedRoots, sqliteFiles } from './helpers/sqlite-archives.ts'
import { inspectedMeta } from './helpers/inspected-meta.ts'
import { bareRefusal } from './helpers/bare-refusal.ts'
import { hostForkIo } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { unwatchedForks } from './helpers/fork-sensor-watch.ts'

// One opt-in for the whole file: its tests run concurrently.
const optIn = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
after(() => optIn[Symbol.dispose]())

const RUN = 'run-s0'
const ORIGIN = 'http://127.0.0.1:3000'
/** A host path: no container pause stops writes to it, so a service that shares it with the primary refuses the fork. */
const UPLOADS = { kind: 'bind', source: '/srv/app-a/uploads', target: '/app/uploads' } as const
/** A volume: the services that share it are frozen together, and a fork of them shares one copy. */
const SHARED = { kind: 'volume', name: 'app-a_shared', target: '/app/shared' } as const
const INFO_FAULT = {
  kind: 'exit',
  argvHas: ['info'],
  code: 1,
  stderr: 'Cannot connect to the Docker daemon',
} as const
const PS_FAULT = { ...INFO_FAULT, argvHas: ['ps', '--all'] } as const

/** `app-a` cut down to `services`; the ones in `uploads` also mount its uploads directory. */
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

/** `beside`, plus `web` with its uploads directory. */
const webBeside = (...beside: readonly ShimContainer[]): ShimTopology => {
  const web = stack(['web'], ['web'])
  return { ...web, containers: [...web.containers, ...beside] }
}

/** {@link webBeside}, with the shared volume in place of the directory: a remote engine names no host path of `web`'s own. */
const remoteWebBeside = (...beside: readonly ShimContainer[]): ShimTopology => {
  const { containers, ...rest } = webBeside(...beside)
  return {
    ...rest,
    containers: containers.map((c, at) => (at === 0 ? { ...c, mounts: [SHARED] } : c)),
  }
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
  /** The ids of the siblings its `S_0` holds. */
  readonly frozen?: readonly string[]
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
    primary: { name: web.name, id: web.id },
    primaryMounts,
    ...{ hostOwnedMounts: [], servers: [] },
    siblings: new Set(opts.frozen ?? []),
    externalBridgePeerIds: new Set<string>(),
    mountCache,
    signal,
  })
  const io = hostForkIo({
    docker: dockerOf(t, shim),
    exec: { run: shim.run, listSqliteFiles: noSqliteSearch, readSession: HERMETIC_READS },
    supervisor: supervisorOf(t, shim),
  })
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
    exec: { listSqliteFiles: noSqliteSearch, run },
    survey: async (_runId, _started, exec, signal) => {
      const finding = await findForkIsolation({ live: { ...io.live, exec } }, admission(signal))
      return finding.kind === 'forkable' ? { kind: 'forkable', volatileSiblings: [] } : finding
    },
    originOf: () => template.origin,
    keyOf: () => (template.present ? { id: 'template' } : undefined),
    gradeOf: () => 'independent_boot',
    sizing: testForkSizing(),
    launch: async (_runId, _started, _key, _grade, signal) => {
      const admitted = await admitIsolatedFork(io, admission(signal))
      return admitted.kind === 'admitted'
        ? { kind: 'unavailable', reason: 'fork_volume_clone_failed' }
        : assert.fail(`the launch was refused: ${admitted.reason}`)
    },
    dropStarted: async runId => void drops.push(runId),
  })
  t.after(() => state.disposeAll())
  const port: LabForkPort = {
    forkability: signal => state.forkability(RUN, signal),
    fork: (signal, need) => state.fork(RUN, signal, need),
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
    assert.deepEqual(bareRefusal(await h.port.fork(t.signal, FRESH_STATE)), {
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
      assert.equal(faultOf(await h.port.forkability(t.signal)), 'fork_peers_unattested')
    }
    h.shim.setFault({ kind: 'none' })
    const recreated = { ...web, id: 'f'.repeat(64) }
    h.shim.setTopology({ ...topology, containers: [recreated] })
    // The old primary's id is gone; its replacement shares the directory, which proves nothing about the target.
    assert.equal(faultOf(await h.port.forkability(t.signal)), 'fork_primary_drifted')
    const renamed = { ...web, name: `old_${web.name}`, state: 'created' as const }
    h.shim.setTopology({ ...topology, containers: [renamed, recreated] })
    assert.equal(faultOf(await h.port.forkability(t.signal)), 'fork_primary_drifted')
    const moved = { ...web, mounts: [{ ...UPLOADS, target: '/srv/uploads' }] }
    h.shim.setTopology({ ...topology, containers: [moved] })
    // The container is the one the start read: its mounts are unsettled, it was not replaced.
    assert.equal(faultOf(await h.port.forkability(t.signal)), 'fork_mounts_unattested')
  })

  test('a start whose primary was replaced is dropped, and the next caller starts afresh', async t => {
    quiet(t)
    const topology = stack(['web'], ['web'])
    const starts = { count: 0 }
    const h = surveyed(t, topology, { start: async () => void (starts.count += 1) })
    const recreated = { ...serviceOf(topology, 'web'), id: 'f'.repeat(64) }
    h.shim.setTopology({ ...topology, containers: [recreated] })
    assert.equal(faultOf(await h.port.forkability(t.signal)), 'fork_primary_drifted')
    assert.deepEqual([starts.count, h.drops], [1, [RUN]])
    h.shim.setFault(PS_FAULT) // any other fault keeps the started universe
    h.shim.setTopology(topology)
    assert.equal(faultOf(await h.port.forkability(t.signal)), 'fork_peers_unattested')
    h.shim.setFault({ kind: 'none' })
    assert.equal(valueOf(await h.port.forkability(t.signal)).kind, 'forkable')
    assert.deepEqual([starts.count, h.drops], [2, [RUN]])
  })

  test('an unsettled or failed start drops its universe, so a retry never meets it', async t => {
    const held = new Set<string>()
    const outcomes = ['unsettled', 'failed', 'ready'] as const
    let starts = 0
    const exec = {
      run: () => assert.fail('no engine command'),
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    }
    const state = new LabForkPool<StartedUniverse, ForkTemplateKey, LaunchedForkUniverse>({
      ...{ s0: new S0Ledger(), originOf: () => ORIGIN, label: 'lab fork', now: () => 0, exec },
      start: async runId => {
        assert.ok(!held.has(runId), 'the last start is still there')
        held.add(runId)
        const outcome = outcomes[starts++]
        if (outcome === 'failed') throw new Error('engine gone')
        return outcome === 'ready'
          ? { kind: 'ready' }
          : unsettled('db_discovery_incomplete', 'not now')
      },
      survey: async () => ({ kind: 'forkable', volatileSiblings: [] }),
      keyOf: () => undefined,
      gradeOf: () => 'independent_boot',
      sizing: testForkSizing(),
      launch: () => assert.fail('no fork launches'),
      dropStarted: async runId => void held.delete(runId),
    })
    t.after(() => state.disposeAll())
    assert.equal(faultOf(await state.forkability(RUN, t.signal)), 'db_discovery_incomplete')
    await assert.rejects(state.fork(RUN, t.signal, FRESH_STATE), /engine gone/)
    assert.equal(valueOf(await state.forkability(RUN, t.signal)).kind, 'forkable')
  })

  test('a frozen value answers for the origin it was attested of, never for another one', async t => {
    quiet(t)
    const h = surveyed(t, stack(['web', 'worker'], ['web', 'worker']))
    const first = await h.port.forkability(t.signal)
    assert.equal(standingOf(first).reason, 'live_mount_shared')
    assert.deepEqual(h.drops, [RUN], 'nothing forks an unforkable target: its universe goes')
    h.shim.setTopology(stack(['web'], ['web']))
    h.template.origin = 'http://127.0.0.1:3001'
    assert.equal(valueOf(await h.port.forkability(t.signal)).kind, 'forkable', 'attested afresh')
    h.template.origin = 'http://127.0.0.1:3002'
    assert.equal(faultOf(await h.port.forkability(t.signal)), 'template_retargeting')
    assert.deepEqual(h.drops, [RUN, RUN], 'the idle universe of the old target is dropped')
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
      exec: { listSqliteFiles: noSqliteSearch, run: () => assert.fail('no engine command') },
      originOf: () => template.origin,
      start: async () => {
        log.push('start')
        return { kind: 'ready' }
      },
      survey: async () => ({ kind: 'forkable', volatileSiblings: [] }),
      keyOf: () => ({ id: template.origin ?? '' }),
      gradeOf: () => 'independent_boot',
      sizing: testForkSizing(),
      launch: async () => {
        const forkId = `fork-${++forks}`
        if (forks === 1) await cold.promise
        const dispose = async () => void log.push(`dispose ${forkId}`)
        return pooledLaunch(
          {
            ...{
              forkId: labForkIds.of(forkId),
              origin: 'http://127.0.0.1:4000',
              containerName: forkId,
            },
            ...{ backend: 'cloned_server', sql: { kind: 'none' } },
            fsSentinel: { kind: 'not_armed' },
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
    const launching = state.fork(RUN, t.signal, FRESH_STATE)
    await new Promise(resolve => setImmediate(resolve))
    assert.equal(forks, 1, 'the cold launch is in flight')

    template.origin = 'http://127.0.0.1:3001'
    assert.deepEqual(bareRefusal(await state.fork(RUN, t.signal, FRESH_STATE)), refused)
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
    assert.deepEqual(bareRefusal(await state.fork(RUN, t.signal, FRESH_STATE)), refused)
    assert.deepEqual(log, ['start', 'dispose fork-2'], 'its standby is released, its fork is not')
    await forked.fork.dispose()

    const retiring = state.fork(RUN, t.signal, FRESH_STATE)
    await new Promise(resolve => setImmediate(resolve))
    assert.equal(log.at(-1), 'drop')
    template.origin = ORIGIN
    assert.equal(await state.forkability(RUN, t.signal), first, 'the frozen reading still answers')
    assert.deepEqual(
      await state.fork(RUN, t.signal, FRESH_STATE),
      refused,
      'no fork joins a dropped universe',
    )
    dropping.resolve()
    assert.deepEqual(bareRefusal(await retiring), refused)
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
    assert.deepEqual([starts, h.drops], [1, [RUN]])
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
    const topology = stack(['web', 'worker', 'migrate'], ['web', 'worker', 'migrate'])
    const h = surveyed(t, topology)
    const [web, worker] = [serviceOf(topology, 'web'), serviceOf(topology, 'worker')]
    const proof = {
      kind: 'primary_with_peers',
      primary: attested(web),
      peers: [attested(worker)],
    }
    const first = await h.port.forkability(t.signal)
    assert.deepEqual(standingOf(first), { reason: 'live_mount_shared', topology: proof })

    // R3: a disposed and resumed run keeps the value and asks the engine nothing more.
    const asked = h.shim.calls().length
    await h.state.disposeRun(RUN)
    assert.equal(await h.port.forkability(t.signal), first)
    const refused = { kind: 'unavailable', reason: 'live_mount_shared' }
    assert.deepEqual(await h.port.fork(t.signal, FRESH_STATE), refused)
    assert.deepEqual(await h.port.prewarm(t.signal), refused)
    assert.equal(h.shim.calls().length, asked)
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
    for (const sharer of [plain('sidecar'), outsider, tap]) {
      const h = surveyed(t, webBeside({ ...sharer, mounts: [UPLOADS] }))
      const label = `${sharer.name} (${sharer.state})`
      assert.equal(faultOf(await h.port.forkability(t.signal)), 'fork_mounts_unattested', label)
    }
  })

  test('a service sharing a volume of the primary is one S_0 with it, and a stopped sharer of anything is no part of it', async t => {
    quiet(t)
    const web = { ...serviceOf(stack(['web']), 'web'), mounts: [SHARED, UPLOADS] }
    const worker = { ...serviceOf(stack(['worker']), 'worker'), mounts: [SHARED] }
    const backup = plain('backup', { state: 'exited', mounts: [SHARED, UPLOADS] })
    const topology = { ...stack(['web']), containers: [web, worker, backup] }
    const held = surveyed(t, topology, { frozen: [worker.id] })
    assert.equal(valueOf(await held.port.forkability(t.signal)).kind, 'forkable')
    // Without its copy the target is unsettled, never unforkable: the next start freezes it.
    const unheld = surveyed(t, topology)
    assert.equal(faultOf(await unheld.port.forkability(t.signal)), 'fork_peers_unattested')
  })

  test('a cited peer that vanished, stopped or was re-labelled by the second look proves nothing', async t => {
    quiet(t)
    const worker = serviceOf(stack(['worker'], ['worker']), 'worker')
    const relabelled = { ...worker, project: 'app-b' }
    const stopped = { ...worker, state: 'exited' as const }
    for (const next of [[], [relabelled], [stopped]]) {
      let looks = 0 // at the worker alone, once the survey that inspects every container together cites it
      const h = surveyed(t, webBeside(worker), {
        before: (argv, shim) => {
          if (argv[0] === 'inspect' && argv.at(-1) === worker.id && argv.includes('--format'))
            looks += 1
          if (looks === 1) shim.setTopology(webBeside(...next))
        },
      })
      assert.equal(faultOf(await h.port.forkability(t.signal)), 'fork_mounts_unattested')
      assert.equal(looks, 1)
    }
  })

  test('a remote engine cites the container whose bind it cannot place, or the primary for its own', async t => {
    quiet(t)
    const bind = { kind: 'bind', source: '/srv/data', target: '/data' } as const
    const worker = { ...serviceOf(stack(['worker']), 'worker'), mounts: [bind] }
    const topology = remoteWebBeside(worker)
    const web = attested(serviceOf(topology, 'web'))
    const h = surveyed(t, topology)
    h.shim.setEngineHost('some-other-host')
    assert.deepEqual(standingOf(await h.port.forkability(t.signal)), {
      reason: 'engine_unforkable',
      topology: { kind: 'primary_with_peers', primary: web, peers: [attested(worker)] },
    })
    const plainSharer = surveyed(t, remoteWebBeside(plain('sidecar', { mounts: [bind] })))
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
    const outsider = { ...serviceOf(other, 'worker'), mounts: [SHARED] }
    const worker = { ...serviceOf(stack(['worker']), 'worker'), mounts: [bind] }
    const both = remoteWebBeside(outsider, worker)
    const [web, ...rest] = both.containers as [ShimContainer, ...ShimContainer[]]
    const topology = { ...both, containers: [{ ...web, mounts: [SHARED, bind] }, ...rest] }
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
    for (const [field, readOnly] of [
      ['readonly=true', true],
      ['ro', true],
      ['readonly=false', false],
      ['ro=0', false],
    ] as const)
      assert.deepEqual(
        primaryMountsOfArgs(['--mount', `type=volume,source=v,target=/v,${field}`]),
        {
          kind: 'read',
          mounts: [{ kind: 'volume', name: 'v', target: '/v', readOnly }],
        },
      )
    const odd = ['--mount', 'type=volume,source=v,target=/v,readonly=maybe']
    assert.equal(primaryMountsOfArgs(odd).kind, 'unreadable')
  })

  test('the frozen value rejects a nested edit, and survives disposeAll', async t => {
    quiet(t)
    const h = surveyed(t, stack(['web', 'worker'], ['web', 'worker']))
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
    assert.deepEqual(await h.state.fork(runId, t.signal, FRESH_STATE), retargeting)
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
      labCopy: new RunLabCopy(() => 0),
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
            volatileSiblings: [],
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

describe('S_0 forkability through the coordinators', { concurrency: true }, () => {
  test('R2: a booted lab without a template is template_retargeting, and the next call looks again', async t => {
    const shim = dockerShim(t, stack(['web']))
    let asked = 0
    const router = hostBootedForks({
      watchForkSensors: unwatchedForks,
      s0: new S0Ledger(),
      docker: dockerOf(t, shim),
      exec: { run: shim.run, listSqliteFiles: noSqliteSearch, readSession: HERMETIC_READS },
      discover: () => assert.fail('no discovery without a template'),
      supervisor: supervisorOf(t, shim),
      templateFor: () => void (asked += 1),
      dbFronts: () => () => [],
      relayImage: { kind: 'lab_proxy_default' },
      forkResolverFor: () => ({ kind: 'engine_internal' }),
      fsSentinelFor: () => undefined,
    })
    t.after(() => router.disposeAll())
    const port = router.portFor(labRunIds.of(RUN))
    const refused = { kind: 'unavailable', reason: 'template_retargeting' }
    assert.equal(faultOf(await port.forkability(t.signal)), 'template_retargeting')
    assert.deepEqual(bareRefusal(await port.fork(t.signal, FRESH_STATE)), refused)
    assert.deepEqual(bareRefusal(await port.prewarm(t.signal)), refused)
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
    const router = hostAttachForks({
      watchForkSensors: unwatchedForks,
      s0: new S0Ledger(),
      docker: dockerOf(t, shim),
      exec: { run: shim.run, listSqliteFiles: noSqliteSearch, readSession: HERMETIC_READS },
      discover: async () => {
        if (conns === null) return assert.fail('no discovery without a primary')
        return { kind: 'discovered', conns }
      },
      supervisor: supervisorOf(t, shim),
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
    await assert.rejects(h.port.fork(t.signal, FRESH_STATE), /Cannot connect/)

    h.shim.setFault({ kind: 'none' })
    const reading = await h.port.forkability(t.signal)
    assert.equal(faultOf(reading), 'template_retargeting')
    assert.match(reading.kind === 'unsettled' ? reading.detail : '', /unidentified listener/)
    assert.deepEqual(bareRefusal(await h.port.fork(t.signal, FRESH_STATE)), {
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
      assert.equal(
        valueOf(await readAt(hostIps, origin)).kind,
        'forkable',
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

  test('an attached stack without a database is forked like any other', async t => {
    const full = stack(['web', 'cache'])
    const web = serviceOf(full, 'web')
    for (const env of [[], ['PATH=/usr/bin:/bin'], ['NODE_ENV=production', 'DB_HOST=db']]) {
      const h = attachPort(t, { ...full, containers: [{ ...web, env }] }, ORIGIN, [])
      assert.equal(valueOf(await h.port.forkability(t.signal)).kind, 'forkable', env.join())
      assert.deepEqual(spawned(h.shim), [], 'nothing of it is copied')
    }
  })

  test('a sibling this host cannot freeze settles nothing, and is not asked for again at once', async t => {
    const full = stack(['web', 'cache'])
    const [web, cache] = [serviceOf(full, 'web'), serviceOf(full, 'cache')]
    const h = attachPort(t, { ...full, containers: [{ ...web, env: [] }, cache] }, ORIGIN, [])
    const reading = await h.port.forkability(t.signal)
    assert.equal(faultOf(reading), 's0_freeze_refused')
    assert.match(
      reading.kind === 'unsettled' ? reading.detail : '',
      /^s0_quiesce_\w+: .*app-a-cache-1/,
    )
    assert.deepEqual(bareRefusal(await h.port.fork(t.signal, FRESH_STATE)), {
      kind: 'unavailable',
      reason: 's0_freeze_refused',
    })
    assert.deepEqual(spawned(h.shim), [])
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

  /** The booted-lab router over `topology`, whose first container is the primary; `discover` answers each discovery. */
  function bootedPort(
    t: TestContext,
    topology: ShimTopology,
    discover: (nth: number, shim: DockerShim) => LabForkLiveDbDiscovery = () => NO_CONNS,
    mountArgs: string[] = [],
  ) {
    const shim = dockerShim(t, topology)
    const [{ name, id }] = topology.containers as [ShimContainer]
    let discoveries = 0
    const router = hostBootedForks({
      watchForkSensors: unwatchedForks,
      s0: new S0Ledger(),
      docker: dockerOf(t, shim),
      exec: { run: shim.run, listSqliteFiles: noSqliteSearch, readSession: HERMETIC_READS },
      discover: async () => discover(++discoveries, shim),
      supervisor: supervisorOf(t, shim),
      templateFor: () => ({
        runArgs: {
          ...{ containerName: name, networkName: topology.network, runId: RUN },
          ...{ serviceName: 'web', imageName: 'app-a:local', cmd: ['node', 'server.js'] },
          ...{ internalPort: 3000, mountArgs, env: {}, extraEnv: {}, user: '1000:1000' },
          ...{ memoryLimit: '512m', cpus: '1', pidsLimit: 256 },
          extraLabels: { 'dev.kovo.owner-pid': '4242' },
          resolver: { kind: 'engine_internal', reason: 'sinkhole_not_bound' },
          networkIdentity: { kind: 'service_aliases' },
        },
        primaryContainer: { name, id },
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
    return { shim, port: router.portFor(labRunIds.of(RUN)), discoveries: () => discoveries }
  }
  const NO_CONNS: LabForkLiveDbDiscovery = { kind: 'discovered', conns: [] }

  test('a lab Kovo booted without a database is forkable beside its own proxy and the containers of other runs', async t => {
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
    assert.equal(valueOf(await h.port.forkability(t.signal)).kind, 'forkable')
    assert.equal(h.discoveries(), 1)
    assert.deepEqual(spawned(h.shim), [])
  })

  test('a lab Kovo booted without a database is refused for good over its own mounts: its labels list it whole', async t => {
    // What it writes at one path shows at the other, and a fork would copy the two apart.
    const held = ['/srv/state,target=/state', '/srv/state/pub,target=/pub,readonly'].flatMap(
      source => ['--mount', `type=bind,source=${source}`],
    )
    const mounts = [{ kind: 'bind', source: '/srv/state', target: '/state' }] as const
    const web = bootedContainer('web', { mounts })
    const h = bootedPort(t, bootedTopology(web), () => NO_CONNS, held)
    assert.equal(standingOf(await h.port.forkability(t.signal)).reason, 'live_mount_shared')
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
    const runner = new LabRunner({
      docker: engine.docker,
      listSqliteFiles: engine.listSqliteFiles,
      stateDir: join(dir, 'state'),
    })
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

  const VALKEY = { image: 'valkey/valkey:8', volumes: ['vdata:/data'] }

  test("LabRunner: a lab without a database is forkable, with a completed step and the host's own FS sentinel in it", async t => {
    assert.equal(valueOf(await bootedByRunner(t)).kind, 'forkable')
    const baseDir = mkdtempSync(join(tmpdir(), 'kovo-s0-sentinel-'))
    t.after(() => rmSync(baseDir, { recursive: true, force: true }))
    const fsSentinelMount = mintLabFsSentinel({ baseDir })
    assert.equal(valueOf(await bootedByRunner(t, { fsSentinelMount })).kind, 'forkable')
  })

  test('LabRunner: a running service beside the app is part of S_0, or the lab is not forked', async t => {
    const web = { environment: { REDIS_URL: 'redis://cache:6379' } }
    const reading = await bootedByRunner(t, { web, services: { cache: VALKEY } })
    assert.equal(faultOf(reading), 's0_freeze_refused')
  })

  test('a DSN whose query says where it dials is a typed gap, never "no alias"', async t => {
    const full = stack(['web', 'cache'])
    const [web, cache] = [serviceOf(full, 'web'), serviceOf(full, 'cache')]
    for (const query of ['host=db', 'socket=/run/mysqld/mysqld.sock']) {
      const env = [`DATABASE_URL=mysql://app:s3cret@cache/app?${query}`]
      const exec = {
        run: dockerShim(t, { ...full, containers: [{ ...web, env }, cache] }).run,
        listSqliteFiles: noSqliteSearch,
        readSession: HERMETIC_READS,
      }
      const meta = await inspectedMeta(exec, web.id, t.signal)
      const { anchored, gaps } = await dsnAliasAnchors(exec, [meta], t.signal)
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
        listSqliteFiles: noSqliteSearch,
        readSession: HERMETIC_READS,
      }
      const meta = await inspectedMeta(exec, web.id, t.signal)
      const { anchored, gaps } = await dsnAliasAnchors(exec, [meta], t.signal)
      assert.deepEqual([anchored, gaps.map(g => g.reason)], [[], reasons], value)
      assert.doesNotMatch(gaps[0]?.detail ?? '', /s3cret/)
    }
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
      assert.deepEqual(await h.port.fork(t.signal, FRESH_STATE), refused, origin)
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

  test('LabRunner: a patch swap keeps the value the run froze', async t => {
    const lab = labRunnerOf(t)
    await lab.boot()
    const first = await lab.read()
    assert.equal(valueOf(first).kind, 'forkable')
    const booted = lab.engine.containerOf('web').id
    await lab.runner.rebuildWithPatch(lab.runId, PATCH, t.signal)
    assert.notEqual(lab.engine.containerOf('web').id, booted)
    assert.equal(await lab.read(), first)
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
      assert.equal(valueOf(after).kind, 'forkable')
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
    const meta = await inspectedMeta(
      { run: shim.run, listSqliteFiles: noSqliteSearch, readSession: HERMETIC_READS },
      web.id,
      t.signal,
    )
    const roots: (readonly string[] | null)[] = []
    const exec = {
      run: async () => assert.fail(),
      listSqliteFiles: (query: SqliteFileQuery, on: AbortSignal) => {
        roots.push(searchedRoots(query.argv))
        return sqliteFiles(['/tmp/app.db'])(query, on)
      },
      readSession: HERMETIC_READS,
    }
    const found = { files: ['/tmp/app.db'], unread: [], awaited: [], notes: [] }
    assert.deepEqual(await findSqlite(meta, exec, t.signal), found)
    const { tmpfs } = meta.ram
    await findSqlite({ ...meta, ram: { tmpfs, shm: 'absent' } }, exec, t.signal)
    assert.deepEqual(roots, [
      ['/app', '/dev/shm', '/run/app', '/tmp'],
      ['/app', '/run/app', '/tmp'],
    ])
    assert.equal(parseRamMounts(null, 'none', null).shm, 'absent')
    const mounted = [
      { Type: 'tmpfs', Destination: '/mem', RW: true },
      { Type: 'volume', Destination: '/data', RW: true },
    ]
    assert.deepEqual(parseRamMounts({ '/tmp': '' }, 'private', mounted).tmpfs, ['/tmp', '/mem'])
    assert.throws(() => parseRamMounts(['/tmp'], 'private', null), /Tmpfs is not an object/)
  })

  test('LabRunner: a re-launch of the run on the same port never answers from the earlier boot', async t => {
    const lab = labRunnerOf(t)
    const first = await lab.boot()
    const settled = await lab.read()
    assert.equal(valueOf(settled).kind, 'forkable')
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
    assert.equal(faultOf(await lab.read()), 's0_freeze_refused')
  })

  test('a DB holder named by its id or its name is the primary it inspects as', async t => {
    const ports = [{ container: 3000, host: 3000 }]
    const web = plain('web', { ports, env: [], tmpfs: { '/data': '' } })
    const db = (container: string, file: string): DbConnection => ({
      ...{ engine: 'sqlite', container, file },
    })
    for (const holder of [web.id, web.name]) {
      const conns = [db(holder, '/data/a.db')]
      const h = attachPort(t, { ...stack(['web']), containers: [web] }, ORIGIN, conns)
      assert.deepEqual(standingOf(await h.port.forkability(t.signal)), {
        reason: 'sqlite_tmpfs_unshareable',
        topology: { kind: 'primary', primary: { containerId: web.id, composeOneOff: false } },
      })
    }
  })

  test('a primary on several networks is never refused for them: what is on each one is for S_0 to hold', async t => {
    const full = stack(['web', 'worker', 'migrate'])
    const [web, worker, migrate] = ['web', 'worker', 'migrate'].map(s => serviceOf(full, s)) as [
      ShimContainer,
      ShimContainer,
      ShimContainer,
    ]
    const server = { ...worker, ownNetwork: 'app-a_mail' }
    const joiner = { ...migrate, ownNetwork: 'app-a_mail' }
    const mail = (...members: readonly string[]) => [
      { name: 'app-a_mail', members: [web.id, ...members] },
    ]
    // A second network that holds nothing else is a bridge of its own in the fork.
    const alone = attachPort(t, { ...full, containers: [web], moreNetworks: mail() }, ORIGIN, [])
    assert.equal(valueOf(await alone.port.forkability(t.signal)).kind, 'forkable')
    // The scripted engine cannot freeze a container, which says nothing about the target.
    for (const beside of [server, joiner]) {
      const h = attachPort(
        t,
        { ...full, containers: [web, beside], moreNetworks: mail(beside.id) },
        ...([ORIGIN, []] as const),
      )
      assert.equal(faultOf(await h.port.forkability(t.signal)), 's0_freeze_refused')
    }
  })

  test("LabRunner: an attached origin's S_0 is kept through stopAll, and never answers for a booted lab", async t => {
    const runId = `${RUN}-shared`
    const { origin, port } = await hostNative(t)
    const full = stack(['web'])
    const web = {
      ...{ ...serviceOf(full, 'web'), env: [], ports: [{ container: 3000, host: port }] },
      tmpfs: { '/app/ram': '' },
    }
    const shim = dockerShim(t, { ...full, containers: [web] })
    const stateDir = mkdtempSync(join(tmpdir(), 'kovo-s0-runner-'))
    t.after(() => rmSync(stateDir, { recursive: true, force: true }))
    const engine = dockerOf(t, shim)
    // The shim runs nothing inside a container: this one holds a SQLite file in memory, of which no fork gets a true copy.
    const listSqliteFiles = sqliteFiles(['/app/ram/a.db'])
    const runner = new LabRunner({ docker: engine, listSqliteFiles, stateDir })
    t.after(() => disposeRunScope(runId))
    const attach = runner.forkPortFor(runId, { kind: 'attach_origin', origin })
    const first = await attach.forkability(t.signal)
    assert.equal(standingOf(first).reason, 'sqlite_tmpfs_unshareable')
    const booted = runner.forkPortFor(runId, { kind: 'lab' })
    assert.equal(faultOf(await booted.forkability(t.signal)), 'template_retargeting')
    assert.deepEqual(bareRefusal(await booted.fork(t.signal, FRESH_STATE)), {
      kind: 'unavailable',
      reason: 'template_retargeting',
    })
    await runner.stopAll()
    assert.equal(await attach.forkability(t.signal), first)
  })
})
