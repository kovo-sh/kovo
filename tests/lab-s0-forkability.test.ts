/**
 * The frozen `S_0` forkability of a run's target (`lab-s0-forkability.ts`, `lab-fork-run-state.ts`): the real survey,
 * run state and routers over a real `docker` child process (`helpers/sealed-egress-docker-shim.ts`), which refuses
 * every `run` / `create`, so an attestation that started a trial container could not pass.
 *
 *   - An engine fault, a moving stack or a one-off container settles nothing, before and after `S_0`.
 *   - Only running services of the primary's own compose project prove a target `permanently_unforkable`, asked twice.
 *   - The value is deep-frozen, one per run whichever router attests it, and outlives `disposeRun` and `disposeAll`.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { describe } from 'node:test'
import type { TestContext } from 'node:test'
import { startRunForkPrewarm } from '../src/server/orchestration/run-fork-prewarm.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { LabRunner } from '../src/server/lab-runner.ts'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import { LabAttachForkRouter } from '../src/server/runtime/lab/lab-attach-fork.ts'
import type { AttachMount } from '../src/server/runtime/lab/lab-attach-fork-launch.ts'
import {
  admitIsolatedFork,
  findForkIsolation,
  primaryMountsOfArgs,
} from '../src/server/runtime/lab/lab-fork-pg-route.ts'
import { LabForkRouter } from '../src/server/runtime/lab/lab-fork-router.ts'
import type { LabForkPort } from '../src/server/runtime/lab/lab-fork-router.ts'
import { LabForkRunState } from '../src/server/runtime/lab/lab-fork-run-state.ts'
import type { LabForkStarted } from '../src/server/runtime/lab/lab-fork-run-state.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import type { S0Reading } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { createLabUniversePort } from '../src/server/runtime/lab/lab-universe-pool.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import type { ShimContainer, ShimTopology } from './helpers/sealed-egress-docker-shim.ts'
import { composeTopology, dockerShim } from './helpers/sealed-egress-lab.ts'
import type { DockerShim } from './helpers/sealed-egress-lab.ts'
import { S0Ledger, unsettled } from '../src/server/runtime/lab/lab-s0-forkability.ts'

const RUN = 'run-s0'
const ORIGIN = 'http://127.0.0.1:3000'
const UPLOADS = { kind: 'volume', name: 'app-a_uploads', target: '/app/uploads' } as const
const INFO_FAULT = {
  kind: 'exit',
  argvHas: ['info'],
  code: 1,
  stderr: 'Cannot connect to the Docker daemon',
} as const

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
  const admission = (signal: AbortSignal) => ({
    runId: RUN,
    networkName: topology.network,
    otherNetworks: [],
    primary: { name: web.name, id: web.id },
    primaryMounts,
    replacedMounts: [],
    servers: [],
    externalBridgePeerIds: new Set<string>(),
    signal,
  })
  const io = {
    docker: dockerOf(t, shim),
    exec: { run: shim.run },
    supervisor: supervisorOf(t, shim),
  }
  const template = { present: true, origin: ORIGIN }
  const drops: string[] = []
  const state = new LabForkRunState<LabForkStarted, { readonly id: string }>({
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
    keyOf: () => (template.present ? { id: 'template' } : undefined),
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

    h.shim.setFault(INFO_FAULT)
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
    h.shim.setFault(INFO_FAULT) // any other fault keeps the started universe
    h.shim.setTopology(topology)
    assert.equal(faultOf(await h.port.forkability(t.signal)), 'fork_engine_locality_unattested')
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
    const exec = { run: () => assert.fail('no engine command') }
    const state = new LabForkRunState<LabForkStarted, { readonly id: string }>({
      ...{ s0: new S0Ledger(), originOf: () => ORIGIN, label: 'lab fork', now: () => 0, exec },
      start: async (runId, signal) => {
        await universe.start(runId, [db], exec, signal) // throws when the last one is still there
        const outcome = outcomes[starts++]
        if (outcome === 'failed') throw new Error('engine gone')
        return outcome === 'ready' ? { kind: 'ready' } : unsettled('pool_exhausted', 'not now')
      },
      survey: async () => ({ kind: 'forkable' }),
      keyOf: () => undefined,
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
    h.template.origin = 'http://127.0.0.1:3001'
    assert.equal(faultOf(await h.port.forkability(t.signal)), 'template_retargeting')
    const refused = { kind: 'unavailable', reason: 'template_retargeting' }
    assert.deepEqual(await h.port.fork(t.signal), refused)
    await h.state.disposeRun(RUN)
    h.shim.setTopology(stack(['web']))
    assert.equal(valueOf(await h.port.forkability(t.signal)).kind, 'forkable', 'attested afresh')
    h.template.origin = `${ORIGIN}/`
    assert.equal(await h.port.forkability(t.signal), first)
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

  test('two run states over one ledger answer the first frozen value, even when both attest at once', async t => {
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
      forkUniverse: { kind: 'bound', port: h.port },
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

describe('S_0 forkability through the routers', { concurrency: true }, () => {
  test('R2: a booted lab without a template is template_retargeting, and the next call looks again', async t => {
    const shim = dockerShim(t, stack(['web']))
    let asked = 0
    const router = new LabForkRouter({
      s0: new S0Ledger(),
      docker: dockerOf(t, shim),
      exec: { run: shim.run },
      discover: () => assert.fail('no discovery without a template'),
      volumes: { clone: () => assert.fail('no clone') },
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
    /** What each discovery finds, or a function run by each one. */
    conns: readonly DbConnection[] | ((shim: DockerShim) => readonly DbConnection[]) | null = null,
  ) {
    const shim = dockerShim(t, topology)
    const router = new LabAttachForkRouter({
      s0: new S0Ledger(),
      exec: { run: shim.run },
      discover: async () =>
        conns === null
          ? assert.fail('no discovery without a primary')
          : { kind: 'discovered', conns: typeof conns === 'function' ? conns(shim) : conns },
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

  test('an attached origin no container publishes is host-native only once a healthy engine says so', async t => {
    const server = await hostNative(t)
    const h = attachPort(t, stack(['web', 'worker']), server.origin)
    h.shim.setFault({ kind: 'exit', argvHas: ['ps'], code: 1, stderr: 'Cannot connect' })
    const faulted = await h.port.forkability(t.signal)
    assert.equal(faultOf(faulted), 'not_started')
    assert.match(faulted.kind === 'unsettled' ? faulted.detail : '', /Cannot connect/)
    await assert.rejects(h.port.fork(t.signal), /Cannot connect/)

    h.shim.setFault({ kind: 'none' })
    const first = await h.port.forkability(t.signal)
    assert.deepEqual(standingOf(first), {
      reason: 'attach_target_unresolvable',
      topology: { kind: 'host_native_loopback', publishingContainers: 0 },
    })
    await h.router.disposeRun(RUN)
    assert.equal(await h.port.forkability(t.signal), first)
    assert.deepEqual(await h.port.fork(t.signal), {
      kind: 'unavailable',
      reason: 'attach_target_unresolvable',
    })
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

  test('a held port is host-native beside an exited or off-loopback publisher, not beside a starting one', async t => {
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
    // It exits before the first snapshot and is up again by the second one.
    seen.onConnect = () => only(web)
    only({ ...web, state: 'exited' })
    assert.equal(faultOf(await h.port.forkability(t.signal)), 'template_retargeting')
    seen.onConnect = () => undefined
    const elsewhere = [{ container: 3000, host: server.port, hostIp: '192.0.2.10' }]
    for (const c of [
      { ...web, state: 'exited' as const },
      { ...web, ports: elsewhere },
    ]) {
      const next = attachPort(t, { ...topology, containers: [c] }, server.origin)
      const { reason } = standingOf(await next.port.forkability(t.signal))
      assert.equal(reason, 'attach_target_unresolvable')
    }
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

  test('standing containers of two compose projects behind one origin are a standing ambiguity', async t => {
    const a = stack(['web'])
    const b = composeTopology({ project: 'app-b', hostPort: 3000, oneOff: 'absent' })
    const containers = [serviceOf(a, 'web'), serviceOf(b, 'web')]
    const { port } = attachPort(t, { ...a, containers })
    assert.deepEqual(standingOf(await port.forkability(t.signal)), {
      reason: 'attach_target_unresolvable',
      topology: {
        kind: 'several_compose_projects',
        projects: containers.map(c => ({ project: c.project, container: attested(c) })),
      },
    })
  })

  test('a stack without a DB is standing only while every host its env dials is up', async t => {
    const full = stack(['web', 'db', 'cache'])
    const [web, db, cache] = ['web', 'db', 'cache'].map(service => serviceOf(full, service)) as [
      ShimContainer,
      ShimContainer,
      ShimContainer,
    ]
    const bare = { ...web, env: ['DB_HOST=db', 'NODE_ENV=production'] }
    const h = attachPort(t, full, ORIGIN, [])
    const down = [
      ...(['exited', 'restarting'] as const).map(state => [web, { ...db, state }, cache]),
      [bare, { ...db, state: 'exited' as const }],
      [web, cache], // `db` is being recreated: nothing goes by its name
    ]
    for (const containers of down) {
      h.shim.setTopology({ ...full, containers })
      assert.equal(faultOf(await h.port.forkability(t.signal)), 'db_discovery_incomplete')
    }
    const external = { ...web, env: ['API_URL=https://api.vendor.test/v1', 'NODE_ENV=production'] }
    h.shim.setTopology({ ...full, containers: [external] })
    assert.deepEqual(standingOf(await h.port.forkability(t.signal)), {
      reason: 'no_lab_db',
      topology: { kind: 'primary', primary: attested(web) },
    })
  })

  test("only a container on the dialer's network answers its database host", async t => {
    const web = serviceOf(stack(['web']), 'web')
    const env = ['DATABASE_URL=postgres://app:pw@DB:5432/app']
    const other = composeTopology({ project: 'app-b', hostPort: 3001, oneOff: 'absent' })
    const db = { ...serviceOf(other, 'db'), ownNetwork: 'app-b_default' }
    const topology = { ...stack(['web']), containers: [{ ...web, env }, db] }
    const h = attachPort(t, topology, ORIGIN, [])
    assert.equal(faultOf(await h.port.forkability(t.signal)), 'db_discovery_incomplete')
    const shared = [{ name: 'shared', members: [web.id, db.id] }]
    h.shim.setTopology({ ...topology, moreNetworks: shared })
    assert.equal(standingOf(await h.port.forkability(t.signal)).reason, 'no_lab_db')
  })

  test('any container of the project that is not up leaves "no database" unsettled', async t => {
    const full = stack(['web', 'worker'])
    const web = { ...serviceOf(full, 'web'), env: [] }
    const worker = { ...serviceOf(full, 'worker'), env: [] }
    const h = attachPort(t, full, ORIGIN, [])
    for (const state of ['created', 'exited', 'restarting'] as const) {
      h.shim.setTopology({ ...full, containers: [web, { ...worker, state }] })
      assert.equal(faultOf(await h.port.forkability(t.signal)), 'db_discovery_incomplete', state)
    }
    const outsider = { ...worker, project: 'app-b', state: 'exited' as const }
    h.shim.setTopology({ ...full, containers: [web, outsider] })
    assert.equal(standingOf(await h.port.forkability(t.signal)).reason, 'no_lab_db')
  })

  test('a database that crash-loops around the discovery is never read as none', async t => {
    const full = stack(['web', 'db', 'cache'])
    const [web, db, cache] = ['web', 'db', 'cache'].map(service => serviceOf(full, service)) as [
      ShimContainer,
      ShimContainer,
      ShimContainer,
    ]
    const found: DbConnection = { engine: 'sqlite', container: db.id, file: '/data/app.db' }
    let asked = 0
    // Down for the first discovery, up when the hosts are surveyed.
    const up = attachPort(t, full, ORIGIN, () => (++asked === 1 ? [] : [found]))
    assert.equal(faultOf(await up.port.forkability(t.signal)), 'db_discovery_incomplete')
    assert.equal(asked, 2)
    // Up at both surveys, down for both discoveries: its second start says so.
    let starts = 0
    const loop = attachPort(t, full, ORIGIN, shim => {
      const startedAt = `2026-01-01T00:00:0${++starts}Z`
      shim.setTopology({ ...full, containers: [web, { ...db, startedAt }, cache] })
      return []
    })
    assert.equal(faultOf(await loop.port.forkability(t.signal)), 'db_discovery_incomplete')
    assert.equal(starts, 2)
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
    const shim = dockerShim(t, stack(['worker']))
    const stateDir = mkdtempSync(join(tmpdir(), 'kovo-s0-runner-'))
    t.after(() => rmSync(stateDir, { recursive: true, force: true }))
    const runner = new LabRunner({ docker: dockerOf(t, shim), stateDir })
    t.after(() => disposeRunScope(runId))
    const { origin } = await hostNative(t)
    const attach = runner.forkPortFor(runId, { kind: 'attach_origin', origin })
    const first = await attach.forkability(t.signal)
    assert.equal(standingOf(first).reason, 'attach_target_unresolvable')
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
