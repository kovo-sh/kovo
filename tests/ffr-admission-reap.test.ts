/**
 * Fork admission and teardown cost (hermetic: a scripted engine CLI edge, no Docker).
 *
 * - Each admission lists the engine and closes the stack over one fresh inspect of every container. `LabForkMountCache`:
 *   what a container never changes (its mounts, its labels) is read once; volume documents are read every time. A refusal
 *   citing a service only its cached labels claim is surveyed again live, so a stopped sibling proves nothing.
 * - Teardown: resources of one phase go side by side, phases stay ordered, a failed one stays ledgered; a disposed or
 *   aborted run leaves no container, volume or network.
 * - Boot facts: a fork's health wait never records its origin, so no number of forks evicts the target's own row.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { originBootFactsOf } from '../src/server/boundary/transport/origin-recovery-probe.ts'
import { waitForHealthCheck } from '../src/server/lab-proxy.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import { ORIGIN_RECOVERY_PROBE_BUDGETS } from '../src/server/run-safety-budgets.ts'
import { waitForForkHealthOrExit } from '../src/server/runtime/lab/lab-attach-fork-launch.ts'
import type {
  AttachForkVolumeClone,
  AttachMount,
} from '../src/server/runtime/lab/lab-attach-fork-launch.ts'
import {
  stopForkIsolation,
  forkVolumeIo,
} from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import type { ForkLedger } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { withFreezeLocks } from '../src/server/runtime/lab/lab-fork-freeze-lock.ts'
import { LabForkMountCache } from '../src/server/runtime/lab/lab-fork-mount-cache.ts'
import { closeStack } from '../src/server/runtime/lab/lab-fork-stack-closure.ts'
import type { SourceKey } from '../src/server/runtime/lab/lab-fork-stack-closure.ts'
import { reapForkClones } from '../src/server/runtime/lab/lab-fork-volume-clone.ts'
import { admitIsolatedFork } from '../src/server/runtime/lab/lab-fork-pg-route.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { hostForkIo } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import {
  ATTACH_RUN,
  DB_ID,
  attachedStack,
  isForkRun,
  nameOfRun,
} from './helpers/attach-fork-primary-engine.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { idOf } from './helpers/pg-fork-server-engine.ts'
import { wholeInspect } from './helpers/whole-inspect.ts'
import { bareRefusal } from './helpers/bare-refusal.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { FRESH_STATE } from './helpers/fork-db-ports.ts'

const RUN = 'run-ffr'
const NETWORK = 'app-a_default'
const signal = (): AbortSignal => AbortSignal.timeout(4_000)

interface FakeContainer {
  readonly name: string
  /** Its compose service of project `app-a`, or none. */
  readonly service: string | null
  readonly running: boolean
  readonly paused?: true
  readonly mounts: readonly AttachMount[]
}

const volume = (name: string, readOnly = false): AttachMount => ({
  ...{ kind: 'volume', name, target: `/mnt/${name}`, readOnly },
})
const WEB: FakeContainer = {
  ...{ name: 'app-a-web-1', service: 'web', running: true, mounts: [volume('uploads')] },
}
const PRIMARY = { name: WEB.name, id: idOf(WEB.name) }
const sibling = (service: string, mount: AttachMount, running = true): FakeContainer => ({
  ...{ name: `app-a-${service}-1`, service, running, mounts: [mount] },
})

const labelsOf = ({ service }: FakeContainer) =>
  service === null
    ? {}
    : {
        'com.docker.compose.project': 'app-a',
        'com.docker.compose.service': service,
        'com.docker.compose.oneoff': 'False',
      }
const docOf = (c: FakeContainer) =>
  wholeInspect({
    Id: idOf(c.name),
    Name: `/${c.name}`,
    State: {
      Status: c.running ? 'running' : 'exited',
      Running: c.running,
      Paused: c.paused === true,
    },
    NetworkSettings: { Networks: { [NETWORK]: {} } },
    Config: { Labels: labelsOf(c) },
    Mounts: c.mounts.map(m => ({
      ...(m.kind === 'volume'
        ? { Type: 'volume', Name: m.name }
        : { Type: 'bind', Source: m.source }),
      ...{ Destination: m.target, RW: !m.readOnly },
    })),
  })

/** An engine whose containers a test swaps between admissions; every argv is recorded. */
function engineOf(t: TestContext, ...containers: readonly FakeContainer[]) {
  t.mock.method(console, 'warn', () => undefined)
  const stateDir = mkdtempSync(join(tmpdir(), 'kffr-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const state = { containers, infoFails: false }
  let calls: string[][] = []
  const docker: DockerRunner = async argv => {
    assertSandboxRuleArgv(argv, 'lab')
    calls.push([...argv])
    const [verb] = argv
    if (verb === 'ps') return state.containers.map(c => idOf(c.name)).join('\n')
    if (verb === 'info') {
      if (state.infoFails) throw new Error('Cannot connect to the Docker daemon')
      return JSON.stringify({ Name: hostname(), DockerRootDir: tmpdir() })
    }
    if (verb === 'volume')
      return JSON.stringify({ Driver: 'local', Mountpoint: `/var/lib/vol/${argv.at(-1)}/_data` })
    assert.equal(verb, 'inspect')
    const one = argv.includes('--format')
    const docs = argv.slice(one ? 5 : 3).map(id => {
      const found = state.containers.find(c => idOf(c.name) === id)
      if (found === undefined) throw new Error(`Error: No such container: ${id}`)
      return docOf(found)
    })
    return JSON.stringify(one ? docs[0] : docs)
  }
  const exec = {
    run: (argv: readonly string[]) => docker([...argv]),
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
  const supervisor = new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid })
  const mountCache = new LabForkMountCache()
  const frozen = new Set(containers.map(({ name }) => idOf(name)))
  const admit = () =>
    admitIsolatedFork(hostForkIo({ docker, exec, supervisor }), {
      ...{ runId: RUN, primary: PRIMARY, servers: [], hostOwnedMounts: [] },
      ...{ primaryMounts: containers[0]?.mounts ?? [], mountCache },
      ...{ siblings: frozen, signal: signal() },
      externalBridgePeerIds: new Set<string>(),
    })
  /** The argvs since the last drain. */
  const drain = (): string[][] => {
    const drained = calls
    calls = []
    return drained
  }
  return { state, stateDir, exec, mountCache, admit, drain }
}

/** The container ids each unformatted (survey) `inspect` asked for. */
const surveyed = (calls: readonly string[][]): string[][] =>
  calls.filter(a => a[0] === 'inspect' && !a.includes('--format')).map(a => a.slice(3))
const count = (calls: readonly string[][], ...verb: readonly string[]): number =>
  calls.filter(a => verb.every((word, at) => a[at] === word)).length
const ADMITTED = { kind: 'admitted', peers: [] }

test('a second admission closes the stack afresh, and reads the mounts of new containers only', async t => {
  const worker = sibling('worker', volume('jobs'))
  const h = engineOf(t, WEB, worker)
  const both = [PRIMARY.id, idOf(worker.name)]
  assert.deepEqual(await h.admit(), ADMITTED)
  const first = h.drain()
  assert.deepEqual(surveyed(first), [both, [idOf(worker.name)]])
  assert.equal(count(first, 'info'), 1)

  assert.deepEqual(await h.admit(), ADMITTED)
  const second = h.drain()
  assert.deepEqual(surveyed(second), [both], 'its state is read again, its mounts are known')
  assert.equal(count(second, 'info'), 0, 'a settled locality is not asked again')
  for (const verb of [['ps'], ['volume', 'inspect']])
    assert.equal(count(second, ...verb), count(first, ...verb), `${verb.join(' ')} is never cached`)

  // Only the newcomer is new. It writes what the primary mounts, and `S_0` holds no copy of it.
  const intruder = { ...sibling('relay', volume('uploads')), service: null }
  h.state.containers = [WEB, worker, intruder]
  assert.deepEqual(bareRefusal(await h.admit()), {
    kind: 'unavailable',
    reason: 'fork_peers_unattested',
  })
  assert.deepEqual(surveyed(h.drain()), [[...both, idOf(intruder.name)], [idOf(intruder.name)]])

  // Once it left, nothing of it is kept.
  h.state.containers = [WEB, worker]
  assert.deepEqual(await h.admit(), ADMITTED)
  assert.equal(h.mountCache.get(idOf(intruder.name)), undefined)
  assert.deepEqual(h.mountCache.get(idOf(worker.name)), {
    name: worker.name,
    labels: labelsOf(worker),
    rawMounts: docOf(worker).Mounts,
    networkMode: NETWORK,
  })
})

test('a refusal over cached services is surveyed again live: a sibling stopped since proves nothing', async t => {
  // No pause stops a host process: a host path two services write is the one share a fork can hold no copy of.
  const data = { kind: 'bind', source: '/srv/data', target: '/data', readOnly: false } as const
  const [worker, backup] = ['worker', 'backup'].map(name => sibling(name, data))
  assert.ok(worker !== undefined && backup !== undefined)
  const web = { ...WEB, mounts: [data] }
  const h = engineOf(t, web, worker, backup)
  const shared = { kind: 'unavailable', reason: 'live_mount_shared' }
  assert.deepEqual(bareRefusal(await h.admit()), shared)
  h.drain()
  // The one still running proves the refusal by itself; citing the stopped one too would call the stack moving.
  h.state.containers = [web, worker, { ...backup, running: false }]
  assert.deepEqual(bareRefusal(await h.admit()), shared)
  assert.deepEqual(surveyed(h.drain()), [
    [PRIMARY.id, idOf(worker.name), idOf(backup.name)],
    [idOf(worker.name), idOf(backup.name)],
  ])
  h.state.containers = [web, { ...worker, running: false }, { ...backup, running: false }]
  assert.deepEqual(await h.admit(), ADMITTED, 'neither writes it any more')
})

test('whether a volume is written is judged afresh: a writer that appears or leaves flips the answer', async t => {
  const web = { ...WEB, mounts: [volume('certs', true)] }
  const h = engineOf(t, web, sibling('reader', volume('certs', true)))
  const written = async (): Promise<boolean | undefined> => {
    const closure = await closeStack(h.exec, {
      ...{ runId: RUN, primary: PRIMARY, hostOwnedMounts: [], signal: signal() },
      ...{ serverIds: new Set(), externalBridgePeerIds: new Set(), mountCache: h.mountCache },
    })
    assert.ok(closure.kind === 'closed', JSON.stringify(closure))
    return closure.stack.sources.get('volume:certs' as SourceKey)?.written
  }
  assert.equal(await written(), false)
  const before = h.state.containers
  h.state.containers = [...before, sibling('issuer', volume('certs'))]
  assert.equal(await written(), true)
  h.state.containers = before
  assert.equal(await written(), false)
})

test('a volume the siblings only read is mounted live, so one written through its own host directory refuses', async t => {
  const reader = sibling('reader', volume('certs', true))
  const tool = (readOnly: boolean): FakeContainer => {
    const source = '/var/lib/vol/certs/_data/ca'
    return sibling('tool', { kind: 'bind', source, target: '/ca', readOnly })
  }
  for (const [holder, admitted] of [
    [tool(true), ADMITTED],
    [tool(false), { kind: 'unavailable', reason: 'fork_mounts_unattested' }],
  ] as const)
    assert.deepEqual(bareRefusal(await engineOf(t, WEB, reader, holder).admit()), admitted)
})

test('a stack another run is freezing is surveyed again once that freeze let it go, one paused by hand is refused', async t => {
  const h = engineOf(t, { ...WEB, paused: true })
  const byHand = await h.admit()
  assert.equal(byHand.kind === 'unavailable' && byHand.reason, 's0_freeze_refused')
  const freezing = Promise.withResolvers<void>()
  const locked = Promise.withResolvers<void>()
  const other = withFreezeLocks(h.stateDir, [PRIMARY.id], signal(), async () => {
    locked.resolve()
    await freezing.promise
    h.state.containers = [WEB]
  })
  await locked.promise
  const admission = h.admit()
  h.drain()
  // Surveyed while paused, it now waits for the lock the other run holds.
  while (count(h.drain(), 'inspect') === 0) await new Promise(resolve => setImmediate(resolve))
  freezing.resolve()
  await other
  assert.deepEqual(await admission, ADMITTED)
})

test('an engine locality that did not settle is asked again', async t => {
  const h = engineOf(t, WEB)
  h.state.infoFails = true
  assert.equal((await h.admit()).kind, 'unavailable')
  h.state.infoFails = false
  assert.deepEqual(await h.admit(), ADMITTED)
})

/** An engine holding `held` objects by name whose removals of one kind only end once all of that kind started. */
function reapEngine(t: TestContext, held: Readonly<Record<string, readonly string[]>>) {
  const stateDir = mkdtempSync(join(tmpdir(), 'kffr-reap-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  t.mock.method(console, 'warn', () => undefined)
  const left = new Set(Object.values(held).flat())
  const removed: string[] = []
  const stuck = new Set<string>()
  const gates = new Map(
    Object.entries(held).map(([kind, names]) => {
      const all = Promise.withResolvers<void>()
      return [kind, { waiting: new Set(names), all }] as const
    }),
  )
  const docker: DockerRunner = async argv => {
    const name = argv.at(-1) ?? ''
    if (argv[0] === 'network' && argv[1] === 'inspect')
      return JSON.stringify({ [idOf('peer')]: { Name: [...stuck][0] ?? 'none' } })
    if (argv[0] === 'inspect') return left.has(name) ? '{}' : assert.fail('No such container')
    const [kind] = argv
    if (argv[1] === 'stop' || kind === undefined) return ''
    const gate = argv[1] === 'disconnect' ? gates.get('attachment') : gates.get(kind)
    gate?.waiting.delete(name)
    if (gate?.waiting.size === 0) gate.all.resolve()
    await gate?.all.promise
    if (stuck.has(name)) throw new Error(`engine: ${name} is busy`)
    left.delete(name)
    removed.push(name)
    return ''
  }
  const supervisor = new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid })
  const io = hostForkIo({
    docker,
    supervisor,
    exec: { run: docker, listSqliteFiles: noSqliteSearch, readSession: HERMETIC_READS },
  })
  return { io, left, removed, stuck }
}

const HELD = {
  attachment: ['peer-1', 'peer-2'],
  container: ['clone-1', 'clone-2', 'sinkhole-1'],
  volume: ['data-1', 'data-2'],
  network: ['bridge-1'],
}
const ledgerOf = (): ForkLedger => ({
  runId: RUN,
  created: [
    { kind: 'network', name: 'bridge-1' },
    ...HELD.volume.map(name => ({ kind: 'volume', name }) as const),
    ...HELD.container.map(name => ({ kind: 'container', name }) as const),
    ...HELD.attachment.map(
      container => ({ kind: 'attachment', network: 'bridge-1', container }) as const,
    ),
  ],
})

test(
  'a fork is reaped phase by phase, each phase side by side, leaving nothing',
  { timeout: 5_000 },
  async t => {
    const h = reapEngine(t, HELD)
    const ledger = ledgerOf()
    // A serial reap would wait forever on the first removal of a phase.
    await stopForkIsolation(h.io, ledger)
    assert.deepEqual([ledger.created.length, h.left.size], [0, 0])
    const phase = (name: string): number =>
      Object.values(HELD).findIndex(names => names.includes(name))
    const order = h.removed.map(phase)
    assert.deepEqual(
      order,
      order.toSorted((a, b) => a - b),
      'no phase starts before the last one ended',
    )
  },
)

test('one stuck resource never keeps its siblings; a pinned bridge waits for the retry', async t => {
  const h = reapEngine(t, HELD)
  const ledger = ledgerOf()
  h.stuck.add('peer-1')
  await assert.rejects(stopForkIsolation(h.io, ledger), (err: unknown) => {
    assert.ok(err instanceof AggregateError)
    assert.match(err.errors.map(String).join('\n'), /peer-1 is busy[^]*bridge-1 skipped/)
    return true
  })
  assert.deepEqual([...h.left].sort(), ['bridge-1', 'peer-1'])
  assert.deepEqual(ledger.created.map(r => r.kind).sort(), ['attachment', 'network'])
  h.stuck.clear()
  await stopForkIsolation(h.io, ledger)
  assert.deepEqual([ledger.created.length, h.left.size], [0, 0])
})

test(
  'app mount clones are removed side by side; a failed one stays for the retry',
  { timeout: 5_000 },
  async t => {
    const h = reapEngine(t, { volume: HELD.volume })
    const clones: AttachForkVolumeClone[] = HELD.volume.map(volumeName => ({
      volume: {
        ...{ kind: 'volume', volumeName, volumeNonce: '', dataDir: '/data' },
        ...{ baselineVolume: null, user: '1000:1000' },
      },
    }))
    const errors: unknown[] = []
    const step = async (run: () => Promise<void>): Promise<void> =>
      run().catch((err: unknown) => void errors.push(err))
    h.stuck.add('data-1')
    await reapForkClones(forkVolumeIo(h.io), RUN, clones, step, signal())
    assert.equal(errors.length, 1)
    assert.deepEqual(
      clones.map(c => c.volume.volumeName),
      ['data-1'],
    )
    h.stuck.clear()
    await reapForkClones(forkVolumeIo(h.io), RUN, clones, step, signal())
    assert.deepEqual([clones.length, h.left.size, errors.length], [0, 0, 1])
  },
)

/** Every container, volume and network the run's engine calls created and never removed. */
function leaks(calls: readonly string[][], pg: Awaited<ReturnType<typeof attachedStack>>['pg']) {
  const rm = new Set(calls.filter(a => a[0] === 'container' && a[1] === 'rm').map(a => a.at(-1)))
  const launched = calls.filter(a => a[0] === 'run' && !a.includes('--rm')).map(nameOfRun)
  return {
    launched: launched.length,
    containers: launched.filter(name => !rm.has(name)),
    volumes: pg.volumes.filter(name => !pg.removedVolumes.includes(name)),
    networks: pg.networks.filter(name => !pg.removedNetworks.includes(name)),
  }
}

test('production checkouts share one cache, and disposeRun leaves 0 containers, volumes and networks', async t => {
  const h = await attachedStack(t, { user: '1000:1000' })
  const first = await h.port.fork(signal(), FRESH_STATE)
  assert.equal(first.kind, 'forked', JSON.stringify(first))
  const second = await h.port.fork(signal(), FRESH_STATE)
  assert.equal(second.kind, 'forked', JSON.stringify(second))
  // The scripted engine answers a survey of the whole stack container by container.
  const batches = surveyed(h.calls)
  const surveys = batches.filter(ids => ids.length > 1).length
  const server = batches.filter(ids => ids.length === 1 && ids[0] === DB_ID).length
  assert.ok(surveys >= 2)
  assert.equal(server, surveys + 1, 'its mounts were read once, whatever was surveyed since')
  assert.equal(count(h.calls, 'info'), 1)
  await h.router.disposeRun(ATTACH_RUN)
  const { launched, ...left } = leaks(h.calls, h.pg)
  assert.ok(launched >= 2)
  assert.deepEqual(left, { containers: [], volumes: [], networks: [] })
})

test('a run disposed after an abort in mid-launch leaves 0 containers, volumes and networks', async t => {
  const caller = new AbortController()
  const h = await attachedStack(t, {
    user: '1000:1000',
    around: async (argv, answer) => {
      const answered = answer()
      if (isForkRun(argv)) caller.abort(new Error('caller gone'))
      return answered
    },
  })
  await h.port.fork(caller.signal, FRESH_STATE).catch(() => undefined)
  assert.ok(caller.signal.aborted, 'the fork container launched before the abort')
  await h.router.disposeRun(ATTACH_RUN)
  const { launched, ...left } = leaks(h.calls, h.pg)
  assert.ok(launched >= 1)
  assert.deepEqual(left, { containers: [], volumes: [], networks: [] })
})

test('fork health waits never touch the boot facts: the target keeps its row past any number of forks', async t => {
  // Real servers on this computer: a health request connects to the address it looked up, past the global `fetch`.
  const servers = await Promise.all(
    Array.from({ length: ORIGIN_RECOVERY_PROBE_BUDGETS.bootFactsMaxEntries + 2 }, () =>
      listenDisposable(t, (_req, res) => void res.end('ok')),
    ),
  )
  const [target = '', ...origins] = servers.map(server => server.origin)
  await waitForHealthCheck(target, '/readyz', 1_000, { kind: 'target', startedAtMs: Date.now() })
  const facts = originBootFactsOf(target)
  assert.equal(facts?.healthPath, '/readyz')
  const docker: DockerRunner = async () => assert.fail('the fork answered before its first poll')
  for (const origin of origins) {
    const wait = { origin, healthPath: '/', timeoutMs: 1_000, containerName: 'kovo-lab-fork-a' }
    await waitForForkHealthOrExit(docker, wait, signal())
  }
  assert.deepEqual(originBootFactsOf(target), facts)
  assert.ok(origins.every(origin => originBootFactsOf(origin) === null))
})
