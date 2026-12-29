/**
 * Fork admission and teardown cost (hermetic: a scripted engine CLI edge, no Docker).
 *
 * - `LabForkMountCache`: a second admission lists the engine afresh but inspects no container it already knows; network
 *   endpoints, volume documents, writer-free verdicts and the primary itself are read every time. A refusal citing a
 *   service only its cached labels claim is surveyed again live, so a stopped sibling proves nothing.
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
import { reapForkClones } from '../src/server/runtime/lab/lab-fork-app-mounts.ts'
import {
  stopForkIsolation,
  forkVolumeIo,
} from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import type { ForkLedger } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { LabForkMountCache } from '../src/server/runtime/lab/lab-fork-mount-cache.ts'
import { writerFreeVolumes } from '../src/server/runtime/lab/lab-fork-pg-mounts.ts'
import { OWN_FORK_ROLES, admitIsolatedFork } from '../src/server/runtime/lab/lab-fork-pg-route.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { hostForkIo } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import {
  ATTACH_RUN,
  attachedStack,
  isForkRun,
  nameOfRun,
} from './helpers/attach-fork-primary-engine.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { idOf } from './helpers/pg-fork-server-engine.ts'
import { bareRefusal } from './helpers/bare-refusal.ts'
import { FRESH_STATE } from './helpers/fork-db-ports.ts'

const RUN = 'run-ffr'
const NETWORK = 'app-a_default'
const signal = (): AbortSignal => AbortSignal.timeout(4_000)

interface FakeContainer {
  readonly name: string
  /** Its compose service of project `app-a`, or none. */
  readonly service: string | null
  readonly running: boolean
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

const docOf = (c: FakeContainer) => ({
  Id: idOf(c.name),
  Name: `/${c.name}`,
  State: { Status: c.running ? 'running' : 'exited', Running: c.running },
  Config: {
    Labels:
      c.service === null
        ? {}
        : {
            'com.docker.compose.project': 'app-a',
            'com.docker.compose.service': c.service,
            'com.docker.compose.oneoff': 'False',
          },
  },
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
    if (verb === 'network') return '{}'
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
    readSession: HERMETIC_READS,
  }
  const supervisor = new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid })
  const mountCache = new LabForkMountCache()
  const admit = () =>
    admitIsolatedFork(hostForkIo({ docker, exec, supervisor }), {
      ...{ runId: RUN, networkName: NETWORK, otherNetworks: [], primary: PRIMARY, servers: [] },
      ...{ primaryMounts: WEB.mounts, replacedMounts: [], mountCache, signal: signal() },
      siblings: new Set<string>(),
      externalBridgePeerIds: new Set<string>(),
    })
  /** The argvs since the last drain. */
  const drain = (): string[][] => {
    const drained = calls
    calls = []
    return drained
  }
  return { state, exec, mountCache, admit, drain }
}

/** The container ids each unformatted (survey) `inspect` asked for. */
const surveyed = (calls: readonly string[][]): string[][] =>
  calls.filter(a => a[0] === 'inspect' && !a.includes('--format')).map(a => a.slice(3))
const count = (calls: readonly string[][], ...verb: readonly string[]): number =>
  calls.filter(a => verb.every((word, at) => a[at] === word)).length
const ADMITTED = { kind: 'admitted', peers: [] }

test('a second admission lists afresh, inspects only new containers and re-reads every mutable fact', async t => {
  const worker = sibling('worker', volume('jobs'))
  const h = engineOf(t, WEB, worker)
  assert.deepEqual(await h.admit(), ADMITTED)
  const first = h.drain()
  assert.deepEqual(surveyed(first), [[idOf(worker.name)]])
  assert.equal(count(first, 'info'), 1)

  assert.deepEqual(await h.admit(), ADMITTED)
  const second = h.drain()
  assert.deepEqual(surveyed(second), [], 'a known container is not inspected again')
  assert.equal(count(second, 'info'), 0, 'a settled locality is not asked again')
  for (const verb of [['ps'], ['network', 'inspect'], ['volume', 'inspect']])
    assert.equal(count(second, ...verb), count(first, ...verb), `${verb.join(' ')} is never cached`)
  assert.ok(second.some(a => a.includes('--format') && a.at(-1) === PRIMARY.id))

  // Only the newcomer is inspected; its writable share refuses, which one live survey of every container confirms.
  const intruder = { ...sibling('relay', volume('uploads')), service: null }
  h.state.containers = [WEB, worker, intruder]
  assert.deepEqual(bareRefusal(await h.admit()), {
    kind: 'unavailable',
    reason: 'fork_mounts_unattested',
  })
  assert.deepEqual(surveyed(h.drain()), [
    [idOf(intruder.name)],
    [idOf(worker.name), idOf(intruder.name)],
  ])

  // Once it left, nothing of it is kept.
  h.state.containers = [WEB, worker]
  assert.deepEqual(await h.admit(), ADMITTED)
  assert.equal(h.mountCache.get(idOf(intruder.name)), undefined)
  assert.deepEqual(h.mountCache.get(idOf(worker.name)), {
    name: worker.name,
    labels: docOf(worker).Config.Labels,
    rawMounts: docOf(worker).Mounts,
    networkMode: undefined,
  })
})

test('a refusal over cached services is surveyed again live: a sibling stopped since proves nothing', async t => {
  const [worker, backup] = ['worker', 'backup'].map(name => sibling(name, volume('uploads')))
  assert.ok(worker !== undefined && backup !== undefined)
  const h = engineOf(t, WEB, worker, backup)
  const shared = { kind: 'unavailable', reason: 'live_mount_shared' }
  assert.deepEqual(bareRefusal(await h.admit()), shared)
  h.drain()
  // The one still running proves the refusal by itself; citing the stopped one too would call the stack moving.
  h.state.containers = [WEB, worker, { ...backup, running: false }]
  assert.deepEqual(bareRefusal(await h.admit()), shared)
  assert.deepEqual(surveyed(h.drain()), [[idOf(worker.name), idOf(backup.name)]])
  h.state.containers = [WEB, { ...worker, running: false }, { ...backup, running: false }]
  assert.deepEqual(bareRefusal(await h.admit()), {
    kind: 'unavailable',
    reason: 'fork_mounts_unattested',
  })
})

test('writer-free volumes are judged afresh: a writer that appears or leaves flips the answer', async t => {
  const h = engineOf(t, WEB, sibling('reader', volume('certs', true)))
  const free = async (): Promise<string[]> => [
    ...(await writerFreeVolumes(h.exec, {
      ...{ runId: RUN, primary: PRIMARY, mounts: [volume('certs', true)], signal: signal() },
      ...{ ownForkRoles: OWN_FORK_ROLES, protectedIds: new Set([PRIMARY.id]) },
      mountCache: h.mountCache,
    })),
  ]
  assert.deepEqual(await free(), ['certs'])
  const before = h.state.containers
  h.state.containers = [...before, sibling('issuer', volume('certs'))]
  assert.deepEqual(await free(), [])
  h.state.containers = before
  h.drain()
  assert.deepEqual(await free(), ['certs'])
  assert.equal(count(h.drain(), 'volume', 'inspect'), 1, 'the volume itself is inspected again')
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
  const io = hostForkIo({ docker, supervisor, exec: { run: docker, readSession: HERMETIC_READS } })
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
  const inspects = surveyed(h.calls).flat()
  assert.ok(inspects.length > 0)
  assert.equal(new Set(inspects).size, inspects.length, 'no container is surveyed twice')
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
  t.mock.method(globalThis, 'fetch', async () => new Response('ok'))
  const target = 'http://target.app-a.example'
  await waitForHealthCheck(target, '/readyz', 1_000, { kind: 'target', startedAtMs: Date.now() })
  const facts = originBootFactsOf(target)
  assert.equal(facts?.healthPath, '/readyz')
  const docker: DockerRunner = async () => assert.fail('the fork answered before its first poll')
  const origins = Array.from(
    { length: ORIGIN_RECOVERY_PROBE_BUDGETS.bootFactsMaxEntries + 1 },
    (_, at) => `http://127.0.0.1:${20_000 + at}`,
  )
  for (const origin of origins) {
    const wait = { origin, healthPath: '/', timeoutMs: 1_000, containerName: 'kovo-lab-fork-a' }
    await waitForForkHealthOrExit(docker, wait, signal())
  }
  assert.deepEqual(originBootFactsOf(target), facts)
  assert.ok(origins.every(origin => originBootFactsOf(origin) === null))
})
