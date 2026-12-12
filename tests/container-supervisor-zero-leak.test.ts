/**
 * ContainerSupervisor zero-leak contract (SG6): with a SQLite `Store` attached, a crash at any boot
 * phase (staging, build, runtime) leaves a write-ahead crash record, and recovery reaps the union of
 * that record, `lab_containers` rows, and `dev.kovo.run` labels: containers WITH their anonymous
 * volumes (`--volumes`), networks, named volumes, and ephemeral images, while `dev.kovo.cache=1`
 * images are spared and an engine failure is reported as a `cleanup_pending` residual. Ephemeral run
 * images are built through the production `buildLabImageBuildArgs` argv: the fake daemon labels an
 * image only from that argv (CLI `--label` overriding Dockerfile `LABEL`), never from test seeding.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { EventEmitter } from 'node:events'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import type { Server } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { newRun } from '../src/domain/project-inputs.ts'
import { buildLabImageBuildArgs } from '../src/server/runtime/lab/oss-onboarder.ts'
import {
  ContainerSupervisor,
  labRunRecordPath,
  readLabRunRecord,
  writeLabRunRecord,
} from '../src/server/runtime/sandbox/container-supervisor.ts'
import type { SupervisedTargetState } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { Store } from '../src/server/store.ts'

const OWNER_NS = 'pid:[4026531836]'
const CRASHED_PID = 4_001
const RECOVERER_PID = 4_002
const NO_SUCH_IMAGE = 'Error response from daemon: No such image'

interface FakeDaemon {
  containers: Map<string, { runId: string; anonVolume: string | null }>
  networks: Map<string, string>
  /** Named volumes carry their run label; anonymous `VOLUME` volumes carry none (`null`). */
  volumes: Map<string, string | null>
  /** `runId: null` = no `dev.kovo.run` label, so no run-filtered listing ever finds the image. */
  images: Map<string, { runId: string | null; cache: boolean }>
  calls: string[][]
  imageRmFailure: string | null
  docker: (args: string[]) => Promise<string>
}

function fakeDaemon(): FakeDaemon {
  const daemon: FakeDaemon = {
    containers: new Map(),
    networks: new Map(),
    volumes: new Map(),
    images: new Map(),
    calls: [],
    imageRmFailure: null,
    docker: async args => {
      daemon.calls.push(args)
      const filter = args.find(a => a.startsWith('label=')) ?? ''
      const runFilter = filter.startsWith('label=dev.kovo.run=')
        ? filter.slice('label=dev.kovo.run='.length)
        : null
      const owned = (runId: string | null) => runFilter === null || runId === runFilter
      if (args[0] === '--config' && args[2] === 'build') {
        daemonBuild(daemon, args)
        return ''
      }
      const [verb, sub] = args
      if (verb === 'ps') {
        return [...daemon.containers]
          .filter(([, c]) => owned(c.runId))
          .map(([n]) => n)
          .join('\n')
      }
      if (verb === 'container' && sub === 'rm') {
        const flags = args.slice(2).filter(a => a.startsWith('--'))
        for (const name of args.slice(2).filter(a => !a.startsWith('--'))) {
          const anon = daemon.containers.get(name)?.anonVolume
          if (anon && flags.includes('--volumes')) daemon.volumes.delete(anon)
          daemon.containers.delete(name)
        }
        return ''
      }
      if (verb === 'inspect') {
        const targets = args.slice(3)
        const missing = targets.find(t => !daemon.containers.has(t))
        if (missing) throw new Error(`Error: No such container: ${missing}`)
        return targets
          .map(
            t =>
              `${daemon.containers.get(t)?.runId}\t${CRASHED_PID}\t${OWNER_NS}\t\t2026-12-01T00:00:00Z`,
          )
          .join('\n')
      }
      if ((verb === 'network' || verb === 'volume') && sub === 'ls') {
        const store = verb === 'network' ? daemon.networks : daemon.volumes
        return [...store]
          .filter(([, runId]) => runId !== null && owned(runId))
          .map(([n]) => n)
          .join('\n')
      }
      if (verb === 'network' && sub === 'rm') {
        daemon.networks.delete(args[2] ?? '')
        return ''
      }
      if (verb === 'volume' && sub === 'rm') {
        for (const v of args.slice(3)) daemon.volumes.delete(v)
        return ''
      }
      if (verb === 'image' && sub === 'ls') {
        return [...daemon.images]
          .filter(([, i]) => owned(i.runId))
          .map(([n]) => n)
          .join('\n')
      }
      if (verb === 'image' && sub === 'inspect') {
        const image = daemon.images.get(args.at(-1) ?? '')
        if (!image) throw new Error(`${NO_SUCH_IMAGE}: ${args.at(-1)}`)
        assert.equal(args[3], '{{index .Config.Labels "dev.kovo.cache"}}')
        return image.cache ? '1\n' : '<no value>\n'
      }
      if (verb === 'image' && sub === 'rm') {
        const name = args.at(-1) ?? ''
        if (daemon.imageRmFailure) throw new Error(daemon.imageRmFailure)
        if (!daemon.images.has(name)) throw new Error(`${NO_SUCH_IMAGE}: ${name}`)
        assert.ok(!daemon.images.get(name)?.cache, 'a dev.kovo.cache=1 image is never removed')
        daemon.images.delete(name)
        return `Untagged: ${name}\n`
      }
      return ''
    },
  }
  return daemon
}

/** `docker build`: Dockerfile `LABEL key=value` lines first, then CLI `--label`s override them. */
function daemonBuild(daemon: FakeDaemon, args: string[]): void {
  const flag = (name: string) => args[args.indexOf(name) + 1] ?? ''
  const labels = new Map<string, string>()
  for (const line of readFileSync(flag('-f'), 'utf8').split('\n')) {
    const match = /^LABEL\s+([^=\s]+)=(\S*)\s*$/.exec(line)
    if (match?.[1]) labels.set(match[1], match[2] ?? '')
  }
  args.forEach((a, i) => {
    const [key, ...value] = args[i - 1] === '--label' ? a.split('=') : []
    if (key) labels.set(key, value.join('='))
  })
  daemon.images.set(flag('-t'), {
    runId: labels.get('dev.kovo.run') ?? null,
    cache: labels.get('dev.kovo.cache') === '1',
  })
}

/**
 * Build an ephemeral run image exactly as `LabRunner` does. The target Dockerfile tries to opt its image
 * out of draining with `LABEL dev.kovo.cache=1`; the production argv must override that.
 */
async function buildRunImage(
  t: TestContext,
  daemon: FakeDaemon,
  runId: string,
  imageName: string,
): Promise<void> {
  const contextDir = mkdtempSync(join(tmpdir(), 'kovo-zero-leak-build-'))
  t.after(() => rmSync(contextDir, { recursive: true, force: true }))
  const dockerfile = join(contextDir, 'Dockerfile')
  writeFileSync(dockerfile, 'FROM node:24-slim\nLABEL dev.kovo.cache=1\n')
  await daemon.docker(buildLabImageBuildArgs({ dockerfile, imageName, contextDir, runId }))
  assert.ok(daemon.images.has(imageName), 'the build created the image')
}

function quietWarnings(t: TestContext): string[] {
  const warnings: string[] = []
  t.mock.method(console, 'warn', (...parts: unknown[]) =>
    warnings.push(parts.map(String).join(' ')),
  )
  return warnings
}

function stateDirFor(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-zero-leak-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Real SQLite `Store` with one run row so `lab_containers` rows satisfy their foreign key. */
function storeWithRun(t: TestContext): { store: Store; runId: string } {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-zero-leak-store-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const project = store.createProject({
    requestId: randomUUID(),
    name: `zero-leak ${randomUUID().slice(0, 6)}`,
    environment: 'public',
    seeds: ['https://lab.zero-leak.example'],
  })
  const run = store.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Lab supervisor zero-leak recovery',
    }),
  )
  return { store, runId: run.id }
}

function supervisor(daemon: FakeDaemon, stateDir: string, ownerPid: number): ContainerSupervisor {
  return new ContainerSupervisor({
    docker: daemon.docker,
    stateDir,
    env: {},
    ownerPid,
    ownerPidNs: OWNER_NS,
    ownerStartTime: null,
    isPidAlive: () => false,
    readPidStartTime: () => null,
  })
}

function supervisedState(input: {
  runId: string
  storage: Store | undefined
  networkName: string
  containerNames: string[]
  volumes: string[]
  builtImages: string[]
  proxyContainerName: string
}): SupervisedTargetState {
  // Never-bound forwarder stand-in: teardown only closes it.
  const forwarder = new EventEmitter() as unknown as Server
  Object.assign(forwarder, { close: (cb: () => void) => cb() })
  return {
    handle: {
      targetId: `${input.runId}:app`,
      runId: input.runId,
      networkName: input.networkName,
      containerName: input.containerNames[0] ?? '',
      containerNames: [...input.containerNames],
      containerIp: '10.0.0.2',
      imageName: input.builtImages[0] ?? '',
      origin: 'http://127.0.0.1:1',
      baseUrls: {},
      hostPort: 1,
      internalPort: 8080,
      healthPath: '/health',
      sanitizedRepoDir: '',
      seededPersonas: [],
      startedAt: Date.now(),
      stop: async () => undefined,
    },
    labConfig: {},
    primaryService: { name: 'app' },
    builtImages: [...input.builtImages],
    containerNames: [...input.containerNames],
    containerIds: [],
    volumes: [...input.volumes],
    forwarder,
    proxyContainerName: input.proxyContainerName,
    proxyDir: '',
    ...(input.storage ? { storage: input.storage } : {}),
  }
}

/** Seed one run's Docker objects: a DB container with an anonymous `VOLUME`, its images, and artifacts. */
async function seedRunObjects(t: TestContext, daemon: FakeDaemon, runId: string): Promise<void> {
  daemon.networks.set(`kovo-lab-net-${runId.slice(0, 8)}`, runId)
  daemon.volumes.set(`kovo-lab-data-${runId.slice(0, 8)}`, runId)
  daemon.containers.set('kovo-lab-db-1', { runId, anonVolume: 'anon-db-1' })
  daemon.volumes.set('anon-db-1', null)
  daemon.images.set('kovo-lab-cache-base:local', { runId, cache: true })
  await buildRunImage(t, daemon, runId, 'kovo-lab-img-app-1:local')
}

function assertContainerRmAlwaysDropsVolumes(daemon: FakeDaemon): void {
  const rms = daemon.calls.filter(a => a[0] === 'container' && a[1] === 'rm')
  assert.ok(rms.length > 0, 'containers were removed')
  for (const rm of rms)
    assert.deepEqual(rm.slice(0, 4), ['container', 'rm', '--force', '--volumes'])
}

describe('ContainerSupervisor zero-leak crash recovery (SQLite Store attached)', () => {
  test('mid-staging crash: the write-ahead record lands before any side effect and is reaped', async t => {
    quietWarnings(t)
    const daemon = fakeDaemon()
    const stateDir = stateDirFor(t)
    const { store, runId } = storeWithRun(t)

    supervisor(daemon, stateDir, CRASHED_PID).markBooting(runId)
    assert.equal(daemon.calls.length, 0, 'write-ahead happens before any Docker call')
    const record = readLabRunRecord(stateDir, runId)
    assert.equal(record?.pid, CRASHED_PID)
    assert.deepEqual(record?.containerNames, [])

    const results = await supervisor(daemon, stateDir, RECOVERER_PID).recoverAll(store)
    assert.deepEqual(
      results.map(r => [r.runId, r.recoveredFromRecord, r.residual]),
      [[runId, true, undefined]],
    )
    assert.equal(readLabRunRecord(stateDir, runId), null)
  })

  test('mid-build crash: record ∪ rows ∪ labels reaps containers, anon volumes, and ephemeral images', async t => {
    quietWarnings(t)
    const daemon = fakeDaemon()
    const stateDir = stateDirFor(t)
    const { store, runId } = storeWithRun(t)
    const crashed = supervisor(daemon, stateDir, CRASHED_PID)
    crashed.markBooting(runId)
    await seedRunObjects(t, daemon, runId)
    crashed.recordContainerRow(store, runId, 'kovo-lab-db-1', 'postgres:16', 'running')
    // The built image is in neither the write-ahead record nor the rows: only its build-time label finds it.
    assert.deepEqual(readLabRunRecord(stateDir, runId)?.images ?? [], [])

    const [result] = await supervisor(daemon, stateDir, RECOVERER_PID).recoverAll(store)
    assert.equal(result?.residual, undefined)
    assert.deepEqual([...daemon.containers.keys()], [])
    assert.deepEqual([...daemon.networks.keys()], [])
    assert.deepEqual([...daemon.volumes.keys()], [], 'named and anonymous volumes are both gone')
    assert.deepEqual([...daemon.images.keys()], ['kovo-lab-cache-base:local'])
    assert.deepEqual(store.listLabContainers(runId), [])
    assert.equal(readLabRunRecord(stateDir, runId), null)
    assertContainerRmAlwaysDropsVolumes(daemon)
  })

  test('mid-runtime crash: an active run is persisted even with a Store attached and fully reaped', async t => {
    quietWarnings(t)
    const daemon = fakeDaemon()
    const stateDir = stateDirFor(t)
    const { store, runId } = storeWithRun(t)
    const crashed = supervisor(daemon, stateDir, CRASHED_PID)
    await seedRunObjects(t, daemon, runId)
    daemon.containers.set('kovo-lab-proxy-1', { runId, anonVolume: null })
    crashed.markBooting(runId)
    crashed.recordContainerRow(store, runId, 'kovo-lab-db-1', 'postgres:16', 'running')
    crashed.registerActiveRun(
      runId,
      supervisedState({
        runId,
        storage: store,
        networkName: `kovo-lab-net-${runId.slice(0, 8)}`,
        containerNames: ['kovo-lab-db-1'],
        volumes: [`kovo-lab-data-${runId.slice(0, 8)}`],
        builtImages: ['kovo-lab-img-app-1:local'],
        proxyContainerName: 'kovo-lab-proxy-1',
      }),
    )
    crashed.clearBooting(runId)
    // The crash: the owner dies with the run active (dropped without any Docker call).
    crashed.deleteActiveRun(runId)
    const record = readLabRunRecord(stateDir, runId)
    assert.deepEqual(record?.images, ['kovo-lab-img-app-1:local'])
    assert.equal(record?.proxyContainerName, 'kovo-lab-proxy-1')

    const [result] = await supervisor(daemon, stateDir, RECOVERER_PID).recoverAll(store)
    assert.equal(result?.residual, undefined)
    assert.equal(result?.containersRemoved, 2)
    assert.deepEqual([...daemon.containers.keys()], [])
    assert.deepEqual([...daemon.volumes.keys()], [])
    assert.deepEqual([...daemon.images.keys()], ['kovo-lab-cache-base:local'])
    assert.equal(readLabRunRecord(stateDir, runId), null)
    assertContainerRmAlwaysDropsVolumes(daemon)
  })

  test('stopRun drains built + labelled ephemeral images and spares dev.kovo.cache=1', async t => {
    quietWarnings(t)
    const daemon = fakeDaemon()
    const stateDir = stateDirFor(t)
    const { store, runId } = storeWithRun(t)
    const owner = supervisor(daemon, stateDir, CRASHED_PID)
    await seedRunObjects(t, daemon, runId)
    await buildRunImage(t, daemon, runId, 'kovo-lab-img-sidecar-2:local')
    owner.registerActiveRun(
      runId,
      supervisedState({
        runId,
        storage: store,
        networkName: `kovo-lab-net-${runId.slice(0, 8)}`,
        containerNames: ['kovo-lab-db-1'],
        volumes: [`kovo-lab-data-${runId.slice(0, 8)}`],
        builtImages: ['kovo-lab-img-app-1:local'],
        proxyContainerName: '',
      }),
    )
    await owner.stopRun(runId)
    assert.deepEqual([...daemon.images.keys()], ['kovo-lab-cache-base:local'])
    assert.deepEqual([...daemon.volumes.keys()], [])
    assert.equal(readLabRunRecord(stateDir, runId), null)
    assertContainerRmAlwaysDropsVolumes(daemon)
  })

  test('an image engine failure is a cleanup_pending residual, retained until a later sweep', async t => {
    const warnings = quietWarnings(t)
    const daemon = fakeDaemon()
    const stateDir = stateDirFor(t)
    const { store, runId } = storeWithRun(t)
    daemon.images.set('kovo-lab-img-app-1:local', { runId, cache: false })
    writeLabRunRecord(stateDir, {
      version: 1,
      runId,
      networkName: '',
      containerNames: [],
      containerIds: [],
      volumes: [],
      images: ['kovo-lab-img-app-1:local'],
      startedAt: 1,
      updatedAt: 1,
      pid: 0,
    })
    daemon.imageRmFailure =
      'Error response from daemon: conflict: unable to delete image (engine busy)'
    const recoverer = supervisor(daemon, stateDir, RECOVERER_PID)

    const pending = await recoverer.cleanupDockerArtifacts({
      runId,
      images: ['kovo-lab-img-app-1:local'],
    })
    assert.deepEqual(pending, {
      status: 'cleanup_pending',
      volumes: [],
      images: ['kovo-lab-img-app-1:local'],
      networkName: '',
    })
    const first = await recoverer.recover(runId, store)
    assert.deepEqual(first.residual, {
      status: 'cleanup_pending',
      containers: 0,
      networks: 0,
      volumes: 0,
      images: 1,
    })
    assert.deepEqual(readLabRunRecord(stateDir, runId)?.images, ['kovo-lab-img-app-1:local'])
    assert.equal(readLabRunRecord(stateDir, runId)?.pid, 0)
    assert.ok(
      warnings.some(w => w.includes('engine busy')),
      'the engine error is surfaced, not swallowed',
    )

    daemon.imageRmFailure = null
    const second = await recoverer.recover(runId, store)
    assert.equal(second.residual, undefined)
    assert.equal(daemon.images.size, 0)
    assert.equal(readLabRunRecord(stateDir, runId), null)
    assert.deepEqual(
      await recoverer.cleanupDockerArtifacts({ runId, images: ['kovo-lab-img-app-1:local'] }),
      {
        status: 'complete',
        volumes: [],
        images: [],
        networkName: '',
      },
    )
  })

  test('a relaunch stop keeps the boot write-ahead record; a failed boot drops its empty claim', async t => {
    quietWarnings(t)
    const daemon = fakeDaemon()
    const stateDir = stateDirFor(t)
    const owner = supervisor(daemon, stateDir, CRASHED_PID)
    const runId = 'run-relaunch-1'
    owner.markBooting(runId)
    await owner.stopRun(runId)
    assert.equal(
      readLabRunRecord(stateDir, runId)?.pid,
      CRASHED_PID,
      'stray stop never drops a boot record',
    )
    owner.clearBooting(runId)
    assert.equal(readLabRunRecord(stateDir, runId), null)
  })

  test('a relaunch keeps the previous stack residual images through the new boot until drained', async t => {
    quietWarnings(t)
    const daemon = fakeDaemon()
    const stateDir = stateDirFor(t)
    const { store, runId } = storeWithRun(t)
    const owner = supervisor(daemon, stateDir, CRASHED_PID)
    const oldImage = 'kovo-lab-img-app-old:local'
    const newImage = 'kovo-lab-img-app-new:local'
    const stack = (tag: string, image: string) => {
      daemon.networks.set(`kovo-lab-net-${tag}`, runId)
      daemon.images.set(image, { runId: '', cache: false })
      return supervisedState({
        runId,
        storage: store,
        networkName: `kovo-lab-net-${tag}`,
        containerNames: [],
        volumes: [],
        builtImages: [image],
        proxyContainerName: '',
      })
    }
    owner.markBooting(runId)
    owner.registerActiveRun(runId, stack('old', oldImage))

    // Relaunch: the new boot stops the previous stack, whose (unlabelled) image removal fails.
    owner.markBooting(runId)
    daemon.imageRmFailure =
      'Error response from daemon: conflict: unable to delete image (engine busy)'
    await owner.stopRun(runId)
    assert.deepEqual(readLabRunRecord(stateDir, runId)?.images, [oldImage])
    daemon.imageRmFailure = null
    owner.registerActiveRun(runId, stack('new', newImage))
    assert.deepEqual(
      [...(readLabRunRecord(stateDir, runId)?.images ?? [])].sort(),
      [newImage, oldImage],
      'the new boot record keeps the residual next to the new stack',
    )

    await owner.stopRun(runId)
    assert.deepEqual(
      [...daemon.images.keys()],
      [],
      'the residual image is drained with the new stack',
    )
    assert.equal(readLabRunRecord(stateDir, runId), null)
  })

  test('an unreadable existing record refuses the boot instead of being overwritten', t => {
    const stateDir = stateDirFor(t)
    const owner = supervisor(fakeDaemon(), stateDir, CRASHED_PID)
    const runId = 'run-corrupt-1'
    owner.markBooting('run-seed-dir-1')
    owner.clearBooting('run-seed-dir-1')
    const path = labRunRecordPath(stateDir, runId)
    writeFileSync(path, '{not json', { mode: 0o600 })
    assert.throws(() => owner.markBooting(runId), /unreadable or untrusted recovery record/)
    assert.equal(owner.isBooting(runId), false)
    assert.ok(existsSync(path))
    assert.equal(readFileSync(path, 'utf8'), '{not json')
  })
})
