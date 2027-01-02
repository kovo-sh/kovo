/**
 * `cleanupDockerArtifacts` retains its own `cleanup_pending` residual (pmr-22ca8ca5bf8e): a caller that drops
 * the returned residual (boot failure, launch failure, patch-swap failure) can no longer leak an unlabelled
 * built image, volume, or network. A booting run keeps it (plus carried-forward resources) in its write-ahead
 * record, which the end of the boot disowns for `recoverAll`; an active run tracks it in state for teardown.
 */
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import type { Server } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { labRunIds } from '../src/server/core/ids/lab-ids.ts'
import {
  ContainerSupervisor,
  writeLabRunRecord,
} from '../src/server/runtime/sandbox/container-supervisor.ts'
import { LabRunner } from '../src/server/lab-runner.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { withEnv } from './helpers/with-env.ts'
import { noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { readLabRunRecord } from './helpers/lab-run-record.ts'
import { clearBooting, markBooting, putUp, type PlainStack } from './helpers/lab-states.ts'

const OWNER_PID = 5_001
const IMAGE = 'kovo-lab-img-app-1:local'

interface Daemon {
  images: Set<string>
  volumes: Set<string>
  busy: boolean
  docker: (args: string[]) => Promise<string>
}

function daemon(): Daemon {
  const d: Daemon = {
    images: new Set(),
    volumes: new Set(),
    busy: true,
    docker: async args => {
      const [verb, sub] = args
      if (verb === 'image' && sub === 'inspect') {
        if (!d.images.has(args.at(-1) ?? '')) throw new Error('Error: No such image')
        return '<no value>\n'
      }
      const engineBusy = (): never => {
        throw new Error('Error response from daemon: conflict (engine busy)')
      }
      if (verb === 'image' && sub === 'rm') {
        if (d.busy) engineBusy()
        d.images.delete(args.at(-1) ?? '')
      }
      if (verb === 'volume' && sub === 'rm') {
        if (d.busy) engineBusy()
        for (const v of args.slice(3)) d.volumes.delete(v)
      }
      return ''
    },
  }
  return d
}

function setup(t: TestContext): { d: Daemon; stateDir: string; sup: ContainerSupervisor } {
  t.mock.method(console, 'warn', () => undefined)
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-artifact-residual-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const d = daemon()
  const sup = new ContainerSupervisor({
    docker: d.docker,
    stateDir,
    env: {},
    ownerPid: OWNER_PID,
    ownerPidNs: null,
    ownerStartTime: null,
    isPidAlive: pid => pid === OWNER_PID,
    readPidStartTime: () => null,
  })
  return { d, stateDir, sup }
}

function activeState(runId: string): PlainStack {
  const forwarder = new EventEmitter() as unknown as Server
  Object.assign(forwarder, { close: (cb: () => void) => cb() })
  return {
    handle: {
      targetId: `${runId}:app`,
      runId,
      networkName: '',
      containerName: '',
      containerNames: [],
      containerIp: '10.0.0.2',
      imageName: '',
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
    builtImages: [],
    containerNames: [],
    containerIds: [],
    volumes: [],
    forwarder,
    proxyContainerName: '',
    proxyDir: '',
  }
}

describe('cleanupDockerArtifacts retains its residual (no caller can leak it)', () => {
  test('a failed boot keeps the residual and carried-forward resources, disowned for recoverAll', async t => {
    const { d, stateDir, sup } = setup(t)
    const runId = 'run-boot-fail-1'
    writeLabRunRecord(stateDir, {
      version: 1,
      runId,
      networkName: '',
      containerNames: [],
      containerIds: [],
      volumes: ['kovo-lab-data-prior'],
      startedAt: 1,
      updatedAt: 1,
      pid: 0,
    })
    d.volumes.add('kovo-lab-data-prior')
    d.images.add(IMAGE)
    markBooting(sup, runId)
    // The boot-failure path: the caller ignores the returned residual.
    await sup.cleanupDockerArtifacts({ runId, images: [IMAGE] })
    const booting = readLabRunRecord(stateDir, runId)
    assert.deepEqual(booting?.images, [IMAGE], 'the unlabelled built image is recorded')
    assert.deepEqual(booting?.volumes, ['kovo-lab-data-prior'], 'carried-forward resources survive')
    assert.equal(booting?.pid, OWNER_PID, 'the write-ahead record stays owned while booting')

    await clearBooting(sup, runId)
    assert.equal(
      readLabRunRecord(stateDir, runId)?.pid,
      0,
      'a non-empty failed-boot record is disowned',
    )

    d.busy = false
    const [result] = await sup.recoverAll()
    assert.equal(result?.runId, runId)
    assert.equal(d.images.size, 0)
    assert.equal(d.volumes.size, 0)
    assert.equal(readLabRunRecord(stateDir, runId), null)
  })

  test('an active run tracks a launch/swap residual in state so teardown reaps it', async t => {
    const { d, stateDir, sup } = setup(t)
    const runId = 'run-swap-fail-1'
    putUp(sup, runId, activeState(runId))
    d.images.add(IMAGE)
    d.volumes.add('kovo-lab-data-next')
    await sup.cleanupDockerArtifacts({ runId, volumes: ['kovo-lab-data-next'], images: [IMAGE] })
    assert.deepEqual(sup.getActiveRun(labRunIds.of(runId))?.builtImages, [IMAGE])
    assert.deepEqual(sup.getActiveRun(labRunIds.of(runId))?.volumes, ['kovo-lab-data-next'])
    assert.deepEqual(readLabRunRecord(stateDir, runId)?.images, [IMAGE])

    d.busy = false
    await sup.stopRun(runId)
    assert.equal(d.images.size, 0)
    assert.equal(d.volumes.size, 0)
    assert.equal(readLabRunRecord(stateDir, runId), null)
  })

  test('a failed LabRunner boot keeps a retained network and carried-forward volume on record', async t => {
    t.mock.method(console, 'warn', () => undefined)
    // Short base: the boot binds run-scoped AF_UNIX sensor sockets in TMPDIR (`sun_path` is 108 bytes).
    const workspace = mkdtempSync('/tmp/kovo-arb-')
    const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', TMPDIR: workspace })
    t.after(() => {
      env[Symbol.dispose]()
      rmSync(workspace, { recursive: true, force: true })
    })
    const repoDir = join(workspace, 'repo')
    mkdirSync(repoDir)
    writeFileSync(join(repoDir, 'server.js'), 'module.exports = {}\n')
    const stateDir = join(workspace, 'state')
    const runId = 'run-boot-net-left-1'
    let createdNetwork = ''
    const docker: DockerRunner = async args => {
      if (args.includes('{{json .Config.OnBuild}}')) return 'null\n' // ONBUILD veto: local base, no triggers
      if (args[0] === 'network' && args[1] === 'create') createdNetwork = args.at(-1) ?? ''
      if (args[0] === 'run') throw new Error('fake container run failure')
      if (args[0] === 'network' && args[1] === 'rm')
        throw new Error('Error: network has active endpoints')
      return ''
    }
    const runner = new LabRunner({ listSqliteFiles: noSqliteSearch, docker, stateDir })
    writeLabRunRecord(stateDir, {
      version: 1,
      runId,
      networkName: '',
      containerNames: [],
      containerIds: [],
      volumes: ['kovo-lab-data-prior'],
      startedAt: 1,
      updatedAt: 1,
      pid: 0,
    })
    await assert.rejects(
      runner.startLabTarget({
        runId,
        environment: 'local-lab',
        repoDir,
        labConfig: {
          enabled: true,
          image: 'node:24-bookworm-slim',
          startCommand: 'node /app/server.js',
          internalPort: 8080,
          healthPath: '/health',
        },
      }),
      /fake container run failure/,
    )
    const record = readLabRunRecord(stateDir, runId)
    assert.ok(createdNetwork.startsWith('kovo-lab-'), 'the boot created its bridge network')
    assert.equal(record?.networkName, createdNetwork, 'the retained network stays on record')
    assert.deepEqual(record?.volumes, ['kovo-lab-data-prior'], 'carried-forward resources survive')
    assert.equal(record?.pid, 0, 'disowned so recoverAll reclaims it')
  })
})

describe('an orphan-container sweep that proves nothing never deletes the recovery record', () => {
  /** Engine holding one run-labelled container the live state never named. */
  function strayEngine(t: TestContext) {
    const { d, stateDir } = setup(t)
    d.busy = false
    const engine = { strays: new Set(['aaaaaaaaaaaa']), listing: '', rm: '' }
    const run = async (args: string[]): Promise<string> => {
      if (args[0] === 'ps') {
        if (engine.listing) throw new Error(engine.listing)
        return [...engine.strays].join('\n')
      }
      if (args[0] === 'container' && args[1] === 'rm') {
        if (engine.rm) throw new Error(engine.rm)
        for (const id of args.slice(3)) engine.strays.delete(id)
      }
      return d.docker(args)
    }
    const owner = new ContainerSupervisor({
      docker: run,
      stateDir,
      env: {},
      ownerPid: OWNER_PID,
      ownerPidNs: null,
      ownerStartTime: null,
      isPidAlive: pid => pid === OWNER_PID,
      readPidStartTime: () => null,
    })
    return { engine, stateDir, owner }
  }

  for (const [failure, text] of [
    ['error', 'Cannot connect to the Docker daemon'],
    ['denied', 'Error response from daemon: 403 Forbidden'],
  ] as const) {
    test(`stopRun keeps the record when the container listing is ${failure}`, async t => {
      const { engine, stateDir, owner } = strayEngine(t)
      const runId = `run-sweep-${failure}`
      putUp(owner, runId, activeState(runId))
      engine.listing = text
      assert.deepEqual(await owner.sweepOrphanContainersForRun(runId), {
        kind: 'unproven',
        failure,
      })
      await owner.stopRun(runId)
      assert.equal(readLabRunRecord(stateDir, runId)?.pid, 0, 'kept and disowned for recoverAll')

      engine.listing = ''
      await owner.recoverAll()
      assert.equal(engine.strays.size, 0, 'the retained record leads recovery to the stray')
      assert.equal(readLabRunRecord(stateDir, runId), null)
    })
  }

  test('stopRun names a stray container the engine would not remove', async t => {
    const { engine, stateDir, owner } = strayEngine(t)
    const runId = 'run-sweep-retained'
    putUp(owner, runId, activeState(runId))
    engine.rm = 'Error response from daemon: engine wedged'
    await owner.stopRun(runId)
    assert.deepEqual(readLabRunRecord(stateDir, runId)?.containerNames, ['aaaaaaaaaaaa'])
  })

  test('a failed boot names the stray it could not remove in its disowned record', async t => {
    const { engine, stateDir, owner } = strayEngine(t)
    const runId = 'run-sweep-boot'
    markBooting(owner, runId)
    engine.rm = 'Error response from daemon: engine wedged'
    await owner.sweepFailedBoot(runId)
    await clearBooting(owner, runId)
    const record = readLabRunRecord(stateDir, runId)
    assert.deepEqual(record?.containerNames, ['aaaaaaaaaaaa'])
    assert.equal(record?.pid, 0)
  })

  test('clean twin: a proven sweep removes the stray and the record', async t => {
    const { engine, stateDir, owner } = strayEngine(t)
    const runId = 'run-sweep-clean'
    putUp(owner, runId, activeState(runId))
    await owner.stopRun(runId)
    assert.equal(engine.strays.size, 0)
    assert.equal(readLabRunRecord(stateDir, runId), null)
  })
})
