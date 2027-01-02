/**
 * Kovo is killed while the supervisor changes its memory, the record of the run on the disk and Docker one after the other. After
 * every stop the recovery of the next start runs, and then neither Docker nor the disk may hold anything of the run.
 */
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import fs, { mkdirSync, mkdtempSync, readdirSync, rmSync } from 'node:fs'
import type { Server } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { LAB_VM_DIR_PREFIX } from '../src/server/runtime/sandbox/container-supervisor-contract.ts'
import type {
  RunArtifact,
  VmProcessTable,
} from '../src/server/runtime/sandbox/container-supervisor-contract.ts'
import {
  ContainerSupervisor,
  writeLabRunRecord,
} from '../src/server/runtime/sandbox/container-supervisor.ts'
import { KillSwitch } from './helpers/kill-switch.ts'
import { clearBooting, markBooting, putUp, type PlainStack } from './helpers/lab-states.ts'
import { trackedEngine } from './helpers/tracked-engine.ts'

const RUN = 'run-killed-a'
const PID_NS = 'pid:[4026531836]'
const LIVE_APP = 'a'.repeat(64)
const LABELS = ['--label', 'dev.kovo.lab=1', '--label', `dev.kovo.run=${RUN}`] as const
const noProcesses: VmProcessTable = {
  ...{ pids: () => [], cmdline: () => '', identity: () => null, killGroup: () => {} },
}

/** One computer: its Docker, its disk, and the processes of Kovo that come one after the other. */
function computer(t: TestContext, kill: KillSwitch) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-crash-record-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [stateDir, scratch] = [join(root, 'state'), join(root, 'scratch')]
  mkdirSync(scratch)
  const engine = trackedEngine(kill)
  engine.hasLive(LIVE_APP)
  const start = (ownerPid: number): ContainerSupervisor => {
    const supervisor = new ContainerSupervisor({
      ...{ docker: engine.docker, stateDir, env: {}, ownerPid, ownerPidNs: PID_NS },
      ...{ ownerStartTime: null, isPidAlive: () => false, readPidStartTime: () => null },
      vmProcesses: noProcesses,
    })
    supervisor.reapSyncAll = () => {} // a killed process runs no exit pass, and this test none at its end
    return supervisor
  }
  const records = () => (fs.existsSync(stateDir) ? readdirSync(stateDir) : [])
  return {
    ...{ root, stateDir, scratch, engine, start },
    /** What the run still has, also as a record that a later start would read again. */
    left: () => [
      ...engine.left(),
      ...readdirSync(scratch).map(name => `folder ${name}`),
      ...records()
        .filter(name => name.endsWith('.json'))
        .map(name => `record ${name}`),
    ],
    halfWritten: () => records().filter(name => name.endsWith('.tmp')),
  }
}
type Computer = ReturnType<typeof computer>
type Work = (on: Computer, supervisor: ContainerSupervisor) => Promise<unknown>

/** Kills `work` before each of its steps in turn and starts Kovo again. The last stop comes after all of them. */
async function stopsOf(t: TestContext, prepare: (on: Computer) => void, work: Work) {
  t.mock.method(console, 'warn', () => {})
  const kill = new KillSwitch(t)
  const stops: { after: string; atStop: number; left: string[]; halfWritten: string[] }[] = []
  for (let at = 0; ; at++) {
    const on = computer(t, kill)
    prepare(on)
    const supervisor = on.start(4_001)
    const { wasKilled, after } = await kill.run(on.root, at, () => work(on, supervisor))
    const atStop = on.left().length
    await on.start(4_002).recoverAll()
    stops.push({ after, atStop, left: on.left(), halfWritten: on.halfWritten() })
    if (!wasKilled) break
  }
  t.diagnostic(`${stops.length - 1} stops`)
  return stops
}
const unrepaired = (stops: Awaited<ReturnType<typeof stopsOf>>) =>
  stops.filter(({ left }) => left.length > 0).map(({ after, left }) => ({ after, left }))

interface Thing {
  readonly artifact: RunArtifact
  readonly make: (on: Computer) => Promise<unknown> | void
  readonly remove: (on: Computer, supervisor: ContainerSupervisor) => Promise<unknown> | void
}
const scope = 'fork'
const folder = (on: Computer, name: string) => join(on.scratch, name)
const folders = (...names: string[]): Pick<Thing, 'make' | 'remove'> => ({
  make: on => names.forEach(name => mkdirSync(folder(on, name))),
  remove: on => names.forEach(name => fs.rmSync(folder(on, name), { recursive: true })),
})
/** Every kind of thing a run can claim: how it is made after the claim, and removed before the release. */
const THINGS: Record<RunArtifact['kind'], (on: Computer) => Thing> = {
  container: () => ({
    artifact: { kind: 'container', name: 'app-1', scope },
    make: on => on.engine.docker(['run', '-d', '--name', 'app-1', ...LABELS, 'image']),
    remove: (_, supervisor) => supervisor.removeContainerOutcome(undefined, RUN, 'app-1'),
  }),
  volume: () => ({
    artifact: { kind: 'volume', name: 'data-1', scope },
    make: on => on.engine.docker(['volume', 'create', ...LABELS, 'data-1']),
    remove: (_, supervisor) => supervisor.drainVolumes(RUN, ['data-1'], new Set()),
  }),
  fork_network: () => ({
    artifact: { kind: 'fork_network', name: 'net-1', scope },
    make: on => on.engine.docker(['network', 'create', ...LABELS, 'net-1']),
    remove: (_, supervisor) => supervisor.drainNetworks(['net-1'], new Set()),
  }),
  image: () => ({
    artifact: { kind: 'image', name: 'image-1', scope },
    make: on => on.engine.docker(['commit', 'app-1', 'image-1']),
    remove: (_, supervisor) => supervisor.drainImages(RUN, ['image-1'], new Set()),
  }),
  paused_container: () => ({
    artifact: { kind: 'paused_container', containerId: LIVE_APP, scope },
    make: on => on.engine.docker(['pause', LIVE_APP]),
    remove: on => on.engine.docker(['unpause', LIVE_APP]),
  }),
  proxy_dir: on => ({
    artifact: { kind: 'proxy_dir', path: folder(on, 'kovo-lab-proxy-1'), scope },
    ...folders('kovo-lab-proxy-1'),
  }),
  left_dir: on => ({
    artifact: { kind: 'left_dir', path: folder(on, 'kovo-lab-repo-1'), scope },
    ...folders('kovo-lab-repo-1'),
  }),
  vm_template: on => ({
    artifact: { kind: 'vm_template', templateDir: folder(on, `${LAB_VM_DIR_PREFIX}t`), scope },
    ...folders(`${LAB_VM_DIR_PREFIX}t`),
  }),
  vm_clone: on => ({
    artifact: {
      ...{ kind: 'vm_clone', vmToken: 'b'.repeat(32), scope },
      overlayDir: folder(on, `${LAB_VM_DIR_PREFIX}o`),
      socketDir: folder(on, `${LAB_VM_DIR_PREFIX}s`),
    },
    ...folders(`${LAB_VM_DIR_PREFIX}o`, `${LAB_VM_DIR_PREFIX}s`),
  }),
}

describe('Kovo is killed between a claim, its thing and its release', () => {
  const halfWritten: string[] = []
  for (const [kind, thingOn] of Object.entries(THINGS))
    test(`${kind}: the next start removes what is there, and the record`, async t => {
      const stops = await stopsOf(
        t,
        () => {},
        async (on, supervisor) => {
          const { artifact, make, remove } = thingOn(on)
          supervisor.claimArtifact(RUN, artifact)
          await make(on)
          // A second claim beside it: the release then writes a smaller record instead of removing it.
          const other = { kind: 'volume', name: 'other', scope } as const
          supervisor.claimArtifact(RUN, other)
          await remove(on, supervisor)
          supervisor.releaseArtifact(RUN, artifact, 'removed')
          supervisor.releaseArtifact(RUN, other, 'removed')
        },
      )
      assert.ok(stops.length > 6, 'the claims, the release and the removal of the record are steps')
      assert.ok(
        stops.some(({ atStop }) => atStop > 1),
        'some stop leaves the thing and its record',
      )
      assert.deepEqual(unrepaired(stops), [])
      for (const stop of stops)
        for (const _ of stop.halfWritten) halfWritten.push(`${kind}: after ${stop.after}`)
    })

  test('a start removes a record that was only half written', () => {
    assert.equal(halfWritten.length, 0, `${halfWritten.length} stops leave a .tmp file for good`)
  })
})

describe('Kovo is killed while a lab comes up over what an earlier one left', () => {
  const FORK_VOLUME = { kind: 'volume', name: 'fork-data', scope } as const

  /** The record of a stack whose removal Docker refused. None of its things carries the name of the run. */
  function leftBefore(on: Computer): void {
    for (const argv of [
      ['commit', 'x', 'old-image'],
      ['volume', 'create', 'old-data'],
      ['network', 'create', 'old-net'],
      ['pause', LIVE_APP],
    ])
      void on.engine.docker(argv)
    const old = [`${LAB_VM_DIR_PREFIX}o`, `${LAB_VM_DIR_PREFIX}s`, 'kovo-lab-repo-old']
    for (const name of old) mkdirSync(folder(on, name))
    const [overlayDir = '', socketDir = '', leftDir = ''] = old.map(name => folder(on, name))
    writeLabRunRecord(on.stateDir, {
      ...{ version: 1, runId: RUN, pid: 0, startedAt: 1, updatedAt: 1, networkName: '' },
      ...{ containerNames: [], containerIds: [], volumes: ['old-data'], images: ['old-image'] },
      ...{ forkNetworks: ['old-net'], pausedContainers: [LIVE_APP], leftDirs: [leftDir] },
      vmClones: [{ vmToken: 'b'.repeat(32), overlayDir, socketDir, pidNs: PID_NS }],
    })
  }

  function stack(on: Computer): PlainStack {
    const sanitizedRepoDir = folder(on, 'kovo-lab-repo-new')
    return {
      handle: {
        ...{ targetId: `${RUN}:app`, runId: RUN, networkName: 'new-net', containerName: 'app-1' },
        ...{ containerNames: ['app-1'], containerIp: '10.0.0.2', imageName: '', baseUrls: {} },
        ...{ origin: 'http://127.0.0.1:1', hostPort: 1, internalPort: 8080, healthPath: '/' },
        ...{ sanitizedRepoDir, seededPersonas: [], startedAt: 1, stop: async () => undefined },
      },
      ...{
        labConfig: {},
        primaryService: { name: 'app' },
        containerIds: [],
        volumes: ['new-data'],
      },
      ...{ builtImages: ['new-image'], containerNames: ['app-1'], proxyContainerName: '' },
      ...{ proxyDir: '', forwarder: new EventEmitter() as unknown as Server },
    }
  }

  test('the next start removes both', async t => {
    const stops = await stopsOf(t, leftBefore, async (on, supervisor) => {
      const { docker } = on.engine
      markBooting(supervisor, RUN)
      await docker(['network', 'create', ...LABELS, 'new-net'])
      await docker(['volume', 'create', ...LABELS, 'new-data'])
      await docker(['image', 'create', ...LABELS, 'new-image'])
      supervisor.claimArtifact(RUN, { kind: 'container', name: 'app-1', scope: 'base' })
      await docker(['run', '-d', '--name', 'app-1', ...LABELS, 'new-image'])
      supervisor.claimArtifact(RUN, FORK_VOLUME)
      await docker(['volume', 'create', 'fork-data'])
      putUp(supervisor, RUN, stack(on))
      await clearBooting(supervisor, RUN)
      await supervisor.drainVolumes(RUN, ['fork-data'], new Set())
      supervisor.releaseArtifact(RUN, FORK_VOLUME, 'removed')
    })
    assert.ok(stops.length > 14)
    assert.deepEqual(unrepaired(stops), [])
  })
})
