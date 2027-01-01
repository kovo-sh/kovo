/**
 * Lab crash recovery drains EVERY owned Docker resource: label listings and recovery records are
 * never truncated, removals run in argv-bounded batches, and the crash-recovery record survives
 * until cleanup is complete (rewritten with exactly the residual when a pass fails mid-drain).
 * Store-backed recovery goes through the required `LabContainerStore` port methods only.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'

import { LAB_LABELS } from '../src/server/lab-proxy.ts'
import {
  ContainerSupervisor,
  labRunRecordPath,
  writeLabRunRecord,
} from '../src/server/runtime/sandbox/container-supervisor.ts'
import type {
  LabContainerStore,
  LabRunRecord,
} from '../src/server/runtime/sandbox/container-supervisor.ts'
import { LAB_DOCKER_ARGV_BATCH_SIZE } from '../src/server/runtime/sandbox/container-supervisor-contract.ts'
import { readLabRunRecord } from './helpers/lab-run-record.ts'

interface FakeContainer {
  /** `''` = carries no lab labels, so label scans never list it. */
  runId: string
  ownerPid: string
}

interface FakeDaemon {
  containers: Map<string, FakeContainer>
  volumes: Map<string, string>
  calls: string[][]
  /** Throws for matching argv (simulated daemon/removal failure). */
  failWhen: (args: string[]) => boolean
  docker: (args: string[]) => Promise<string>
}

function fakeDaemon(): FakeDaemon {
  const daemon: FakeDaemon = {
    containers: new Map(),
    volumes: new Map(),
    calls: [],
    failWhen: () => false,
    docker: async (args: string[]) => {
      daemon.calls.push(args)
      if (daemon.failWhen(args))
        throw new Error('Cannot connect to the Docker daemon at unix:///var/run/docker.sock')
      const filter = args.find(a => a.startsWith('label=')) ?? ''
      const runFilter = filter.startsWith(`label=${LAB_LABELS.run}=`)
        ? filter.slice(`label=${LAB_LABELS.run}=`.length)
        : null
      if (args[0] === 'ps') {
        const names = [...daemon.containers.entries()]
          .filter(([, c]) => c.runId !== '' && (runFilter === null || c.runId === runFilter))
          .map(([name]) => name)
        return names.join('\n')
      }
      if (args[0] === 'volume' && args[1] === 'ls') {
        return [...daemon.volumes.entries()]
          .filter(([, runId]) => runId === runFilter)
          .map(([v]) => v)
          .join('\n')
      }
      if (args[0] === 'volume' && args[1] === 'rm') {
        for (const v of args.slice(3)) daemon.volumes.delete(v)
        return ''
      }
      if (args[0] === 'network') return ''
      if (args[0] === 'container' && args[1] === 'rm') {
        for (const name of args.slice(3)) daemon.containers.delete(name)
        return ''
      }
      if (args[0] === 'inspect') {
        const targets = args.slice(3)
        const missing = targets.find(t => !daemon.containers.has(t))
        if (missing) throw new Error(`Error: No such container: ${missing}`)
        if (args[2] === '{{.Id}}') return targets.map(t => `id-${t}`).join('\n')
        return targets
          .map(t => {
            const c = daemon.containers.get(t)
            return `${c?.runId}\t${c?.ownerPid}\t${OWNER_PID_NS}\t\t`
          })
          .join('\n')
      }
      return ''
    },
  }
  return daemon
}

function stateDirFor(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-volume-drain-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function captureWarnings(t: TestContext): string[] {
  const warnings: string[] = []
  const original = console.warn
  console.warn = (...parts: unknown[]) => {
    warnings.push(parts.join(' '))
  }
  t.after(() => {
    console.warn = original
  })
  return warnings
}

/** Same PID namespace as the fake owner labels/records, so dead owners are probed locally (not TTL-spared). */
const OWNER_PID_NS = 'pid:[4026531836]'

function supervisorFor(daemon: FakeDaemon, stateDir: string): ContainerSupervisor {
  return new ContainerSupervisor({
    docker: daemon.docker,
    stateDir,
    env: {},
    ownerPid: 4242,
    ownerPidNs: OWNER_PID_NS,
    isPidAlive: () => false,
  })
}

function crashRecord(runId: string, fields: Partial<LabRunRecord>): LabRunRecord {
  return {
    version: 1,
    runId,
    networkName: '',
    containerNames: [],
    containerIds: [],
    volumes: [],
    startedAt: 1,
    updatedAt: 1,
    pid: 999_999,
    pidNs: OWNER_PID_NS,
    ...fields,
  }
}

const names = (prefix: string, count: number): string[] =>
  Array.from({ length: count }, (_, i) => `${prefix}-${String(i).padStart(3, '0')}`)

const volumeRmCalls = (daemon: FakeDaemon): string[][] =>
  daemon.calls.filter(args => args[0] === 'volume' && args[1] === 'rm')

/** Canonical typed fake for the lab-container registry port (all members required). */
function fakeLabStore(): LabContainerStore & {
  rows: Map<string, { runId: string; containerName: string; status: string }>
} {
  const rows = new Map<string, { runId: string; containerName: string; status: string }>()
  const key = (runId: string, containerName: string) => `${runId}/${containerName}`
  return {
    rows,
    recordLabContainer(input) {
      rows.set(key(input.runId, input.containerName), {
        runId: input.runId,
        containerName: input.containerName,
        status: input.status ?? 'running',
      })
    },
    markLabContainerOrphaned(runId, containerName) {
      const row = rows.get(key(runId, containerName))
      if (row) row.status = 'orphaned'
    },
    listLabContainers(runId) {
      return [...rows.values()].filter(r => r.runId === runId)
    },
    listOrphanedLabContainers() {
      return [...rows.values()].filter(r => r.status === 'orphaned' || r.status === 'running')
    },
    deleteLabContainer(runId, containerName) {
      rows.delete(key(runId, containerName))
    },
  }
}

describe('lab recovery volume drain', () => {
  test('crash record keeps every owned name when parsed', t => {
    const stateDir = stateDirFor(t)
    writeLabRunRecord(
      stateDir,
      crashRecord('run-wide-record', {
        containerNames: names('kovo-app', 40),
        containerIds: names('cid', 40),
        volumes: names('kovo-vol', 70),
      }),
    )
    const record = readLabRunRecord(stateDir, 'run-wide-record')
    assert.equal(record?.containerNames.length, 40)
    assert.equal(record?.containerIds.length, 40)
    assert.equal(record?.volumes.length, 70)
  })

  test('recovery drains every labelled and recorded volume in argv-bounded batches', async t => {
    const warnings = captureWarnings(t)
    const stateDir = stateDirFor(t)
    const daemon = fakeDaemon()
    const runId = 'run-many-volumes'
    const labelled = names('kovo-lab-vol', 150)
    for (const v of labelled) daemon.volumes.set(v, runId)
    const recordedContainers = names('kovo-lab-app', 40)
    for (const c of recordedContainers) daemon.containers.set(c, { runId, ownerPid: '999999' })
    writeLabRunRecord(
      stateDir,
      crashRecord(runId, {
        containerNames: recordedContainers,
        volumes: [...labelled.slice(0, 40), 'kovo-lab-recorded-only'],
      }),
    )

    const result = await supervisorFor(daemon, stateDir).recover(runId)

    assert.equal(daemon.volumes.size, 0, 'no owned volume may leak past a listing cap')
    assert.equal(daemon.containers.size, 0, 'every recorded container is removed')
    assert.equal(result.volumesRemoved, 151)
    assert.equal(result.containersRemoved, 40)
    assert.equal(result.residual, null)
    const batches = volumeRmCalls(daemon)
    assert.equal(batches.length, Math.ceil(151 / LAB_DOCKER_ARGV_BATCH_SIZE))
    for (const args of batches) assert.ok(args.length - 3 <= LAB_DOCKER_ARGV_BATCH_SIZE)
    assert.equal(readLabRunRecord(stateDir, runId), null, 'record cleared once cleanup completes')
    assert.ok(
      warnings.some(w => w.includes('drained 151/151 volume(s)')),
      'multi-batch drain emits progress telemetry',
    )
  })

  test('mid-drain daemon failure retains the record with exactly the undrained volumes until a later sweep', async t => {
    const warnings = captureWarnings(t)
    const stateDir = stateDirFor(t)
    const daemon = fakeDaemon()
    const runId = 'run-mid-drain'
    const owned = names('kovo-lab-vol', 150)
    for (const v of owned) daemon.volumes.set(v, runId)
    writeLabRunRecord(stateDir, crashRecord(runId, { volumes: owned.slice(0, 10) }))

    let volumeRms = 0
    daemon.failWhen = args => args[0] === 'volume' && args[1] === 'rm' && ++volumeRms > 1
    const first = await supervisorFor(daemon, stateDir).recover(runId)

    assert.equal(first.volumesRemoved, LAB_DOCKER_ARGV_BATCH_SIZE)
    assert.equal(daemon.volumes.size, 150 - LAB_DOCKER_ARGV_BATCH_SIZE)
    assert.deepEqual(first.residual, {
      status: 'cleanup_pending',
      images: 0,
      containers: 0,
      networks: 0,
      volumes: 150 - LAB_DOCKER_ARGV_BATCH_SIZE,
    })
    const retained = readLabRunRecord(stateDir, runId)
    assert.ok(retained, 'record survives an incomplete drain')
    assert.deepEqual([...(retained?.volumes ?? [])].sort(), [...daemon.volumes.keys()].sort())
    assert.equal(
      retained?.pid,
      0,
      'residual record carries no live owner so any later sweep reclaims it',
    )
    assert.ok(warnings.some(w => w.includes('cleanup incomplete; retaining recovery record')))

    daemon.failWhen = () => false
    daemon.volumes.clear()
    const sweep = await supervisorFor(daemon, stateDir).recoverAll()

    assert.equal(sweep.length, 1)
    assert.equal(sweep[0]?.runId, runId)
    assert.equal(
      sweep[0]?.volumesRemoved,
      150 - LAB_DOCKER_ARGV_BATCH_SIZE,
      'resumed from the residual record alone',
    )
    assert.equal(readLabRunRecord(stateDir, runId), null, 'record cleared only after completion')
  })

  test('an undeletable container keeps the record until a later sweep removes it', async t => {
    captureWarnings(t)
    const stateDir = stateDirFor(t)
    const daemon = fakeDaemon()
    const runId = 'run-stuck-container'
    const recorded = names('kovo-lab-app', 40)
    for (const c of recorded) daemon.containers.set(c, { runId, ownerPid: '999999' })
    writeLabRunRecord(stateDir, crashRecord(runId, { containerNames: recorded }))
    const stuck = recorded[37] ?? ''
    daemon.failWhen = args => args[0] === 'container' && args[1] === 'rm' && args.includes(stuck)

    const first = await supervisorFor(daemon, stateDir).recover(runId)
    assert.equal(first.containersRemoved, 39)
    assert.deepEqual(readLabRunRecord(stateDir, runId)?.containerNames, [stuck])

    daemon.failWhen = () => false
    const second = await supervisorFor(daemon, stateDir).recover(runId)
    assert.equal(second.containersRemoved, 1)
    assert.equal(daemon.containers.size, 0)
    assert.equal(readLabRunRecord(stateDir, runId), null)
  })

  test('failed label listing keeps the record because completion is unprovable', async t => {
    captureWarnings(t)
    const stateDir = stateDirFor(t)
    const daemon = fakeDaemon()
    const runId = 'run-listing-down'
    writeLabRunRecord(stateDir, crashRecord(runId, {}))
    daemon.failWhen = args => args[0] === 'volume' && args[1] === 'ls'

    const result = await supervisorFor(daemon, stateDir).recover(runId)
    assert.deepEqual(result.residual, {
      status: 'cleanup_pending',
      images: 0,
      containers: 0,
      networks: 0,
      volumes: 0,
    })
    assert.ok(readLabRunRecord(stateDir, runId))
  })

  test('an unreadable recovery record is left in place rather than deleted', async t => {
    const warnings = captureWarnings(t)
    const stateDir = stateDirFor(t)
    const runId = 'run-corrupt-record'
    writeLabRunRecord(stateDir, crashRecord(runId, {}))
    const recordPath = labRunRecordPath(stateDir, runId)
    writeFileSync(recordPath, '{"version":1,"runId":', { mode: 0o600 })

    await supervisorFor(fakeDaemon(), stateDir).recover(runId)
    assert.equal(existsSync(recordPath), true)
    assert.ok(
      warnings.some(w => w.includes('recovery record unreadable or untrusted; left in place')),
    )
  })

  test('startup sweep inspects every lab container and recovers every orphaned run', async t => {
    captureWarnings(t)
    const stateDir = stateDirFor(t)
    const daemon = fakeDaemon()
    const runIds = names('run-orphan', 70)
    for (const runId of runIds) {
      daemon.containers.set(`kovo-lab-${runId}`, { runId, ownerPid: '999999' })
      daemon.volumes.set(`kovo-vol-${runId}`, runId)
    }

    const results = await supervisorFor(daemon, stateDir).recoverAll()

    assert.equal(results.length, 70, 'no per-sweep run cap')
    assert.equal(daemon.containers.size, 0)
    assert.equal(daemon.volumes.size, 0)
    const labelInspects = daemon.calls.filter(
      args => args[0] === 'inspect' && args[2] !== '{{.Id}}',
    )
    assert.equal(labelInspects.length, Math.ceil(70 / LAB_DOCKER_ARGV_BATCH_SIZE))
    for (const args of labelInspects) assert.ok(args.length - 3 <= LAB_DOCKER_ARGV_BATCH_SIZE)
  })

  test('store-backed recovery discovers and deletes rows through the required port methods', async t => {
    captureWarnings(t)
    const stateDir = stateDirFor(t)
    const daemon = fakeDaemon()
    const store = fakeLabStore()
    const runId = 'run-store-only'
    const owned = names('kovo-lab-app', 40)
    // Unlabelled in Docker, so only the registry port (listOrphanedLabContainers) can surface the run.
    for (const c of owned) {
      daemon.containers.set(c, { runId: '', ownerPid: '' })
      store.recordLabContainer({ runId, containerName: c, status: 'orphaned' })
    }

    const results = await supervisorFor(daemon, stateDir).recoverAll(store)

    assert.ok(results.some(r => r.runId === runId && r.containersRemoved === 40))
    assert.equal(daemon.containers.size, 0)
    assert.equal(
      store.rows.size,
      0,
      'rows deleted via deleteLabContainer once Docker removal succeeds',
    )
  })
})
