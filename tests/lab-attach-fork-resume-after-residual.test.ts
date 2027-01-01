/**
 * An attach-only run (no registered lab, never booting) resumed after an earlier cleanup left a disowned (pid 0)
 * residual record: its fork clones are claimed at once, the residual stays recorded for recovery throughout, and a
 * record another process owns is still refused.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { createForkCloneVolume } from '../src/server/runtime/lab/lab-attach-fork-launch.ts'
import type { AttachForkVolumeClone } from '../src/server/runtime/lab/lab-attach-fork-launch.ts'
import {
  ContainerSupervisor,
  writeLabRunRecord,
} from '../src/server/runtime/sandbox/container-supervisor.ts'
import { readLabRunRecord } from './helpers/lab-run-record.ts'
import { clonedOrThrow } from './helpers/volume-clone-results.ts'

const RUN = 'run-attach-resume'
const PID = 4242
const PID_NS = 'pid:[4026531836]'
const RESIDUAL = 'vol-residual'
const CLONE = 'vol-clone'

function harness(t: TestContext) {
  t.mock.method(console, 'warn', () => undefined)
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-attach-resume-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const busy = new Set<string>()
  const created: string[] = []
  const docker = async (args: string[]): Promise<string> => {
    if (args[1] === 'rm' && args.some(a => busy.has(a))) throw new Error('volume is in use')
    if (args[0] === 'volume' && args[1] === 'create') created.push(String(args.at(-1)))
    return ''
  }
  /** A process sharing the state dir; every pid is alive, so only a disowned record is free to take. */
  const processOf = (ownerPid: number) =>
    new ContainerSupervisor({
      docker,
      stateDir,
      env: {},
      ownerPid,
      ownerPidNs: PID_NS,
      ownerStartTime: '777',
      isPidAlive: () => true,
      readPidStartTime: () => '777',
    })
  const supervisor = processOf(PID)
  const launchClone = async (): Promise<void> => {
    const into = {
      kind: 'volume' as const,
      volumeName: CLONE,
      volumeNonce: '',
      dataDir: '/data',
      baselineVolume: null,
      user: '1000:1000',
    }
    const clones: AttachForkVolumeClone[] = []
    const signal = new AbortController().signal
    clonedOrThrow(
      await createForkCloneVolume({ docker, supervisor }, { runId: RUN, into }, clones, signal),
    )
  }
  const record = () => readLabRunRecord(stateDir, RUN)
  return { stateDir, busy, created, processOf, supervisor, launchClone, record }
}

/** Leaves the run's record as a failed artifact cleanup does: disowned, naming the volume the engine kept. */
async function leaveResidual(h: ReturnType<typeof harness>): Promise<void> {
  h.busy.add(RESIDUAL)
  await h.supervisor.cleanupDockerArtifacts({ runId: RUN, volumes: [RESIDUAL] })
  assert.deepEqual([h.record()?.pid, h.record()?.volumes], [0, [RESIDUAL]])
}

describe('an attach-only run resumed over a disowned residual record', () => {
  test('claims its fork clone and carries the residual forward under this owner', async t => {
    const h = harness(t)
    await leaveResidual(h)
    await h.launchClone()
    assert.deepEqual(h.created, [CLONE])
    assert.deepEqual([h.record()?.pid, h.record()?.volumes], [PID, [RESIDUAL, CLONE]])
    assert.deepEqual(await h.processOf(PID + 1).recoverAll(), [], 'a sibling spares the live fork')
    h.supervisor.releaseArtifact(RUN, { kind: 'volume', name: CLONE, scope: 'fork' }, 'removed')
  })

  test('its last release disowns the residual again, so a sibling process recovers it', async t => {
    const h = harness(t)
    await leaveResidual(h)
    await h.launchClone()
    h.supervisor.releaseArtifact(RUN, { kind: 'volume', name: CLONE, scope: 'fork' }, 'removed')
    assert.deepEqual([h.record()?.pid, h.record()?.volumes], [0, [RESIDUAL]])
    h.busy.clear()
    await h.processOf(PID + 1).recoverAll()
    assert.equal(h.record(), null)
  })

  for (const [why, owner] of Object.entries({
    'a live foreign pid': { pid: PID + 1, pidNs: PID_NS },
    'the same pid in a foreign namespace': { pid: PID, pidNs: 'pid:[1]' },
  }))
    test(`clean twin: a record owned by ${why} is refused before any volume is made`, async t => {
      const h = harness(t)
      const body = { networkName: '', containerNames: [], containerIds: [], volumes: ['theirs'] }
      const stamp = { version: 1 as const, runId: RUN, startedAt: 1, updatedAt: 1 }
      writeLabRunRecord(h.stateDir, { ...stamp, ...body, ...owner })
      await assert.rejects(h.launchClone(), /owned by pid/)
      assert.deepEqual(h.created, [])
      assert.ok(!h.supervisor.hasOwnedArtifacts(RUN))
      assert.deepEqual([h.record()?.pid, h.record()?.volumes], [owner.pid, ['theirs']])
    })
})
