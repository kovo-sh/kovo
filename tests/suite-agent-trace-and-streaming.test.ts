/**
 * Browser/worker pool lifecycle and SSE streaming suite.
 *
 * Consolidates former per-ticket t1 files (run-deletion drain safety
 * and warm-pool ownership labels, SSE stream cancellation). Each former file lives in its own `describe`
 * block with its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { eventsResponse } from '../src/routes/api.runs.$runId.events.ts'
import {
  commitFinalReport,
  drainPendingOob,
  isDeletedRunRaceError,
  isOobDrainActive,
  scheduleFinalReport,
} from '../src/server/orchestration/assignments/oob-drain.ts'
import type {
  FinalizeHost,
  FinalizeStore,
  OobDrainRelay,
  OobDrainResult,
} from '../src/server/orchestration/assignments/oob-drain.ts'
import {
  isOwnerPidAlive,
  LinuxWorkerBackend,
  WarmWorkerPool,
  WORKER_OWNER_PID_LABEL,
  WORKER_POOL_INSTANCE_LABEL,
  workerContainerCreateArgs,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import type { DockerRunner } from '../src/server/runtime/sandbox/worker-backend.ts'
import { deleteRunWithActiveGuard, store } from '../src/server/store.ts'
import { RunNotFoundError } from '../src/server/core/ports/oob-drain.ts'
import { makeDeleteControls } from './helpers/delete-controls.ts'
import type { Run } from '../src/server/store.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

// Consolidated from tests/t1-browser-pool-warm.test.ts.
describe('run-deletion drain safety and warm-pool ownership', () => {
  /**
   * Tier 1 regression tests for CLAUDE_AUDIT H-30 and H-31:
   *   - H-30: Deleting a run mid-OOB-drain or mid-finalize never emits an unhandled rejection,
   *           while genuine unexpected storage bugs are not swallowed.
   *   - H-31: Warm-pool & worker containers carry kovo.owner_pid + kovo.pool_instance labels and
   *           removeStaleCreated()/removeInactive() never reap containers owned by a live PID.
   */

  // ============================================================================
  // H-30: Run deletion mid-OOB-drain / mid-finalize without unhandled rejections
  // ============================================================================

  function waitMicrotasks(ms = 30): Promise<void> {
    return new Promise(resolve => setTimeout(resolve, ms))
  }

  describe('H-30: run deletion mid-OOB-drain / finalize safety', () => {
    test('deleting a run mid-OOB-drain emits zero unhandled rejections and clears drain state', async (t: TestContext) => {
      const unhandled: unknown[] = []
      const onUnhandled = (reason: unknown) => { unhandled.push(reason) }
      process.on('unhandledRejection', onUnhandled)
      t.after(() => process.off('unhandledRejection', onUnhandled))

      const { storage } = makeStore(t, 'kovo-h30-delete-mid-drain-')
      const { runId } = await setupApprovedRun(storage, { seeds: ['https://h30.fixture.test'], tier: 3, environment: 'public' })
      storage.updateRun(runId, { phase: 'verification', status: 'running' })
      const run = storage.run(runId)

      let resolveDrain!: (res: OobDrainResult) => void
      const drainPromise = new Promise<OobDrainResult>(resolve => { resolveDrain = resolve })
      const errors: unknown[] = []

      const host: FinalizeHost = {
        storage,
        relay: {
          pending: () => [{ id: 'sub-1' }],
          promoteLate: () => [],
        },
        draining: new Set(),
        lastDrain: new Map(),
        drain: () => drainPromise,
        onError: err => errors.push(err),
      }

      scheduleFinalReport(host, run)
      assert.equal(host.draining.has(runId), true)
      assert.equal(isOobDrainActive(runId), true)

      // Delete the run while OOB drain is still in flight.
      const deleted = storage.deleteRun(runId)
      assert.equal(deleted.deleted, true)

      // Resolve the deferred drain AFTER the run row is gone.
      resolveDrain({ kind: 'timed_out', remainingSubscriptions: 1, oobDrainMs: 25, promotedLate: 0, remaining: 1 })
      await waitMicrotasks(40)

      assert.equal(unhandled.length, 0, 'deleting a run mid-OOB-drain must never emit unhandledRejection')
      assert.equal(errors.length, 0, 'deleted-run race must not surface as an unexpected storage error')
      assert.equal(host.draining.has(runId), false, 'draining lock must be released')
      assert.equal(host.lastDrain.has(runId), false, 'lastDrain entry for deleted run must be cleared')
      assert.equal(isOobDrainActive(runId), false)
    })

    test('deleteRunWithActiveGuard refuses active drain without stopActive and cancels drain promptly with stopActive', async (t: TestContext) => {
      const unhandled: unknown[] = []
      const onUnhandled = (reason: unknown) => { unhandled.push(reason) }
      process.on('unhandledRejection', onUnhandled)
      t.after(() => process.off('unhandledRejection', onUnhandled))

      const { storage } = makeStore(t, 'kovo-h30-guard-drain-')
      const { runId } = await setupApprovedRun(storage, { seeds: ['https://h30-guard.fixture.test'], tier: 3, environment: 'public' })
      storage.updateRun(runId, { phase: 'verification', status: 'running' })
      const run = storage.run(runId)

      const relay: OobDrainRelay = {
        pending: () => [{ id: 'sub-long' }],
        promoteLate: () => [],
      }
      const host: FinalizeHost = {
        storage,
        relay,
        draining: new Set(),
        lastDrain: new Map(),
        drain: id => drainPendingOob(relay, id, { graceMs: 30_000, pollMs: 5_000 }),
      }
      scheduleFinalReport(host, run)
      assert.equal(isOobDrainActive(runId), true)

      const { exec: mockExec, lab: mockLab } = makeDeleteControls()

      // Without stopActive, active/draining run cannot be deleted.
      await assert.rejects(
        () => deleteRunWithActiveGuard(storage, mockExec, mockLab, { runId }),
        /currently active/i,
      )

      // With stopActive, delete cancels the 30s drain promptly and deletes the run with zero unhandled rejections.
      const started = Date.now()
      const res = await deleteRunWithActiveGuard(storage, mockExec, mockLab, {
        runId,
        stopActive: true,
        waitTimeoutMs: 2_000,
      })
      const elapsedMs = Date.now() - started
      await waitMicrotasks(40)

      assert.equal(res.deleted, true)
      checkPerfBudget({
        file: import.meta.filename,
        name: 'deleterunwithactiveguard-refuses-active-drain-without-stopactive',
        ms: elapsedMs,
        budgetMs: 1_500,
      })
      assert.equal(unhandled.length, 0, 'Stop & Delete during OOB drain must emit zero unhandled rejections')
      assert.equal(host.draining.has(runId), false)
      assert.equal(isOobDrainActive(runId), false)
    })

    test('FOREIGN KEY race mid-finalize is ignored while genuine unexpected storage bugs are NOT swallowed', async (t: TestContext) => {
      const unhandled: unknown[] = []
      const onUnhandled = (reason: unknown) => { unhandled.push(reason) }
      process.on('unhandledRejection', onUnhandled)
      t.after(() => process.off('unhandledRejection', onUnhandled))

      const fakeRun = {
        id: 'run-fk-race',
        status: 'running',
        phase: 'verification',
        coordinatorId: 'coord-1',
      } as Run

      // 1. FOREIGN KEY constraint failure during async finalize -> benign deleted-run race.
      const fkErrors: unknown[] = []
      const fkStore: FinalizeStore = {
        run: () => fakeRun,
        // Fakes never finalize partial, so the report-gap `db` merge is unreachable here.
        workerList: () => [],
        db: {} as FinalizeStore['db'],
        transaction: fn => fn(),
        updateRun: () => ({ ...fakeRun, phase: 'complete', status: 'complete' }),
        writeReport: () => 'report',
        message: () => {
          const err = Object.assign(new Error('FOREIGN KEY constraint failed'), { code: 'SQLITE_CONSTRAINT_FOREIGNKEY' })
          throw err
        },
      }
      const fkHost: FinalizeHost = {
        storage: fkStore,
        relay: { pending: () => [{ id: 's1' }], promoteLate: () => [] },
        draining: new Set(),
        lastDrain: new Map(),
        drain: async () => ({ kind: 'drained', oobDrainMs: 1, promotedLate: 0, remaining: 0 }),
        onError: err => fkErrors.push(err),
      }
      scheduleFinalReport(fkHost, fakeRun)
      await waitMicrotasks(30)
      assert.equal(unhandled.length, 0)
      assert.equal(fkErrors.length, 0, 'FOREIGN KEY deleted-run race must be ignored cleanly')
      assert.equal(fkHost.draining.has(fakeRun.id), false)

      // 2. Genuine unexpected storage error (e.g. disk I/O error) must NOT be swallowed.
      const ioErr = Object.assign(new Error('SQLITE_IOERR: disk I/O error'), { code: 'SQLITE_IOERR' })
      assert.equal(isDeletedRunRaceError(ioErr), false)
      assert.equal(isDeletedRunRaceError(new RunNotFoundError()), true)
      assert.equal(isDeletedRunRaceError(new Error('Run not found.')), false, 'message text is never classified')
      const nodeSqliteFk = Object.assign(new Error('FOREIGN KEY constraint failed'), { code: 'ERR_SQLITE_ERROR', errcode: 787 })
      assert.equal(isDeletedRunRaceError(nodeSqliteFk), true)
      assert.equal(isDeletedRunRaceError(new Error('Failed query: insert', { cause: nodeSqliteFk })), true)
      const otherConstraint = Object.assign(new Error('UNIQUE constraint failed'), { code: 'ERR_SQLITE_ERROR', errcode: 2067 })
      assert.equal(isDeletedRunRaceError(otherConstraint), false)
      assert.equal(isDeletedRunRaceError(Object.assign(new Error('FOREIGN KEY constraint failed'), { code: 'SQLITE_CONSTRAINT_FOREIGNKEY' })), true)

      const brokenStore: FinalizeStore = {
        run: () => fakeRun,
        // Fakes never finalize partial, so the report-gap `db` merge is unreachable here.
        workerList: () => [],
        db: {} as FinalizeStore['db'],
        transaction: fn => fn(),
        updateRun: () => { throw ioErr },
        writeReport: () => 'report',
        message: () => undefined,
      }
      const observedErrors: unknown[] = []
      const brokenHost: FinalizeHost = {
        storage: brokenStore,
        relay: { pending: () => [{ id: 's1' }], promoteLate: () => [] },
        draining: new Set(),
        lastDrain: new Map(),
        drain: async () => ({ kind: 'drained', oobDrainMs: 1, promotedLate: 0, remaining: 0 }),
        onError: err => observedErrors.push(err),
      }

      // Sync commitFinalReport rethrows genuine storage bugs.
      assert.throws(() => commitFinalReport(brokenHost, fakeRun), /SQLITE_IOERR/)

      // Async scheduleFinalReport surfaces genuine storage bugs to onError (not silently swallowed). This store's
      // updateRun also refuses the `failed` settle write, so that second failure is surfaced with the first as cause.
      scheduleFinalReport(brokenHost, fakeRun)
      await waitMicrotasks(30)
      assert.equal(observedErrors.length, 2, 'commit failure and failed-settle write failure must both be surfaced')
      assert.equal(observedErrors[0], ioErr)
      assert.equal((observedErrors[1] as Error).cause, ioErr)
      assert.equal(unhandled.length, 0)
    })
  })

  // ============================================================================
  // H-31: Warm-pool owner PID label + PID-safe removeStaleCreated / removeInactive
  // ============================================================================

  const H31_PID_NS = 'pid:[4026531836]'

  async function getGuaranteedDeadPid(): Promise<number> {
    const child = spawn(process.execPath, ['-e', 'process.exit(0)'], { stdio: 'ignore' })
    const pid = child.pid!
    await new Promise<void>(resolve => child.once('exit', () => resolve()))
    return pid
  }

  describe('H-31: warm-pool owner PID attribution and stale sweep isolation', () => {
    test('WarmWorkerPool and workerContainerCreateArgs stamp kovo.owner_pid and kovo.pool_instance', async () => {
      const dockerCalls: string[][] = []
      const runner: DockerRunner = async args => {
        dockerCalls.push([...args])
        return ''
      }

      const directArgs = workerContainerCreateArgs({
        image: 'kovo-worker:v4',
        name: `kovo-${randomUUID()}`,
        assignmentId: 'asgn-labels',
        runLabel: 'run-labels',
        poolInstanceId: 'pool-inst-1',
      })
      assert.ok(directArgs.includes(`${WORKER_OWNER_PID_LABEL}=${process.pid}`))
      assert.ok(directArgs.includes(`${WORKER_POOL_INSTANCE_LABEL}=pool-inst-1`))

      const pool = new WarmWorkerPool({
        cell: 'cell-h31',
        image: 'kovo-worker:v4',
        dockerRunner: runner,
        runLabel: 'run-h31',
        capacity: 1,
      })
      try {
        const warmed = await pool.warm()
        assert.ok(warmed)
        const createCall = dockerCalls.find(args => args[0] === 'container' && args[1] === 'create')!
        assert.ok(createCall, 'WarmWorkerPool.warm() must invoke docker container create')
        assert.ok(createCall.includes(`${WORKER_OWNER_PID_LABEL}=${process.pid}`), 'warm container must carry owner PID label')
        assert.ok(createCall.includes(`${WORKER_POOL_INSTANCE_LABEL}=${pool.instanceId}`), 'warm container must carry pool instance ID label')
      } finally {
        await pool.close()
      }
    })

    test('removeStaleCreated() skips containers with live PID, sweeps dead PID, and applies grace threshold to unlabelled containers', async () => {
      const deadPid = await getGuaranteedDeadPid()
      assert.equal(isOwnerPidAlive(process.pid), true, 'current process PID must be reported alive')
      assert.equal(isOwnerPidAlive(deadPid), false, 'exited child PID must be reported dead (ESRCH)')

      const now = Date.now()
      const liveOldId = '1'.repeat(64)
      const liveOldName = `kovo-${randomUUID()}`
      const deadOldId = '2'.repeat(64)
      const deadOldName = `kovo-${randomUUID()}`
      const deadFreshId = '3'.repeat(64)
      const deadFreshName = `kovo-${randomUUID()}`
      const unlabelledOldId = '4'.repeat(64)
      const unlabelledOldName = `kovo-${randomUUID()}`
      const unlabelledFreshId = '5'.repeat(64)
      const unlabelledFreshName = `kovo-${randomUUID()}`
      const nsLessFreshId = '6'.repeat(64)
      const nsLessFreshName = `kovo-${randomUUID()}`

      // Owner-labelled rows carry the `kovo.owner_pid_ns` label production stamps at create time.
      const lsRows = [
        // Aged idle warm container owned by a LIVE parallel process -> MUST BE SKIPPED!
        `${liveOldId}\t${liveOldName}\t${now - 10 * 60_000}\t2026-11-25 00:00:00 +0000 UTC\t${process.pid}\tpool-live-peer\t${H31_PID_NS}`,
        // Aged container owned by a DEAD process -> MUST BE SWEPT!
        `${deadOldId}\t${deadOldName}\t${now - 10 * 60_000}\t2026-11-25 00:00:00 +0000 UTC\t${deadPid}\tpool-dead-old\t${H31_PID_NS}`,
        // Recent container owned by a DEAD process -> MUST BE SWEPT!
        `${deadFreshId}\t${deadFreshName}\t${now - 2_000}\t2026-11-25 00:00:00 +0000 UTC\t${deadPid}\tpool-dead-fresh\t${H31_PID_NS}`,
        // Recent dead-PID container MISSING its pid_ns label -> namespace unprovable, foreign TTL applies -> SKIPPED!
        `${nsLessFreshId}\t${nsLessFreshName}\t${now - 2_000}\t2026-11-25 00:00:00 +0000 UTC\t${deadPid}\tpool-ns-less\t`,
        // Legacy unlabelled aged container -> MUST BE SWEPT!
        `${unlabelledOldId}\t${unlabelledOldName}\t${now - 10 * 60_000}\t2026-11-25 00:00:00 +0000 UTC\t\t`,
        // Legacy unlabelled fresh container (within grace window) -> MUST BE SKIPPED!
        `${unlabelledFreshId}\t${unlabelledFreshName}\t${now - 1_000}\t2026-11-25 00:00:00 +0000 UTC\t\t`,
      ].join('\n')

      const removedIds: string[] = []
      let sawOwnerPidFormat = false
      const runner: DockerRunner = async args => {
        if (args[0] === 'container' && args[1] === 'ls') {
          const formatArg = args[args.indexOf('--format') + 1] ?? ''
          if (formatArg.includes(WORKER_OWNER_PID_LABEL)) sawOwnerPidFormat = true
          return lsRows
        }
        if (args[0] === 'container' && args[1] === 'rm') {
          const forceIdx = args.indexOf('--force')
          removedIds.push(...args.slice(forceIdx + 1))
          return ''
        }
        return ''
      }

      const backend = new LinuxWorkerBackend({ dockerRunner: runner, staleCreatedMs: 120_000, ownerPidNs: H31_PID_NS })
      await backend.reclaimInactive()

      assert.equal(sawOwnerPidFormat, true, 'removeStaleCreated must query kovo.owner_pid label from Docker')
      assert.ok(!removedIds.includes(liveOldId), 'live-PID idle warm container must NEVER be swept even when older than grace window')
      assert.ok(removedIds.includes(deadOldId), 'aged dead-PID container must be swept')
      assert.ok(removedIds.includes(deadFreshId), 'dead-PID container must be swept even when recently created')
      assert.ok(removedIds.includes(unlabelledOldId), 'aged unlabelled container must be swept')
      assert.ok(!removedIds.includes(unlabelledFreshId), 'fresh unlabelled container within grace threshold must be spared')
      assert.ok(!removedIds.includes(nsLessFreshId), 'pid_ns-less owner within foreign TTL must be spared (fail-closed)')
    })

    test('removeInactive(owner) spares containers labeled with a live sibling PID while reaping dead-PID and unlabelled orphans', async (t: TestContext) => {
      const wsDir = mkdtempSync(join(tmpdir(), 'kovo-h31-ws-'))
      t.after(() => rmSync(wsDir, { recursive: true, force: true }))
      const deadPid = await getGuaranteedDeadPid()

      const liveSiblingId = 'a'.repeat(64)
      const liveSiblingName = `kovo-${randomUUID()}`
      const deadOrphanId = 'b'.repeat(64)
      const deadOrphanName = `kovo-${randomUUID()}`
      const legacyOrphanId = 'c'.repeat(64)
      const legacyOrphanName = `kovo-${randomUUID()}`
      const now = Date.now()
      const aged = `${now - 60_000}\t2026-11-25 00:00:00 +0000 UTC`

      const removedIds: string[] = []
      const runner: DockerRunner = async args => {
        if (args[0] === 'container' && args[1] === 'ls') {
          const hasWorkspaceFilter = args.some(a => a.startsWith('label=dev.kovo.workspace='))
          if (!hasWorkspaceFilter) return ''
          return [
            `${liveSiblingId}\t${liveSiblingName}\t${aged}\tother-session-1\t${process.pid}\t${H31_PID_NS}`,
            `${deadOrphanId}\t${deadOrphanName}\t${aged}\tother-session-2\t${deadPid}\t${H31_PID_NS}`,
            `${legacyOrphanId}\t${legacyOrphanName}\t${aged}\tother-session-3\t`,
          ].join('\n')
        }
        if (args[0] === 'container' && args[1] === 'rm') {
          const forceIdx = args.indexOf('--force')
          removedIds.push(...args.slice(forceIdx + 1))
          return ''
        }
        return ''
      }

      const backend = new LinuxWorkerBackend({
        workspace: { id: 'ws-h31', directory: wsDir },
        dockerRunner: runner,
        ownerPidNs: H31_PID_NS,
      })
      t.after(() => backend.closeWarmPool())
      await backend.reclaimInactive()

      assert.ok(!removedIds.includes(liveSiblingId), 'live sibling PID container in same workspace must be spared')
      assert.ok(removedIds.includes(deadOrphanId), 'dead-PID container in same workspace must be reaped')
      assert.ok(removedIds.includes(legacyOrphanId), 'unlabelled orphan in same workspace must be reaped')
    })
  })
})

// Consolidated from tests/t1-sse-cancel.test.ts.
describe('SSE stream cancellation', () => {
  function setupTempRun() {
    const prevDataDir = process.env.KOVO_DATA_DIR
    const dir = mkdtempSync(join(tmpdir(), 'kovo-sse-cancel-'))
    process.env.KOVO_DATA_DIR = dir
    const db = store()
    const project = db.createProject({
      requestId: randomUUID(),
      name: 'SSE Cancel Test',
      seeds: ['https://app.example.test'],
      environment: 'public',
    })
    const run = db.createRun({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Verify SSE stream cancellation safety',
      sourceMode: 'public',
      capabilityTier: 1,
      approvalPolicy: 'auto_review',
      approvedPersonaIds: [],
      budgetUsd: 5,
      budgetRequests: 0,
      maxRpsPerOrigin: 3,
      workerConcurrency: 2,
      workerMaxTurns: 20,
    })
    const cleanup = () => {
      if (prevDataDir === undefined) delete process.env.KOVO_DATA_DIR
      else process.env.KOVO_DATA_DIR = prevDataDir
      rmSync(dir, { recursive: true, force: true })
    }
    return { db, run, cleanup }
  }

  test('SSE stream cancel before request.signal abort does not throw or leak unhandled rejections', async (t) => {
    const { db, run, cleanup } = setupTempRun()
    const unhandled: unknown[] = []
    const onUnhandled = (err: unknown) => unhandled.push(err)
    process.on('unhandledRejection', onUnhandled)
    t.after(() => {
      process.off('unhandledRejection', onUnhandled)
      cleanup()
    })

    const ac = new AbortController()
    const req = new Request(`http://localhost/api/runs/${run.id}/events?since=0`, { signal: ac.signal })
    const res = eventsResponse(req, run.id)
    assert.equal(res.status, 200)
    assert.ok(res.body)

    const reader = res.body.getReader()
    const first = await reader.read()
    assert.equal(first.done, false)
    assert.match(new TextDecoder().decode(first.value), /^retry: 700/)

    // Cancel the ReadableStream before request.signal fires abort (simulates navigating away).
    await reader.cancel()

    // Subsequent DB events and late abort signal must be harmless no-ops.
    db.event(run.id, 'run.note', 'after cancel')
    ac.abort()
    await new Promise((r) => setTimeout(r, 20))

    assert.deepEqual(unhandled, [])
  })

  test('SSE stream cancel mid-flush (both write and catch paths) never throws or calls controller.error', async (t) => {
    const { db, run, cleanup } = setupTempRun()
    const unhandled: unknown[] = []
    const onUnhandled = (err: unknown) => unhandled.push(err)
    process.on('unhandledRejection', onUnhandled)
    t.after(() => {
      process.off('unhandledRejection', onUnhandled)
      cleanup()
    })

    // Case 1: cancel() happens during db.eventsAfter() before write() -> controller.enqueue()
    {
      const ac = new AbortController()
      const req = new Request(`http://localhost/api/runs/${run.id}/events?since=0`, { signal: ac.signal })
      const res = eventsResponse(req, run.id)
      assert.ok(res.body)
      const reader = res.body.getReader()
      await reader.read()

      const origEventsAfter = db.eventsAfter.bind(db)
      let triggered = false
      let cancelPromise: Promise<void> | undefined
      db.eventsAfter = ((...args: Parameters<typeof db.eventsAfter>) => {
        if (!triggered) {
          triggered = true
          cancelPromise = reader.cancel()
          return [{
            id: 999,
            runId: run.id,
            kind: 'run.note',
            payload: { message: 'mid-flush' },
            createdAt: Date.now(),
          }]
        }
        return origEventsAfter(...args)
      }) as typeof db.eventsAfter

      try {
        db.event(run.id, 'run.note', 'trigger-1')
        await cancelPromise
      } finally {
        db.eventsAfter = origEventsAfter
      }
      ac.abort()
    }

    // Case 2: cancel() happens during db.eventsAfter() and db.eventsAfter() throws -> flush() catch block
    {
      const ac = new AbortController()
      const req = new Request(`http://localhost/api/runs/${run.id}/events?since=0`, { signal: ac.signal })
      const res = eventsResponse(req, run.id)
      assert.ok(res.body)
      const reader = res.body.getReader()
      await reader.read()

      const origEventsAfter = db.eventsAfter.bind(db)
      let triggered = false
      let cancelPromise: Promise<void> | undefined
      db.eventsAfter = ((...args: Parameters<typeof db.eventsAfter>) => {
        if (!triggered) {
          triggered = true
          cancelPromise = reader.cancel()
          throw new Error('simulated db error mid-flush after cancel')
        }
        return origEventsAfter(...args)
      }) as typeof db.eventsAfter

      try {
        db.event(run.id, 'run.note', 'trigger-2')
        await cancelPromise
      } finally {
        db.eventsAfter = origEventsAfter
      }
      ac.abort()
    }

    await new Promise((r) => setTimeout(r, 20))
    assert.deepEqual(unhandled, [])
  })
})
