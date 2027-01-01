// @fixes R3-20
/**
 * R3-20 Startup Crash-Recovery Contract Matrix (`tests/crash-recovery-contract.test.ts`).
 *
 * Verifies:
 *  1. Exhaustive seeded crash-DB matrix across ALL 7 canonical `RunStatus` values
 *     (`waiting`, `running`, `paused`, `budget_paused`, `stopped`, `failed`, `complete`):
 *       - `AppRuntime.startupRecover()` reconciles persisted SQLite state without prematurely
 *         wiping `lab_containers` in the `Store` constructor,
 *       - hands EVERY reclaimed `lab_containers` row (across ALL 7 statuses!) to
 *         `labRunner.recoverOnStartup(store, { persistedContainers })` (a real `LabRunner` over a recording container
 *         CLI: each reclaimed container gets exactly one `container rm --force --volumes <name>`),
 *       - preserves parked `waiting_approval` assignments on non-terminal runs and permanently
 *         `failed` assignments across all runs,
 *       - requeues non-parked `running` chain steps on non-terminal runs to `ready` and closes
 *         stranded rows on terminal runs (`stopped`, `failed`, `complete`),
 *       - leaves 0 `checkRunLiveness` violations on every recovered run, and is idempotent.
 *  2. Standalone `new Store(dir)` handoff: containers reclaimed during standalone Store construction
 *     are stashed and STILL delivered to `labRunner.recoverOnStartup` when `AppRuntime.startupRecover()` runs.
 *  3. `Execution.start()` triggers `AppRuntime.startupRecover({ labRunner })` so web/server boot
 *     reaps crashed lab containers automatically.
 *  4. Controlled worker-host exit (`process.exit`, never a raw signal) over an uncheckpointed `-wal`/`-shm` pair,
 *     inside an open settlement transaction while a second run's worker round is still on the wire: the real
 *     `AppRuntime.startupRecover()` + `LabRunner` over a stateful container-engine exec edge leaves 0 containers,
 *     0 volumes, 0 live timers, `PRAGMA integrity_check = ok`, every already-confirmed finding (and none of the
 *     aborted one), and the exact committed USD spend so an exhausted budget still refuses to run on.
 */
import { placeRun } from './helpers/place-run.ts'
import { placeWorker } from './helpers/place-worker.ts'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, test } from 'node:test'

import { newProject, newRun, runCommand, type RunStatus } from '../src/domain.ts'
import { AppRuntime } from '../src/server/app-runtime.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { Execution } from '../src/server/execution.ts'
import { LabRunner } from '../src/server/lab-runner.ts'
import { checkRunLiveness } from '../src/server/lifecycle.ts'
import { isTerminalRunStatus, RUN_STATUSES } from '../src/server/run-status.ts'
import { Store } from '../src/server/store.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { stubWorkerBackend, stubWorkerSession } from './helpers/worker-backend-stub.ts'
import { noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const ORIGIN = 'https://crash-recovery.example.test'

function makeTempDir(t: test.TestContext, prefix = 'kovo-crash-matrix-'): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/**
 * A real `LabRunner` over a temp crash-recovery state dir whose container CLI is a recording exec (the Docker exec
 * outer edge): every argv is kept and answered with empty stdout (no labelled leftovers on the engine).
 */
function recordingLabRunner(t: test.TestContext, onExec: (args: readonly string[]) => void = () => undefined) {
  const argv: string[][] = []
  const labRunner = new LabRunner({
    listSqliteFiles: noSqliteSearch,
    docker: async args => {
      onExec(args)
      argv.push([...args])
      return ''
    },
    stateDir: makeTempDir(t, 'kovo-crash-lab-state-'),
  })
  return {
    labRunner,
    /** Container names the runner force-removed, in issue order (each argv pinned to the exact `rm` shape). */
    removed: (): string[] =>
      argv
        .filter(a => a[0] === 'container' && a[1] === 'rm')
        .map(a => {
          assert.deepEqual(a.slice(0, 4), ['container', 'rm', '--force', '--volumes'])
          assert.equal(a.length, 5)
          return a[4]!
        }),
    /** Startup recoveries run: each opens with one engine-wide `dev.kovo.lab=1` container sweep. */
    recoveries: (): number =>
      argv.filter(a => a.join(' ') === 'ps -aq --filter label=dev.kovo.lab=1').length,
  }
}

function stubBackend(): WorkerBackend {
  return stubWorkerBackend({
    run: async () => ({ exitCode: 0, stdout: '{}', stderr: '', outputs: {} }),
    openSession: async () => stubWorkerSession(),
  })
}

/**
 * A stateful container engine at the Docker exec outer edge: `containers` / `volumes` map each object name to its
 * `dev.kovo.run` label. Listings, label inspects and `rm` verbs act on that state, so whatever the real `LabRunner`
 * fails to reap is still in the maps afterwards (networks and images: the crashed runs own none).
 */
function labeledContainerEngine(containers: Map<string, string>, volumes: Map<string, string>) {
  const removals = new Map<string, number>()
  const owned = (objects: Map<string, string>, filter: string): string =>
    [...objects]
      .filter(([, runId]) => filter === 'label=dev.kovo.lab=1' || filter === `label=dev.kovo.run=${runId}`)
      .map(([name]) => name)
      .join('\n')
  const remove = (objects: Map<string, string>, names: readonly string[]): string => {
    for (const name of names) {
      objects.delete(name)
      removals.set(name, (removals.get(name) ?? 0) + 1)
    }
    return ''
  }
  const exec = async (args: readonly string[]): Promise<string> => {
    const filter = args[args.indexOf('--filter') + 1] ?? ''
    const [verb, sub] = args
    if (verb === 'ps') return owned(containers, filter)
    // Container label inspect: `<run>\t<owner-pid>\t<pid-ns>\t<start-time>\t<created>`; the dead host owned none.
    if (verb === 'inspect') return args.slice(3).map(name => `${containers.get(name) ?? ''}\t\t\t\t`).join('\n')
    if (verb === 'container' && sub === 'rm') return remove(containers, args.slice(4))
    if (verb === 'volume' && sub === 'ls') return owned(volumes, filter)
    if (verb === 'volume' && sub === 'inspect') {
      return args.slice(3).map(name => `${volumes.get(name) ?? ''}\t2020-01-01T00:00:00Z`).join('\n')
    }
    if (verb === 'volume' && sub === 'rm') return remove(volumes, args.slice(3))
    return ''
  }
  return { exec, removals }
}

/** Live timers (`setTimeout` / `setInterval`) of this process. */
const liveTimers = (): number => process.getActiveResourcesInfo().filter(r => r === 'Timeout').length

const moduleUrl = (rel: string): string => new URL(rel, import.meta.url).href

/**
 * The crashed worker host (a real `node` child over the real `Store`): it opens `dir`, disables auto-checkpointing so
 * every commit stays in `kovo.sqlite-wal`, then runs two `running` runs with two workers each. Each run's first worker
 * settles a confirmed finding; run A has $0.40 of its $1 budget spent, run B its whole $1. Then two workers act
 * concurrently: B's second worker has its round on the wire (never answered), and A's second worker opens its
 * settlement transaction (a confirmed finding plus $0.70 of spend) and the host exits inside it (`process.exit`, no
 * COMMIT, no `Store.close()`, no checkpoint). The handoff file names everything seeded.
 */
const CRASHED_WORKER_HOST = `
import { randomUUID } from 'node:crypto'
import { writeFileSync } from 'node:fs'
const { Store } = await import(${JSON.stringify(moduleUrl('../src/server/store.ts'))})
const { newProject, newRun, runCommand } = await import(${JSON.stringify(moduleUrl('../src/domain.ts'))})
const { placeRun } = await import(${JSON.stringify(moduleUrl('./helpers/place-run.ts'))})
const { placeWorker } = await import(${JSON.stringify(moduleUrl('./helpers/place-worker.ts'))})
const [dir, handoffPath, origin] = process.argv.slice(1)
const store = new Store(dir)
store.client.exec('PRAGMA wal_autocheckpoint = 0')
const project = store.createProject(newProject.parse({
  requestId: randomUUID(), name: 'Crash WAL', environment: 'local-lab', seeds: [origin],
}))
const containers = []
function startRun(goal) {
  const { id } = store.createRun(newRun.parse({
    requestId: randomUUID(), projectId: project.id, goal, sourceMode: 'public', capabilityTier: 2,
    budgetUsd: 1, budgetRequests: 500,
  }))
  store.command(runCommand.parse({ requestId: randomUUID(), runId: id, action: 'discover', consent: true }))
  const disc = store.run(id)
  store.command(runCommand.parse({
    requestId: randomUUID(), runId: id, action: 'scope', assetIds: disc.candidates.map(c => c.id),
    expectedScopeRevision: disc.scopeRevision, consent: true, saveProject: false, capabilityTier: 2,
  }))
  placeRun(store, id, { status: 'running', phase: 'investigation' })
  const run = store.run(id)
  const asset = run.candidates[0]
  const workers = ['settled', 'inflight'].map(role => {
    const worker = store.makeWorker(run, 'investigation', asset, role + ' worker', 'Prove the write')
    placeWorker(store, worker.id, { status: 'running', leaseExpiresAt: Date.now() + 30_000 })
    const containerName = 'kovo-lab-' + role + '-' + id
    store.recordLabContainer({ runId: id, assignmentId: worker.id, containerName, imageName: 'lab:1', status: 'running' })
    containers.push({ runId: id, containerName })
    return worker
  })
  return { runId: id, asset, workers }
}
function settle(r, worker, title, fingerprintHash) {
  const findingId = randomUUID()
  const run = store.run(r.runId)
  const spec = store.createReplaySpec(run, worker, findingId, {
    version: 1, kind: 'http_chain', origin, title, category: 'broken-access-control', cwe: 'CWE-639',
    severity: 'high', severityRationale: 'Authorization boundary', impact: 'Cross-account data read',
    remediation: 'Enforce ownership checks', recheckInstructions: 'Replay request chain',
    assertionsJq: '.status == 200', spaCatchallControl: false,
    steps: [{ id: 'probe-1', role: 'probe', description: 'Read target object',
      request: { origin, method: 'GET', pathAndQuery: '/api/items/1', followRedirects: false } }],
  }, [origin], {
    verifiedInline: true,
    lastVerificationDiff: {
      verdict: 'confirmed', controlPassed: true,
      assertionSummary: { observed: 'confirmed', expected: 'confirmed' },
      stepStatuses: [{ id: 'probe-1', role: 'probe', status: 200, bodyLen: 16 }], retriesRemaining: 0,
    },
  })
  store.upsertChainFinding(run, r.asset.id, {
    id: findingId, origin, title, status: 'confirmed', severity: 'high', category: 'broken-access-control',
    cwe: 'CWE-639', reason: 'Cross-tenant read replayed', remediation: 'Enforce ownership', evidenceIds: [],
    scopeRevision: run.scopeRevision, verificationTier: 'runtime_confirmed', fingerprintHash,
  }, spec.id, [origin])
  return findingId
}
const a = startRun('Run A: budget headroom')
const b = startRun('Run B: budget spent')
const handoff = {
  pid: process.pid,
  runA: a.runId,
  runB: b.runId,
  workerIds: [...a.workers, ...b.workers].map(w => w.id),
  containers,
  settledA: settle(a, a.workers[0], 'Cross-tenant read A', 'fp-a-1'),
  settledB: settle(b, b.workers[0], 'Cross-tenant read B', 'fp-b-1'),
  abortedFindingId: '',
}
store.recordLlmSpend(a.runId, { usd: 0.4 })
store.recordLlmSpend(b.runId, { usd: 1 })
store.flushNow()
const roundOnWire = Promise.withResolvers()
const workerB = (async () => {
  roundOnWire.resolve()
  await new Promise(() => undefined)
})()
const workerA = (async () => {
  await roundOnWire.promise
  store.transaction(() => {
    handoff.abortedFindingId = settle(a, a.workers[1], 'Cross-tenant write A', 'fp-a-2')
    store.recordLlmSpend(a.runId, { usd: 0.7 })
    writeFileSync(handoffPath, JSON.stringify(handoff))
    process.exit(0)
  }, { behavior: 'immediate' })
})()
await Promise.all([workerA, workerB])
`

interface CrashedHostHandoff {
  pid: number
  runA: string
  runB: string
  workerIds: string[]
  containers: { runId: string; containerName: string }[]
  settledA: string
  settledB: string
  abortedFindingId: string
}

interface SeededCrashRun {
  status: RunStatus
  runId: string
  runningWorkerId: string
  failedWorkerId: string
  parkedWorkerId: string
  unparkedWaitWorkerId: string
  retestWorkerId?: string
  runningStepId: string
  parkedStepId: string
  expiredApprovalId: string
  liveApprovalId: string
  expiredLeaseId: string
  liveLeaseId: string
  runningContainerName: string
  orphanedContainerName: string
}

describe('R3-20: Crash-Recovery Contract Matrix (all 7 RunStatus values)', () => {
  test('AppRuntime.startupRecover() reconciles every RunStatus and hands all reclaimed lab_containers to labRunner.ensureStartupRecovery', async t => {
    const dir = makeTempDir(t)
    const now = Date.now()
    const seeded = new Map<RunStatus, SeededCrashRun>()

    // 1. Seed crashed DB state across ALL 7 canonical RunStatus values, then close Store cleanly (simulating SIGKILL).
    {
      const seedStore = new Store(dir, { autoRecover: false })
      try {
        const project = seedStore.createProject(newProject.parse({
          requestId: randomUUID(),
          name: 'Crash Matrix Project',
          environment: 'local-lab',
          seeds: [ORIGIN],
        }))

        for (const status of RUN_STATUSES) {
          const { id: runId } = seedStore.createRun(newRun.parse({
            requestId: randomUUID(),
            projectId: project.id,
            goal: `Crash recovery matrix for ${status}`,
            sourceMode: 'public',
            capabilityTier: 2,
            budgetUsd: 20,
            budgetRequests: 500,
          }))
          seedStore.command(runCommand.parse({ requestId: randomUUID(), runId, action: 'discover', consent: true }))
          const disc = seedStore.run(runId)
          seedStore.command(runCommand.parse({
            requestId: randomUUID(),
            runId,
            action: 'scope',
            assetIds: disc.candidates.map(c => c.id),
            expectedScopeRevision: disc.scopeRevision,
            consent: true,
            saveProject: false,
            capabilityTier: 2,
          }))
          placeRun(seedStore, runId, { phase: status === 'complete' ? 'complete' : 'investigation' })
          const run = seedStore.run(runId)
          const asset = run.candidates[0]!

          const runningWorker = seedStore.makeWorker(run, 'investigation', asset, `run-${status}`, 'Active worker')
          const failedWorker = seedStore.makeWorker(run, 'investigation', asset, `fail-${status}`, 'Failed worker')
          const parkedWorker = seedStore.makeWorker(run, 'investigation', asset, `park-${status}`, 'Parked approval worker')
          const unparkedWaitWorker = seedStore.makeWorker(run, 'verification', asset, `wait-${status}`, 'Unparked approval worker')

          const runningStep = seedStore.addChainStep(run, {
            title: `Running step ${status}`,
            hypothesis: 'Must requeue or close on recovery',
            targetAssetIds: [asset.id],
            skills: ['bola'],
            dependsOnFactIds: [],
            dependsOnStepIds: [],
            sourceOrigins: [ORIGIN],
          })
          const parkedStep = seedStore.addChainStep(run, {
            title: `Parked step ${status}`,
            hypothesis: 'Attached to parked approval worker',
            targetAssetIds: [asset.id],
            skills: ['sqli'],
            dependsOnFactIds: [],
            dependsOnStepIds: [],
            sourceOrigins: [ORIGIN],
          })

          let retestWorkerId: string | undefined
          if (status === 'complete') {
            const retestWorker = seedStore.makeWorker(run, 'retest', asset, 'Queued retest', 'Verify fix')
            retestWorkerId = retestWorker.id
          }

          const expiredApproval = seedStore.createApprovalRequest(run, unparkedWaitWorker, {
            origin: ORIGIN,
            method: 'POST',
            pathAndQuery: `/api/${status}/expired`,
            rationale: 'Expired before crash',
            requestPreview: '{}',
            expiresInMs: -5_000,
          })
          const liveApproval = seedStore.createApprovalRequest(run, parkedWorker, {
            origin: ORIGIN,
            method: 'POST',
            pathAndQuery: `/api/${status}/live`,
            rationale: 'Unexpired approval at crash',
            requestPreview: '{}',
            expiresInMs: 120_000,
          })

          // Seed one expired active lease and one unexpired active lease
          const expiredLeaseId = randomUUID()
          const liveLeaseId = randomUUID()
          seedStore.client.prepare(
            `INSERT INTO approval_leases (id, run_id, origin, method, route_pattern, scope_revision, lease_scope, status, max_uses, uses, cross_persona, expires_at, created_by, created_at, updated_at)
             VALUES (?, ?, ?, 'POST', '/api/exp', ?, 'route', 'active', 3, 0, 0, ?, 'operator', ?, ?)`,
          ).run(expiredLeaseId, runId, ORIGIN, run.scopeRevision, now - 5_000, now - 10_000, now - 10_000)
          seedStore.client.prepare(
            `INSERT INTO approval_leases (id, run_id, origin, method, route_pattern, scope_revision, lease_scope, status, max_uses, uses, cross_persona, expires_at, created_by, created_at, updated_at)
             VALUES (?, ?, ?, 'POST', '/api/live', ?, 'route', 'active', 3, 0, 0, ?, 'operator', ?, ?)`,
          ).run(liveLeaseId, runId, ORIGIN, run.scopeRevision, now + 120_000, now - 1_000, now - 1_000)

          const runningContainerName = `kovo-lab-run-${status}`
          const orphanedContainerName = `kovo-lab-orphan-${status}`
          seedStore.recordLabContainer({ runId, assignmentId: runningWorker.id, containerName: runningContainerName, imageName: 'lab:1', status: 'running' })
          seedStore.recordLabContainer({ runId, containerName: orphanedContainerName, imageName: 'lab:1', status: 'orphaned' })

          // Force raw crashed statuses directly in SQLite (simulating mid-flight process death). The open store guards the
          // state of its workers, so this is a connection of its own.
          const crashedWorkers = new DatabaseSync(join(dir, 'kovo.sqlite'))
          crashedWorkers.prepare("UPDATE assignments SET status = 'running', step_id = ?, lease = ?, lease_expires_at = ? WHERE id = ?")
            .run(runningStep.id, randomUUID(), now + 30_000, runningWorker.id)
          crashedWorkers.prepare("UPDATE assignments SET status = 'failed', outcome = 'exhausted retries' WHERE id = ?")
            .run(failedWorker.id)
          crashedWorkers.prepare("UPDATE assignments SET status = 'waiting_approval', approval_parked_at = ?, step_id = ? WHERE id = ?")
            .run(now - 2_000, parkedStep.id, parkedWorker.id)
          crashedWorkers.prepare("UPDATE assignments SET status = 'waiting_approval', approval_parked_at = NULL WHERE id = ?")
            .run(unparkedWaitWorker.id)
          crashedWorkers.close()
          seedStore.client.prepare("UPDATE chain_steps SET status = 'running', assigned_worker_id = ? WHERE id = ?")
            .run(runningWorker.id, runningStep.id)
          seedStore.client.prepare("UPDATE chain_steps SET status = 'running', assigned_worker_id = ? WHERE id = ?")
            .run(parkedWorker.id, parkedStep.id)
          seedStore.client.prepare("UPDATE board_members SET state = 'working', active_assignment_id = ? WHERE run_id = ? AND handle = 'coordinator'")
            .run(runningWorker.id, runId)

          seeded.set(status, {
            status,
            runId,
            runningWorkerId: runningWorker.id,
            failedWorkerId: failedWorker.id,
            parkedWorkerId: parkedWorker.id,
            unparkedWaitWorkerId: unparkedWaitWorker.id,
            retestWorkerId,
            runningStepId: runningStep.id,
            parkedStepId: parkedStep.id,
            expiredApprovalId: expiredApproval.id,
            liveApprovalId: liveApproval.id,
            expiredLeaseId,
            liveLeaseId,
            runningContainerName,
            orphanedContainerName,
          })
        }
      } finally {
        seedStore.close()
      }
      // The crash left each run in its status with all of the rows above, which no orderly change of the run would do.
      const crashed = new DatabaseSync(join(dir, 'kovo.sqlite'))
      for (const { status, runId } of seeded.values()) crashed.prepare('UPDATE runs SET status = ? WHERE id = ?').run(status, runId)
      crashed.close()
    }

    // 2. Reopen via AppRuntime with autoRecoverStore: false (Store constructor MUST NOT delete lab_containers before startupRecover!)
    const runtime = new AppRuntime({ dataDir: dir, autoRecoverStore: false, maintenance: false, autoStartMaintenance: false })
    t.after(async () => {
      if (!runtime.isDisposed) await runtime.dispose()
    })

    const storeBeforeRecover = runtime.store
    const preRows = storeBeforeRecover.client.prepare('SELECT count(*) AS c FROM lab_containers').get() as { c: number }
    assert.equal(
      Number(preRows.c),
      RUN_STATUSES.length * 2,
      'AppRuntime.store lazy init must NOT prematurely wipe lab_containers before startupRecover() runs',
    )

    // 3. Execute AppRuntime.startupRecover() with a real LabRunner over a recording container CLI
    const { labRunner, removed, recoveries } = recordingLabRunner(t)
    const recovery = await runtime.startupRecover({ labRunner, now })

    assert.equal(recovery.alreadyRecovered, false)
    assert.equal(recovery.storeReport.pausedRuns, 1, 'only the running run transitions to paused')
    assert.equal(recovery.reclaimedContainers.length, RUN_STATUSES.length * 2, 'ALL lab_containers across ALL 7 RunStatus values must be reclaimed')
    assert.equal(recoveries(), 1, 'labRunner startup recovery must run once')
    assert.equal(removed().length, RUN_STATUSES.length * 2, 'every reclaimed container is force-removed exactly once')

    const handedNames = new Set(removed())
    for (const status of RUN_STATUSES) {
      const fx = seeded.get(status)!
      assert.ok(handedNames.has(fx.runningContainerName), `running container for status="${status}" must be handed to LabRunner`)
      assert.ok(handedNames.has(fx.orphanedContainerName), `orphaned container for status="${status}" must be handed to LabRunner`)
      assert.equal(storeBeforeRecover.listLabContainers(fx.runId).length, 0, `lab_containers rows cleared for status="${status}"`)

      const runAfter = storeBeforeRecover.run(fx.runId)
      const expectedStatus: RunStatus = status === 'running' ? 'paused' : status
      assert.equal(runAfter.status, expectedStatus, `post-recovery run status for "${status}"`)

      // Permanently failed assignment is NEVER re-queued
      assert.equal(storeBeforeRecover.worker(fx.failedWorkerId).status, 'failed')

      // Expired approval is always expired (or canceled if terminal closure ran first)
      const expApp = storeBeforeRecover.getApprovalRequest(fx.runId, fx.expiredApprovalId)
      const liveApp = storeBeforeRecover.getApprovalRequest(fx.runId, fx.liveApprovalId)
      const expLease = storeBeforeRecover.listApprovalLeases(fx.runId).find(l => l.id === fx.expiredLeaseId)!
      const liveLease = storeBeforeRecover.listApprovalLeases(fx.runId).find(l => l.id === fx.liveLeaseId)!

      const steps = storeBeforeRecover.listChainSteps(fx.runId, runAfter.goalRevision)
      const runStepAfter = steps.find(s => s.id === fx.runningStepId)!
      const parkStepAfter = steps.find(s => s.id === fx.parkedStepId)!
      const coord = storeBeforeRecover.boardMember(fx.runId, 'coordinator')!

      if (isTerminalRunStatus(status)) {
        assert.equal(storeBeforeRecover.worker(fx.runningWorkerId).status, 'canceled', `terminal "${status}" closes running assignment`)
        assert.equal(storeBeforeRecover.worker(fx.parkedWorkerId).status, 'canceled', `terminal "${status}" closes parked assignment`)
        assert.equal(storeBeforeRecover.worker(fx.unparkedWaitWorkerId).status, 'canceled', `terminal "${status}" closes unparked approval assignment`)
        if (fx.retestWorkerId) {
          assert.equal(storeBeforeRecover.worker(fx.retestWorkerId).status, 'queued', 'complete run preserves queued retest worker')
        }
        assert.equal(runStepAfter.status, 'canceled', `terminal "${status}" closes running chain step`)
        assert.equal(parkStepAfter.status, 'canceled', `terminal "${status}" closes parked chain step`)
        assert.equal(coord.state, 'retired', `terminal "${status}" retires working board member`)
        assert.equal(expApp.status, 'canceled')
        assert.equal(liveApp.status, 'canceled')
        assert.equal(expLease.status, 'revoked')
        assert.equal(liveLease.status, 'revoked')
      } else {
        assert.equal(storeBeforeRecover.worker(fx.runningWorkerId).status, 'canceled', `non-terminal "${status}" ends the running scan assignment, which nothing would start`)
        assert.equal(runStepAfter.status, 'ready', `non-terminal "${status}" requeues running step to ready`)
        assert.equal(runStepAfter.assignedWorkerId, null)
        assert.equal(coord.state, 'waiting', `non-terminal "${status}" resets working board member to waiting`)
        assert.equal(coord.activeAssignmentId, null)
        assert.equal(expApp.status, 'expired')
        assert.equal(liveApp.status, 'pending')
        assert.equal(expLease.status, 'expired')
        assert.equal(liveLease.status, 'active')
        if (status === 'running' || status === 'paused' || status === 'budget_paused') {
          assert.equal(storeBeforeRecover.worker(fx.parkedWorkerId).status, 'waiting_approval', `non-terminal "${status}" preserves parked approval worker`)
          assert.equal(storeBeforeRecover.worker(fx.unparkedWaitWorkerId).status, 'queued', `non-terminal "${status}" requeues unparked approval worker`)
          assert.equal(parkStepAfter.status, 'running', `non-terminal "${status}" keeps parked approval step attached`)
        }
      }

      // Every recovered run across ALL 7 statuses MUST have 0 liveness invariant violations
      const violations = checkRunLiveness({
        run: runAfter,
        assignments: storeBeforeRecover.workerList(fx.runId),
        chainSteps: steps,
        boardMembers: storeBeforeRecover.listBoardMembers(fx.runId),
        approvalRequests: storeBeforeRecover.listApprovalRequests(fx.runId),
        approvalLeases: storeBeforeRecover.listApprovalLeases(fx.runId),
      })
      assert.deepEqual(violations, [], `recovered "${status}" run must have 0 liveness violations`)
    }

    // 4. Idempotence: repeated startupRecover({ force: true }) makes 0 mutations
    const second = await runtime.startupRecover({ labRunner, now, force: true })
    assert.equal(second.storeReport.changed, false)
    assert.equal(second.reclaimedContainers.length, 0)
  })

  test('recovery counts what the crash left, not what the pause of the run puts on hold or repairs first', t => {
    const store = new Store(makeTempDir(t), { autoRecover: false })
    t.after(() => store.close())
    const project = store.createProject(newProject.parse({
      requestId: randomUUID(), name: 'Recovery counts', environment: 'local-lab', seeds: [ORIGIN],
    }))
    const { id: runId } = store.createRun(newRun.parse({
      requestId: randomUUID(), projectId: project.id, goal: 'Count the repair',
      sourceMode: 'public', capabilityTier: 1, budgetUsd: 5, budgetRequests: 100,
    }))
    store.command(runCommand.parse({ requestId: randomUUID(), runId, action: 'discover', consent: true }))
    placeRun(store, runId, { status: 'running', phase: 'investigation' })
    const run = store.run(runId)
    const asset = run.candidates[0]!
    const [waiting, working] = ['Waiting', 'Working'].map(title => store.makeWorker(run, 'retest', asset, title, title))
    const step = store.addChainStep(run, {
      title: 'Interrupted', hypothesis: 'h', targetAssetIds: [asset.id], skills: ['bola'],
      dependsOnFactIds: [], dependsOnStepIds: [], sourceOrigins: [ORIGIN],
    })
    placeWorker(store, working!.id, { status: 'running', lease: randomUUID(), leaseExpiresAt: Date.now() + 30_000 })
    store.updateChainStep(step.id, { status: 'running', assignedWorkerId: working!.id })
    store.updateBoardMemberState(runId, 'coordinator', { state: 'working', activeAssignmentId: working!.id })
    store.recordLabContainer({ runId, containerName: 'kovo-lab-counted', status: 'running' }) // so that the whole report is an event

    store.recover()
    const event = store.client.prepare("SELECT detail FROM events WHERE kind = 'recovery.completed'").get() as { detail: string }
    const { pausedRuns, requeuedAssignments, requeuedSteps, resetBoardMembers } = JSON.parse(event.detail) as Record<string, number>
    assert.deepEqual([pausedRuns, requeuedAssignments, requeuedSteps, resetBoardMembers], [1, 1, 1, 1])
    assert.deepEqual([waiting, working].map(w => store.worker(w!.id).status), ['queued', 'queued'])
    assert.equal(store.run(runId).status, 'paused')
  })

  test('standalone Store(dir) stashes reclaimed lab_containers so AppRuntime.startupRecover() still hands them to LabRunner', async t => {
    const dir = makeTempDir(t, 'kovo-crash-standalone-')
    let runId: string
    {
      const seed = new Store(dir, { autoRecover: false })
      const project = seed.createProject(newProject.parse({
        requestId: randomUUID(), name: 'Standalone', environment: 'local-lab', seeds: [ORIGIN],
      }))
      runId = seed.createRun(newRun.parse({
        requestId: randomUUID(), projectId: project.id, goal: 'Test handoff',
        sourceMode: 'public', capabilityTier: 1, budgetUsd: 5, budgetRequests: 100,
      })).id
      seed.recordLabContainer({ runId, containerName: 'kovo-lab-stashed-1', status: 'running' })
      seed.close()
    }

    // Open standalone Store (auto-recovers by default) and attach to AppRuntime
    const standaloneStore = new Store(dir)
    const runtime = new AppRuntime({ dataDir: dir, store: standaloneStore, maintenance: false, autoStartMaintenance: false })
    t.after(async () => {
      if (!runtime.isDisposed) await runtime.dispose()
    })

    const { labRunner, removed, recoveries } = recordingLabRunner(t)
    const report = await runtime.startupRecover({ labRunner })
    assert.equal(recoveries(), 1)
    assert.deepEqual(
      report.reclaimedContainers,
      [{ runId, containerName: 'kovo-lab-stashed-1' }],
      'stashed containers from standalone Store constructor must still reach LabRunner.ensureStartupRecovery',
    )
    assert.deepEqual(removed(), ['kovo-lab-stashed-1'], 'the stashed container is force-removed by the real runner')
  })

  test('Execution.start() hands stashed startup lab containers to LabRunner without re-pausing newly created live runs', async t => {
    const dir = makeTempDir(t, 'kovo-crash-exec-start-')
    let crashedRunId: string
    {
      const seed = new Store(dir, { autoRecover: false })
      const project = seed.createProject(newProject.parse({
        requestId: randomUUID(), name: 'ExecStart', environment: 'local-lab', seeds: [ORIGIN],
      }))
      crashedRunId = seed.createRun(newRun.parse({
        requestId: randomUUID(), projectId: project.id, goal: 'Web startup recovery',
        sourceMode: 'public', capabilityTier: 1, budgetUsd: 5, budgetRequests: 100,
      })).id
      placeRun(seed, crashedRunId, { status: 'running' })
      seed.recordLabContainer({ runId: crashedRunId, containerName: 'kovo-lab-web-orphan', status: 'running' })
      seed.close()
    }

    const runtime = new AppRuntime({ dataDir: dir, maintenance: false, autoStartMaintenance: false })
    // Store open recovers pre-crash run and stashes kovo-lab-web-orphan; now seed a brand new live run!
    const liveProject = runtime.store.createProject(newProject.parse({
      requestId: randomUUID(), name: 'LiveAfterBoot', environment: 'public', seeds: [ORIGIN],
    }))
    const liveRunId = runtime.store.createRun(newRun.parse({
      requestId: randomUUID(), projectId: liveProject.id, goal: 'Fresh live run',
      sourceMode: 'public', capabilityTier: 1, budgetUsd: 5, budgetRequests: 100,
    })).id
    placeRun(runtime.store, liveRunId, { status: 'running', phase: 'investigation' })

    // The live run's status the instant the lab recovery reaches the container CLI (after its store pass).
    const statusAtRecovery: string[] = []
    const { labRunner, removed } = recordingLabRunner(t, () => {
      statusAtRecovery.push(runtime.store.run(liveRunId).status)
    })
    const exec = new Execution(runtime.store, {
      runtime,
      // Offline resolver: any accidental dial fails closed without a DNS lookup.
      broker: new RequestBroker({ resolve: async () => [] }),
      backend: stubBackend(),
      labRunner,
    })
    t.after(async () => {
      await exec.stop()
      await runtime.dispose()
    })

    exec.start()
    const deadline = Date.now() + 2_000
    while (!removed().includes('kovo-lab-web-orphan') && Date.now() < deadline) {
      await new Promise(resolve => setTimeout(resolve, 15))
    }

    assert.deepEqual(removed(), ['kovo-lab-web-orphan'], 'only the crashed container is removed (never the live run)')
    assert.ok(
      removed().includes('kovo-lab-web-orphan'),
      'crashed lab container must be delivered to labRunner.ensureStartupRecovery on Execution.start()',
    )
    assert.equal(runtime.store.run(crashedRunId).status, 'paused', 'pre-crash run stays paused')
    assert.equal(
      statusAtRecovery[0],
      'running',
      'freshly seeded live run MUST NOT be paused by Execution.start()',
    )
    assert.ok(!statusAtRecovery.includes('paused'), 'the lab recovery never pauses the live run')
  })
})

describe('Crash under an uncheckpointed WAL with a settlement mid-flight across concurrent workers', () => {
  test('worker-host exit -> AppRuntime.startupRecover(): 0 leaks, intact WAL, confirmed findings kept, USD cutoff holds', async t => {
    const dir = makeTempDir(t, 'kovo-crash-wal-')
    const handoffPath = join(makeTempDir(t, 'kovo-crash-wal-handoff-'), 'handoff.json')

    // 1. The worker host exits on its own (exit code 0, no signal) inside the open settlement transaction.
    const host = spawnSync(process.execPath, ['--input-type=module', '-e', CRASHED_WORKER_HOST, dir, handoffPath, ORIGIN], {
      encoding: 'utf8',
    })
    assert.equal(host.status, 0, host.stderr)
    assert.equal(host.signal, null, 'a controlled exit, never a signal')
    const seeded = JSON.parse(readFileSync(handoffPath, 'utf8')) as CrashedHostHandoff
    assert.notEqual(seeded.abortedFindingId, '', 'the host died inside the settlement transaction')
    const dbPath = join(dir, 'kovo.sqlite')
    assert.ok(existsSync(`${dbPath}-shm`), 'the crash left the -shm index behind')
    assert.ok(existsSync(`${dbPath}-wal`), 'the crash left the -wal behind')
    assert.ok(
      statSync(`${dbPath}-wal`).size > statSync(dbPath).size,
      'every committed page is still uncheckpointed in the -wal',
    )

    // The container engine still holds every lab container of both runs, a container B's in-flight worker launched
    // before its registry row landed, and one stack volume per container.
    const containers = new Map(seeded.containers.map(c => [c.containerName, c.runId]))
    containers.set(`kovo-lab-unrecorded-${seeded.runB}`, seeded.runB)
    const volumes = new Map([...containers].map(([name, runId]) => [name.replace('kovo-lab-', 'kovo-vol-'), runId]))
    const leakedBefore = { containers: [...containers.keys()], volumes: [...volumes.keys()] }
    const engine = labeledContainerEngine(containers, volumes)
    const labRunner = new LabRunner({
      ...{ docker: engine.exec, listSqliteFiles: noSqliteSearch },
      stateDir: makeTempDir(t, 'kovo-crash-wal-lab-'),
    })

    // 2. Boot on the crashed directory and run the real startup recovery.
    const timersBefore = liveTimers()
    const runtime = new AppRuntime({ dataDir: dir, autoRecoverStore: false, maintenance: false, autoStartMaintenance: false })
    t.after(async () => {
      if (!runtime.isDisposed) await runtime.dispose()
    })
    const store = runtime.store
    const recovery = await runtime.startupRecover({ labRunner })

    // 0 WAL corruption: the replayed -wal yields a consistent database with no dangling references.
    const integrity = store.client.prepare('PRAGMA integrity_check').all().map(r => (r as { integrity_check: string }).integrity_check)
    assert.deepEqual(integrity, ['ok'])
    assert.deepEqual(store.client.prepare('PRAGMA foreign_key_check').all(), [])

    // 0 leaked containers or volumes: every recorded, unrecorded and stack object is reaped exactly once.
    assert.equal(recovery.storeReport.pausedRuns, 2, 'both running runs are paused by recovery')
    assert.deepEqual(
      recovery.reclaimedContainers.map(c => c.containerName).sort(),
      seeded.containers.map(c => c.containerName).sort(),
      'every lab_containers row of the crashed host reaches the LabRunner',
    )
    assert.deepEqual([...containers.keys()], [], 'no lab container survives recovery')
    assert.deepEqual([...volumes.keys()], [], 'no lab volume survives recovery')
    for (const name of [...leakedBefore.containers, ...leakedBefore.volumes]) {
      assert.equal(engine.removals.get(name), 1, `${name} is removed exactly once`)
    }
    for (const runId of [seeded.runA, seeded.runB]) {
      assert.deepEqual(store.listLabContainers(runId), [], 'no lab_containers row outlives its container')
    }

    // 100% retention of already-confirmed findings; the aborted settlement left no trace.
    for (const [runId, findingId] of [[seeded.runA, seeded.settledA], [seeded.runB, seeded.settledB]] as const) {
      assert.equal(store.confirmedFindingCount(runId), 1)
      assert.deepEqual(store.queryFindings(runId, { status: 'confirmed' }).map(f => f.id), [findingId])
    }
    const abortedRows = store.client
      .prepare('SELECT count(*) AS c FROM findings WHERE id = ?')
      .get(seeded.abortedFindingId) as { c: number }
    assert.equal(Number(abortedRows.c), 0, 'the uncommitted settlement never surfaces as a finding')

    // The scan workers ended, since a resumed scan makes its own, and every run is live-consistent.
    for (const workerId of seeded.workerIds) assert.equal(store.worker(workerId).status, 'canceled')
    for (const runId of [seeded.runA, seeded.runB]) {
      const run = store.run(runId)
      assert.equal(run.status, 'paused')
      const violations = checkRunLiveness({
        run,
        assignments: store.workerList(runId),
        chainSteps: store.listChainSteps(runId, run.goalRevision),
        boardMembers: store.listBoardMembers(runId),
        approvalRequests: store.listApprovalRequests(runId),
        approvalLeases: store.listApprovalLeases(runId),
      })
      assert.deepEqual(violations, [], `recovered run ${runId} has 0 liveness violations`)
    }

    // Strict USD budget: only committed spend counts, and the run whose bill reached its budget at the crash may
    // not run on after recovery; the run with headroom resumes.
    assert.equal(store.run(seeded.runA).spentUsd, 0.4, 'the aborted settlement spend is not billed')
    assert.equal(store.run(seeded.runB).spentUsd, 1)
    for (const runId of [seeded.runA, seeded.runB]) {
      store.command(runCommand.parse({ requestId: randomUUID(), runId, action: 'resume' }))
    }
    assert.equal(store.checkBudgetExceeded(seeded.runA), false)
    assert.equal(store.run(seeded.runA).status, 'running')
    assert.equal(store.checkBudgetExceeded(seeded.runB), true)
    assert.equal(store.run(seeded.runB).status, 'budget_paused', 'the exhausted run is cut off at its USD budget')
    assert.throws(
      () => store.command(runCommand.parse({ requestId: randomUUID(), runId: seeded.runB, action: 'resume' })),
      /Raise the run budget/,
    )

    // 0 active timers once the runtime is disposed; the WAL is checkpointed and the database still verifies.
    await runtime.dispose()
    assert.equal(liveTimers(), timersBefore, 'recovery left no live timer behind')
    assert.equal(existsSync(`${dbPath}-wal`), false, 'the clean close checkpointed and removed the -wal')
    const reopened = new DatabaseSync(dbPath, { readOnly: true })
    try {
      assert.deepEqual(
        reopened.prepare('PRAGMA integrity_check').all().map(r => (r as { integrity_check: string }).integrity_check),
        ['ok'],
      )
      const confirmedIds = reopened
        .prepare("SELECT id FROM findings WHERE status = 'confirmed' ORDER BY id")
        .all()
        .map(r => (r as { id: string }).id)
      assert.deepEqual(confirmedIds, [seeded.settledA, seeded.settledB].sort())
    } finally {
      reopened.close()
    }
  })
})
