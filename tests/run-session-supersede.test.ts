/**
 * Rung-1 (<5s, no network): a v9 run session owns its run only at the goal/scope revisions it opened at. An operator
 * revise / scope edit supersedes it — closing it `complete` must leave the run `running` for the successor task (no
 * report). A clean twin at the same revisions settles exactly as before. The task's OWN Phase-0 auto-admission bumps
 * `scopeRevision` without superseding the task; an interleaved operator scope edit still does.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { Execution } from '../src/server/execution.ts'
import type { ExecCoordinatorTask } from '../src/server/orchestration/exec-exchange.ts'
import type { ExecReconPlanner } from '../src/server/orchestration/planner/exec-recon-planner.ts'
import { adoptOwnScopeAdmissions } from '../src/server/orchestration/run-revision-ownership.ts'
import { openRunSession } from '../src/server/orchestration/run-session.ts'
import { startLiveTier2JudgedPass } from '../src/server/orchestration/run-session-judged.ts'
import { closeRunSession } from '../src/server/orchestration/run-session-close.ts'
import { createLlmTurnSource } from '../src/server/orchestration/run-session-turn-sources.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { Store } from '../src/server/store.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'https://supersede.example.test'

async function runningRun(t: TestContext): Promise<{ storage: Store; runId: string }> {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-supersede-'))
  const storage = new Store(dir)
  const { runId } = await setupApprovedRun(storage, {
    environment: 'public',
    seeds: [ORIGIN],
    tier: 2,
    budgetRequests: 10,
  })
  storage.updateRun(runId, { status: 'running', phase: 'threat_model' })
  t.after(() => {
    disposeRunScope(runId)
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  return { storage, runId }
}

function openSession(storage: Store, runId: string) {
  const graph = composeRun(
    {
      storage,
      broker: {
        executeHttp: async () => {
          throw new Error('no network in supersede test')
        },
      } as never,
      personaAuth: new PersonaAuthManager(),
      canaryBroker: new CanaryBroker({ storage }),
      profiles: [],
      signal: new AbortController().signal,
      maxDurationMs: 60_000,
      permitted: () => true,
    },
    storage.run(runId),
  )
  return openRunSession(graph, storage.run(runId), createLlmTurnSource())
}

function closeComplete(session: ReturnType<typeof openSession>): void {
  closeRunSession(
    session,
    {
      workerStatus: 'complete',
      workerOutcome: 'done',
      turnsUsed: 0,
      partialReport: false,
      runStatus: 'complete',
      threatModel: null,
      sweep: null,
    },
    () => {},
    null,
    startLiveTier2JudgedPass,
  )
}

const reportEvents = (storage: Store, runId: string) =>
  storage
    .eventsAfter(runId, 0)
    .filter(e => e.kind === 'report.partial' || e.kind === 'report.complete')

describe('superseded run session settlement', () => {
  test('a session closing complete after an operator revise leaves the run running with no report', async t => {
    const { storage, runId } = await runningRun(t)
    const session = openSession(storage, runId)
    const opened = storage.run(runId)
    // Operator revise: goalRevision + 1, phase back to threat_model, status stays running.
    storage.updateRun(runId, { goalRevision: opened.goalRevision + 1, phase: 'threat_model' })

    closeComplete(session)

    const after = storage.run(runId)
    assert.equal(after.status, 'running', 'the successor task owns the revised run')
    assert.equal(after.phase, 'threat_model')
    assert.deepEqual(reportEvents(storage, runId), [], 'a superseded session writes no report')
    const superseded = storage
      .eventsAfter(runId, 0)
      .filter(e => e.kind === 'run.session.superseded')
    assert.equal(superseded.length, 1)
    assert.equal(superseded[0]!.detail?.assignmentId, session.assignment.id)
    assert.equal(superseded[0]!.detail?.requestedStatus, 'complete')
    assert.equal(superseded[0]!.detail?.pinnedGoalRevision, opened.goalRevision)
    assert.equal(superseded[0]!.detail?.runGoalRevision, opened.goalRevision + 1)
  })

  test('a mid-run scope edit also supersedes the session', async t => {
    const { storage, runId } = await runningRun(t)
    const session = openSession(storage, runId)
    storage.updateRun(runId, { scopeRevision: storage.run(runId).scopeRevision + 1 })

    closeComplete(session)

    assert.equal(storage.run(runId).status, 'running')
    assert.deepEqual(reportEvents(storage, runId), [])
  })

  test('clean twin: a session still at its revisions settles complete and writes the report', async t => {
    const { storage, runId } = await runningRun(t)
    const session = openSession(storage, runId)

    closeComplete(session)

    const after = storage.run(runId)
    assert.equal(after.status, 'complete')
    assert.equal(after.phase, 'complete')
    assert.deepEqual(
      reportEvents(storage, runId).map(e => e.kind),
      ['report.complete'],
    )
    assert.equal(
      storage.eventsAfter(runId, 0).some(e => e.kind === 'run.session.superseded'),
      false,
    )
  })
})

type ExecutionInternals = {
  reconPlanner: ExecReconPlanner
  currentCoordinator(runId: string, task: ExecCoordinatorTask): boolean
}

function execution(t: TestContext, storage: Store): ExecutionInternals {
  const backend = {
    name: 'stub-supersede',
    async run() {
      throw new Error('stub backend must not be invoked')
    },
  } as unknown as WorkerBackend
  const exec = new Execution(storage, { broker: new RequestBroker(), backend })
  t.after(() => {
    try {
      ;(exec as unknown as { close?: () => void }).close?.()
    } catch {
      /* best-effort */
    }
  })
  return exec as unknown as ExecutionInternals
}

describe('task-owned Phase-0 scope admissions', () => {
  async function admitOwnSubdomain(t: TestContext) {
    const { storage, runId } = await runningRun(t)
    const exec = execution(t, storage)
    const start = storage.run(runId)
    const task: ExecCoordinatorTask = {
      controller: new AbortController(),
      goalRevision: start.goalRevision,
      scopeRevision: start.scopeRevision,
    }
    const admit = storage.runsRepo.admitDynamicOrigin({
      runId,
      origin: `https://api-${randomUUID().slice(0, 6)}.supersede.example.test`,
      source: 'phase0_ct_discovery',
      reason: 'phase0_subdomain_auto_admit',
    })
    assert.equal(admit.admitted, true, 'fixture must auto-admit one subdomain')
    assert.equal(admit.scopeRevision, start.scopeRevision + 1)
    // Phase-0 already mapped the surface, so `prepareRunForV9` goes straight to its ownership check.
    storage.updateRun(runId, { phase0CompletedAt: Date.now() })
    return { storage, runId, exec, task }
  }

  test("the task's own auto-admit bump does not supersede (abort) the task", async t => {
    const { storage, runId, exec, task } = await admitOwnSubdomain(t)
    assert.equal(
      exec.currentCoordinator(runId, task),
      false,
      'unadopted, the own admit looks like a supersede',
    )

    adoptOwnScopeAdmissions(task, 1, storage.run(runId))

    assert.equal(task.scopeRevision, storage.run(runId).scopeRevision)
    assert.equal(exec.currentCoordinator(runId, task), true, 'the wake loop keeps the task')
    const prepared = await exec.reconPlanner.prepareRunForV9(storage.run(runId), task)
    assert.equal(prepared.scopeRevision, task.scopeRevision)
    assert.equal(task.controller.signal.aborted, false)
  })

  test('an operator scope edit interleaved with the admit still supersedes the task before a session opens', async t => {
    const { storage, runId, exec, task } = await admitOwnSubdomain(t)
    const pinned = task.scopeRevision
    storage.updateRun(runId, { scopeRevision: storage.run(runId).scopeRevision + 1 }) // operator edit

    adoptOwnScopeAdmissions(task, 1, storage.run(runId))

    assert.equal(task.scopeRevision, pinned, 'an operator edit is never adopted as the task own')
    assert.equal(exec.currentCoordinator(runId, task), false)
    await assert.rejects(exec.reconPlanner.prepareRunForV9(storage.run(runId), task), /superseded/)
    assert.equal(task.controller.signal.aborted, true, 'superseded preparation aborts its task')
    assert.equal(
      storage.eventsAfter(runId, 0).filter(e => e.kind === 'run.session.superseded').length,
      1,
    )
  })
})
