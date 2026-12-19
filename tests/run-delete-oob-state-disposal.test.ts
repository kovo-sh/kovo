/**
 * R7 run-scoped disposal: the production delete paths (`runs.delete` RPC → `deleteRunWithActiveGuard`,
 * `projects.delete` RPC → `deleteProjectWithActiveGuard`) must drop every in-process OOB record held for the deleted
 * run — the verifier's request-side carriers (path, headers, body), the K4 custody boundaries, and
 * `Execution.lastOobDrain`. Clean twins pin that a sibling run's state survives the delete and that a delete aborted
 * by the in-tx quiescence re-check (run reactivated) leaves the live run's state intact.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { Execution } from '../src/server/execution.ts'
import type { OobDrainResult } from '../src/server/orchestration/assignments/oob-drain.ts'
import {
  deleteProjectWithActiveGuard,
  deleteRunWithActiveGuard,
  RunDeleteBusyError,
} from '../src/server/storage/store-facade-delete-guard.ts'
import type { Store } from '../src/server/store.ts'
import type { ExecVerifier, OobCarrierRecord } from '../src/server/verify/inline/exec-verify.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'https://run-delete-oob.example.invalid'
const TOKEN = 'kovocanaryrundelete0123456789abcdef'
const CARRIER_ID = 'ex-run-delete-carrier'

type OobInternals = { verifier: ExecVerifier; lastOobDrain: Map<string, OobDrainResult> }

function carrier(): OobCarrierRecord {
  return {
    exchangeId: CARRIER_ID,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/webhooks/test',
    status: 202,
    personaHandle: 'member_a',
    assignmentId: 'assign-run-delete',
    reqHeaders: { 'content-type': 'application/json', authorization: 'Bearer member-a-session' },
    respHeaders: {},
    requestBody: JSON.stringify({ callbackUrl: `http://127.0.0.1:9999/c/${TOKEN}` }),
    responseBody: '{"queued":true}',
  }
}

async function seedOobState(
  execution: Execution,
  storage: Store,
): Promise<{ runId: string; projectId: string }> {
  const { run } = await setupApprovedRun(storage, {
    environment: 'public',
    seeds: [ORIGIN],
    tier: 2,
  })
  const oob = execution as unknown as OobInternals
  oob.verifier.attestOobCustody(run.id, {
    token: TOKEN,
    boundary: { tier: 'response_secret_readback', probeExchangeId: CARRIER_ID },
    carrier: carrier(),
  })
  // Real drain on an empty relay records the run's drain summary in `lastOobDrain`.
  await execution.drainPendingOob(run.id, { graceMs: 0, pollMs: 1 })
  assertOobStatePresent(oob, run.id)
  return { runId: run.id, projectId: run.projectId }
}

function assertOobStatePresent(oob: OobInternals, runId: string): void {
  assert.ok(oob.verifier.getOobCarrier(runId, TOKEN), 'OOB carrier recorded for the run')
  assert.ok(oob.verifier.getOobCustodyBoundary(runId, TOKEN), 'custody boundary recorded')
  assert.ok(oob.lastOobDrain.has(runId), 'drain summary recorded for the run')
}

function assertOobStateDisposed(oob: OobInternals, runId: string): void {
  assert.equal(
    oob.verifier.getOobCarrier(runId, TOKEN),
    undefined,
    'deleted run keeps OOB carrier request material',
  )
  assert.equal(
    oob.verifier.getOobCustodyBoundary(runId, TOKEN),
    undefined,
    'deleted run keeps OOB custody boundary',
  )
  assert.equal(oob.lastOobDrain.has(runId), false, 'deleted run keeps lastOobDrain summary')
}

function harness(
  t: Parameters<typeof makeStore>[0],
  prefix: string,
): { storage: Store; execution: Execution } {
  const { storage } = makeStore(t, prefix)
  const execution = new Execution(storage)
  t.after(() => execution.stop())
  return { storage, execution }
}

test('runs.delete path disposes the run OOB carriers, custody and drain summary; sibling run keeps its state', async t => {
  const { storage, execution } = harness(t, 'kovo-run-delete-oob-')
  const { runId } = await seedOobState(execution, storage)
  const sibling = await seedOobState(execution, storage)

  const result = await deleteRunWithActiveGuard(storage, execution, execution.labRunner, {
    runId,
    stopActive: true,
  })
  assert.equal(result.deleted, true, 'run rows deleted')
  const oob = execution as unknown as OobInternals
  assertOobStateDisposed(oob, runId)
  assertOobStatePresent(oob, sibling.runId)
})

test('projects.delete path disposes OOB state for every run in the project', async t => {
  const { storage, execution } = harness(t, 'kovo-project-delete-oob-')
  const { runId, projectId } = await seedOobState(execution, storage)

  const result = await deleteProjectWithActiveGuard(storage, execution, execution.labRunner, {
    projectId,
    stopActive: true,
  })
  assert.equal(result.deleted, true, 'project rows deleted')
  assertOobStateDisposed(execution as unknown as OobInternals, runId)
})

test('clean twin: a delete aborted by a concurrent reactivation keeps the live run OOB state', async t => {
  const { storage, execution } = harness(t, 'kovo-run-delete-oob-abort-')
  const { runId } = await seedOobState(execution, storage)
  storage.updateRun(runId, { status: 'paused' })
  const reactivating = {
    wake: () => execution.wake(),
    getLabTargetHandle: (id: string) => execution.getLabTargetHandle(id),
    isRunTrackedActive: (id: string) => execution.isRunTrackedActive(id),
    forgetDeletedRun: (id: string) => execution.forgetDeletedRun(id),
    disposeRun: async (id: string) => {
      storage.updateRun(id, { status: 'running' })
      return { tasksTimedOut: 0 }
    },
  }

  await assert.rejects(
    () => deleteRunWithActiveGuard(storage, reactivating, execution.labRunner, { runId }),
    RunDeleteBusyError,
  )
  assertOobStatePresent(execution as unknown as OobInternals, runId)
})
