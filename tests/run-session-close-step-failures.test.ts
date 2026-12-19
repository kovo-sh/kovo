/**
 * Rung-1 (<5s, no network): `closeRunSession` never swallows a failed close step. Every throw is attributed to a named
 * step as a `seam.close.step_failed` run event, counted in the `seam.session.closed` detail, and the remaining steps
 * still run (the run row settles). With the store closed, `closeUnsettledRun` surfaces its failure as a process warning.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { openRunSession } from '../src/server/orchestration/run-session.ts'
import { startLiveTier2JudgedPass } from '../src/server/orchestration/run-session-judged.ts'
import {
  closeRunSession,
  closeUnsettledRun,
} from '../src/server/orchestration/run-session-close.ts'
import { createLlmTurnSource } from '../src/server/orchestration/run-session-turn-sources.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'https://close-steps.example.test'

async function approvedRunningRun(storage: Store): Promise<string> {
  const { runId } = await setupApprovedRun(storage, {
    environment: 'public',
    seeds: [ORIGIN],
    tier: 2,
    budgetRequests: 10,
    personas: [
      {
        handle: 'owner-a',
        roleLabel: 'org-a owner',
        authKind: 'bearer',
        secret: `tok_close_${randomUUID().replace(/-/g, '')}`,
      },
    ],
  })
  storage.updateRun(runId, { status: 'running', phase: 'threat_model' })
  return runId
}

test('closeRunSession reports + counts each failed step and still settles the run', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-close-steps-'))
  const storage = new Store(dir)
  const runId = await approvedRunningRun(storage)
  t.after(() => {
    disposeRunScope(runId)
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const personaAuth = new PersonaAuthManager()
  const graph = composeRun(
    {
      storage,
      broker: {
        executeHttp: async () => {
          throw new Error('no network in close test')
        },
      } as never,
      personaAuth,
      canaryBroker: new CanaryBroker({ storage }),
      profiles: [],
      signal: new AbortController().signal,
      maxDurationMs: 60_000,
      permitted: () => true,
    },
    storage.run(runId),
  )
  const session = openRunSession(graph, storage.run(runId), createLlmTurnSource())
  personaAuth.stopRunRefreshers = () => {
    throw new RangeError('refresher teardown failed')
  }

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
    () => {
      throw new TypeError('clone dispose failed')
    },
    () => {
      throw new Error('claim release failed')
    },
    startLiveTier2JudgedPass,
  )

  const events = storage.eventsAfter(runId, 0)
  const failed = events.filter(e => e.kind === 'seam.close.step_failed')
  assert.deepEqual(
    failed.map(e => [e.detail?.step, e.detail?.errorName]),
    [
      ['dispose_clones', 'TypeError'],
      ['stop_refreshers', 'RangeError'],
      ['release_live_claim', 'Error'],
    ],
  )
  for (const e of failed) assert.equal(e.detail?.assignmentId, session.assignment.id)
  const closed = events.find(e => e.kind === 'seam.session.closed')
  assert.ok(closed, 'session close event still written after failed steps')
  assert.deepEqual(closed.detail?.stepsFailed, [
    'dispose_clones',
    'stop_refreshers',
    'release_live_claim',
  ])
  assert.equal(storage.run(runId).status, 'complete', 'later close steps still settle the run')
  assert.equal(graph.trace.get('seam.session.closed'), 1)
})

test('closeUnsettledRun surfaces a closed-store failure as a KOVO_SESSION_CLOSE warning', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-close-unsettled-'))
  const storage = new Store(dir)
  const runId = await approvedRunningRun(storage)
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  storage.close()
  const warnings: Error[] = []
  const onWarning = (w: Error) => void warnings.push(w)
  process.on('warning', onWarning)
  t.after(() => void process.off('warning', onWarning))

  closeUnsettledRun(storage, runId, false)
  await new Promise(resolve => setImmediate(resolve))

  const ours = warnings.filter(w => (w as Error & { code?: string }).code === 'KOVO_SESSION_CLOSE')
  assert.equal(ours.length, 1)
  assert.match(ours[0]!.message, /close_unsettled_run failed/)
})
