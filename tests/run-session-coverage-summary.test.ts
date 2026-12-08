/**
 * C39-W0-E: the plain host `RunCoverageSummary` round-trips with zero schema migrations — `closeRunSession` builds it
 * from attested host state, `Store.writeReport` persists it inside `reports.body`, the portable ProofReceipt export
 * carries its counts (never the resume snapshot), and `--resume-run` hydrates only the saved OPEN obligations.
 * Legacy reports without a summary (and runs without a report) load as a clean `null`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { readRunCoverageSummary } from '../src/shared/coverage-summary.ts'
import type { RunCoverageSummary } from '../src/domain.ts'
import { composeRun, type RunComposeDeps } from '../src/server/app/compose/compose-run.ts'
import { buildReceiptExportCoverageSummary } from '../src/server/app/export/receipt-export-records.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import {
  hydrateResumeRunFrontier,
  loadResumeRunOpenFrontier,
} from '../src/server/engine/live-bootstrap.ts'
import {
  buildRunCoverageSummary,
  resumeRunFrontierOnOpen,
} from '../src/server/orchestration/run-coverage-summary.ts'
import { openRunSession } from '../src/server/orchestration/run-session.ts'
import { createLlmTurnSource } from '../src/server/orchestration/run-session-turn-sources.ts'
import { exportRunReceiptBundle } from '../src/server/receipt-export.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { FrontierStore, type FrontierItem } from '../src/server/storage/repos/frontier-store.ts'
import { Store } from '../src/server/store.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'https://coverage.example.test'

const broker = {
  executeHttp: async (req: BrokerHttpRequest) => ({
    origin: req.origin,
    finalOrigin: req.origin,
    redirectOrigins: [],
    method: req.method,
    pathAndQuery: req.pathAndQuery,
    personaHandle: null,
    status: 404,
    mediaType: 'application/json',
    reqHeaders: {},
    respHeaders: { 'content-type': 'application/json' },
    body: '{}',
    durationMs: 1,
  }),
}

const item = (
  over: Partial<FrontierItem> & Pick<FrontierItem, 'itemKey' | 'status'>,
): FrontierItem => ({
  lane: 'lead',
  protocol: 'rest',
  origin: ORIGIN,
  classSig: 'rest:read',
  score: 1,
  tieKey: over.itemKey,
  features: {},
  payload: { op: over.itemKey },
  attempts: 1,
  ...over,
})

test('buildRunCoverageSummary: routes/modules inspected, Good-Turing gtC, outcome classes and attested tiers', () => {
  const secret = `tok_cov_${randomUUID().replace(/-/g, '')}`
  const summary = buildRunCoverageSummary({
    routes: [
      { origin: ORIGIN, method: 'GET', pathTemplate: '/api/notes/:id' },
      { origin: ORIGIN, method: 'POST', pathTemplate: '/api/notes' },
      { origin: ORIGIN, method: 'DELETE', pathTemplate: '/api/notes/{id}' },
    ],
    moduleRoutes: [
      { method: 'GET', pathTemplate: '/api/notes/:id', sourceFile: 'src/notes.ts' },
      { method: 'ALL', pathTemplate: '/api/notes', sourceFile: 'src/notes-index.ts' },
      { method: 'GET', pathTemplate: '/api/audit', sourceFile: 'src/audit.ts' },
    ],
    observed: [
      { method: 'GET', origin: ORIGIN, pathAndQuery: '/api/notes/101', count: 2 },
      { method: 'GET', origin: ORIGIN, pathAndQuery: '/api/notes/102?x=1', count: 1 },
      { method: 'POST', origin: ORIGIN, pathAndQuery: '/api/notes', count: 1 },
    ],
    obligations: [
      item({ itemKey: 'a', status: 'confirmed', features: { settledTier: 1 } }),
      item({ itemKey: 'b', status: 'enforced_control', features: { settledTier: 2 } }),
      item({ itemKey: 'c', status: 'not_applicable', features: { settledTier: 0 } }),
      item({ itemKey: 'd', status: 'transient_error' }),
      item({ itemKey: 'e', status: 'queued', payload: { token: secret } }),
      item({ itemKey: 'obs', status: 'queued', lane: 'observation' }),
    ],
    stopReason: 'budget_exhausted',
    secrets: [{ value: secret, placeholder: '<persona-token>' }],
  })
  assert.deepEqual(summary.routes, { known: 3, inspected: 2 })
  assert.deepEqual(summary.modules, { known: 3, inspected: 2 })
  assert.equal(summary.hasUninspectedModules, true)
  // species: GET /api/notes/:id (3 exchanges), POST /api/notes (1) => n = 4, f1 = 1.
  assert.equal(summary.gtC, 0.75)
  assert.deepEqual(summary.outcomes, {
    confirmed: 1,
    enforced_control: 1,
    not_applicable: 1,
    blocked_missing_prereq: 0,
    transient_error: 1,
    open: 1,
  })
  assert.deepEqual(
    summary.settledByTier,
    { tier0: 1, tier1: 1, tier2: 1, unattributed: 0 },
    'only terminal classes are settled: transient_error is still owed',
  )
  assert.equal(summary.stopReason, 'budget_exhausted')
  assert.deepEqual(
    summary.openFrontierSnapshot?.map(o => o.itemKey),
    ['d', 'e'],
    'only non-terminal obligation-lane rows are saved',
  )
  const payloadJson = summary.openFrontierSnapshot?.find(o => o.itemKey === 'e')?.payloadJson ?? ''
  assert.equal(payloadJson.includes(secret), false, 'saved payloads are secret-redacted')
  assert.equal(Object.hasOwn(summary, 'overallScore'), false, 'no composite score')

  const empty = buildRunCoverageSummary({
    routes: [],
    moduleRoutes: [],
    observed: [],
    obligations: [],
    stopReason: 'completed',
    secrets: [],
  })
  assert.equal(empty.gtC, null, 'no observations => no Good-Turing estimate')
  assert.equal(empty.hasUninspectedModules, false)
  assert.equal(Object.hasOwn(empty, 'openFrontierSnapshot'), false)
})

test('closeRunSession persists coverageSummary in reports.body, exports its counts, and --resume-run hydrates OPEN work', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-coverage-summary-'))
  const storage = new Store(dir)
  const { runId } = await setupApprovedRun(storage, {
    environment: 'public',
    seeds: [ORIGIN],
    tier: 2,
    budgetRequests: 200,
    personas: [
      {
        handle: 'owner-a',
        roleLabel: 'org-a owner',
        authKind: 'bearer',
        secret: `tok_cov_a_${randomUUID().replace(/-/g, '')}`,
      },
    ],
  })
  for (const [method, pathTemplate] of [
    ['GET', '/api/notes/:id'],
    ['POST', '/api/notes'],
  ] as const) {
    storage.upsertEndpoint({ runId, origin: ORIGIN, method, pathTemplate, source: 'openapi' })
  }
  storage.updateRun(runId, { status: 'running', phase: 'threat_model' })
  t.after(() => {
    disposeRunScope(runId)
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const deps: RunComposeDeps = {
    storage,
    broker: broker as never,
    personaAuth: new PersonaAuthManager(),
    canaryBroker: new CanaryBroker({ storage }),
    profiles: [],
    signal: new AbortController().signal,
    maxDurationMs: 60_000,
    permitted: () => true,
  }
  const graph = composeRun(deps, storage.run(runId))
  const session = openRunSession(graph, storage.run(runId), createLlmTurnSource())
  assert.equal(graph.trace.get('seam.frontier.resumed'), 0, 'no prior report => nothing to resume')

  for (const pathAndQuery of ['/api/notes/1', '/api/notes/2', '/api/notes/3', '/api/notes']) {
    storage.recordExchange({
      runId,
      assignmentId: session.assignment.id,
      scopeRevision: storage.run(runId).scopeRevision,
      origin: ORIGIN,
      finalOrigin: ORIGIN,
      redirectOrigins: [],
      method: pathAndQuery === '/api/notes' ? 'POST' : 'GET',
      pathAndQuery,
      status: 200,
      mediaType: 'application/json',
      reqHeaders: {},
      respHeaders: {},
      body: '{}',
      durationMs: 1,
    })
  }
  const frontier = new FrontierStore({ db: storage.client, runId })
  frontier.put(item({ itemKey: 'settled-1', status: 'confirmed', features: { settledTier: 1 } }))
  frontier.put(
    item({ itemKey: 'blocked-1', status: 'blocked_missing_prereq', attempts: 1 }),
  )
  frontier.put(item({ itemKey: 'transient-1', status: 'transient_error', attempts: 3 }))
  frontier.put(item({ itemKey: 'open-1', status: 'queued', attempts: 2 }))
  frontier.put(item({ itemKey: 'open-2', status: 'queued' }))
  frontier.close()

  session.close({
    workerStatus: 'complete',
    workerOutcome: 'done',
    turnsUsed: 0,
    partialReport: false,
    runStatus: 'complete',
    threatModel: null,
    sweep: null,
  })
  assert.equal(storage.run(runId).status, 'complete')
  assert.equal(graph.trace.get('seam.coverage_summary.persisted'), 1)

  const report = storage.runDetail(runId).reports[0]
  assert.ok(report, 'closing report written')
  const persisted = readRunCoverageSummary(report.body)
  assert.ok(persisted, 'reports.body.coverageSummary round-trips')
  assert.deepEqual(persisted, report.body.coverageSummary)
  assert.deepEqual(persisted.routes, { known: 2, inspected: 2 })
  assert.equal(persisted.gtC, 0.75, 'GET /api/notes/:id x3 + POST /api/notes x1')
  assert.equal(persisted.outcomes.confirmed, 1)
  assert.equal(persisted.outcomes.blocked_missing_prereq, 1)
  assert.equal(persisted.outcomes.transient_error, 1)
  assert.equal(persisted.outcomes.open, 2)
  assert.deepEqual(
    persisted.settledByTier,
    { tier0: 0, tier1: 1, tier2: 0, unattributed: 0 },
    'blocked / transient rows are never counted settled',
  )
  assert.equal(persisted.stopReason, 'completed')
  assert.deepEqual(persisted.openFrontierSnapshot?.map(o => o.itemKey).sort(), [
    'blocked-1',
    'open-1',
    'open-2',
    'transient-1',
  ])

  // Portable export: counts only, never the resume snapshot.
  const bundle = exportRunReceiptBundle(storage, runId, {
    signing: { algorithm: 'hmac-sha256', secret: 'coverage-summary-test-key' },
  })
  const { openFrontierSnapshot: _snapshot, ...portable } = persisted as RunCoverageSummary
  assert.deepEqual(bundle.payload.coverageSummary, portable)
  assert.equal(JSON.stringify(bundle.payload).includes('openFrontierSnapshot'), false)

  // --resume-run into a fresh run frontier: only OPEN obligations hydrate; settled ones are never re-queued.
  const snapshot = loadResumeRunOpenFrontier(storage, runId)
  assert.ok(snapshot)
  const resumed = new FrontierStore({
    db: join(dir, 'resumed-frontier.sqlite'),
    runId: 'resumed-run',
  })
  t.after(() => resumed.close())
  resumed.put(item({ itemKey: 'open-2', status: 'enforced_control' }))
  assert.deepEqual(hydrateResumeRunFrontier(resumed, snapshot), { hydrated: 3, alreadyPresent: 1 })
  assert.equal(resumed.get('open-1')?.attempts, 2, 'attempt counts carry over')
  assert.deepEqual(
    ['blocked-1', 'transient-1'].map(k => [resumed.get(k)?.status, resumed.get(k)?.attempts]),
    [
      ['blocked_missing_prereq', 1],
      ['transient_error', 3],
    ],
    'non-terminal rows resume with their class and attempts',
  )
  assert.deepEqual(resumed.get('open-1')?.payload, { op: 'open-1' })
  assert.equal(
    resumed.get('open-2')?.status,
    'enforced_control',
    'existing rows are never overwritten',
  )
  assert.equal(resumed.get('settled-1'), undefined, 'settled obligations are not re-probed')

  // Session-open hydration of the same run (a paused run resuming): rows already durable => nothing re-seeded.
  const reopened = resumeRunFrontierOnOpen(graph, runId)
  assert.deepEqual(reopened, { hydrated: 0, alreadyPresent: 4 })
})

test('legacy reports without coverageSummary and runs without a report load as a clean null', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-coverage-legacy-'))
  const storage = new Store(dir)
  const { runId } = await setupApprovedRun(storage, {
    environment: 'public',
    seeds: [ORIGIN],
    tier: 2,
  })
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  assert.equal(loadResumeRunOpenFrontier(storage, runId), null, 'no report yet')
  storage.writeReport(storage.run(runId), true)
  const legacy = storage.runDetail(runId).reports[0]
  assert.ok(legacy)
  assert.equal(
    Object.hasOwn(legacy.body, 'coverageSummary'),
    false,
    'no summary unless the session close supplies one',
  )
  assert.equal(loadResumeRunOpenFrontier(storage, runId), null, 'legacy report => null')
  assert.equal(buildReceiptExportCoverageSummary(storage.db, runId), undefined)
  const trace = { count: () => assert.fail('nothing to resume') }
  assert.equal(
    resumeRunFrontierOnOpen(
      { storage, frontierStore: { db: storage.client, runId }, trace: trace as never },
      runId,
    ),
    null,
  )
  assert.equal(
    readRunCoverageSummary({ coverageSummary: { schemaVersion: 2 } }),
    null,
    'unknown schema => null',
  )
  assert.equal(readRunCoverageSummary(null), null)
})
