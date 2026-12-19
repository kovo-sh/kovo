/**
 * Storage write contracts behind the findings facade:
 *   1. `noteEndpointProbe` (no live status) decides "unrecorded 404 probe" from the run's WHOLE exchange history for
 *      the origin+method: a 404-only route buried past one scan page must not self-register (fail-open pin), and a
 *      route with a single old non-404 exchange still registers (clean twin);
 *   2. a verification-lead operator note is redacted before it is stored and an over-ceiling note fails closed;
 *   3. resource samples upsert on their identity key and a redacted sample never overwrites a replayable one.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import test, { type TestContext } from 'node:test'
import {
  OPERATOR_NOTE_MAX_CHARS,
  ROUTE_PROBE_EXCHANGE_PAGE_ROWS,
} from '../src/server/core/budgets/run-safety-budgets-storage.ts'
import type { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4417'

async function approvedRun(t: TestContext) {
  const labEnv = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => labEnv[Symbol.dispose]())
  const { storage } = makeStore(t, 'kovo-endpoint-probe-')
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'probe', 'test')
  return { storage, run, assignment }
}

/** Raw exchange row (bypasses the in-memory recent-route cache, as after a restart or cache eviction). */
function insertExchange(
  storage: Store,
  ids: { runId: string; assignmentId: string },
  pathAndQuery: string,
  status: number,
  createdAt: number,
): void {
  storage.client
    .prepare(
      `INSERT INTO broker_exchanges (id, run_id, assignment_id, scope_revision, origin, final_origin,
         redirect_origins, method, path_and_query, status, media_type, req_headers, resp_headers, body_preview,
         body_sha256, duration_ms, created_at)
       VALUES (?, ?, ?, 1, ?, ?, '[]', 'GET', ?, ?, 'application/json', '{}', '{}', '', '', 1, ?)`,
    )
    .run(randomUUID(), ids.runId, ids.assignmentId, ORIGIN, ORIGIN, pathAndQuery, status, createdAt)
}

test('noteEndpointProbe: the 404 verdict spans the whole exchange history, not one newest page', async t => {
  const { storage, run, assignment } = await approvedRun(t)
  const ids = { runId: run.id, assignmentId: assignment.id }
  insertExchange(storage, ids, '/api/ghost', 404, 1)
  insertExchange(storage, ids, '/api/live', 200, 2)
  insertExchange(storage, ids, '/api/live', 404, 3)
  for (let i = 0; i < ROUTE_PROBE_EXCHANGE_PAGE_ROWS + 50; i++) {
    insertExchange(storage, ids, `/api/filler-${i}`, 200, 100 + i)
  }
  const probe = (pathAndQuery: string) =>
    storage.noteEndpointProbe({
      runId: run.id,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery,
      testedClass: 'diff:authz_matrix',
    })
  assert.equal(
    probe('/api/ghost'),
    null,
    'a 404-only route past the newest page must not self-register',
  )
  assert.equal(
    probe('/api/live')?.pathTemplate,
    '/api/live',
    'an old non-404 exchange still registers the route',
  )
  assert.equal(probe('/api/never-requested')?.pathTemplate, '/api/never-requested')
  const templates = storage.listEndpoints(run.id, { origin: ORIGIN }).map(ep => ep.pathTemplate)
  assert.equal(templates.includes('/api/ghost'), false)
})

test('setVerificationLeadDisposition redacts the operator note and rejects an over-ceiling note', async t => {
  const { storage, run } = await approvedRun(t)
  const lead = storage.upsertVerificationLead({
    runId: run.id,
    origin: ORIGIN,
    method: 'GET',
    pathTemplate: '/api/notes/:id',
    operationKey: 'GET /api/notes/:id',
    vulnClass: 'bola',
    oracle: 'tenancy_canary',
  })
  const secret = 'sk-or-v1-0123456789abcdef0123456789abcdef'
  const noted = storage.setVerificationLeadDisposition(
    run.id,
    lead.id,
    'dismissed',
    `  benign canary; replayed with ${secret}  `,
  )
  assert.equal(noted.operatorNote?.includes(secret), false)
  assert.match(noted.operatorNote ?? '', /^benign canary; replayed with \[redacted\]$/)
  assert.equal(
    storage.setVerificationLeadDisposition(run.id, lead.id, 'open', '   ').operatorNote,
    null,
  )
  assert.throws(
    () =>
      storage.setVerificationLeadDisposition(
        run.id,
        lead.id,
        'dismissed',
        'x'.repeat(OPERATOR_NOTE_MAX_CHARS + 1),
      ),
    /operator note is \d+ chars/,
  )
  const [stored] = storage.listVerificationLeadsForRun(run.id)
  assert.equal(stored?.operatorDisposition, 'open', 'a rejected note leaves the row untouched')
})

test('recordResourceSample upserts per identity key; a redacted sample keeps the replayable id', async t => {
  const { storage, run } = await approvedRun(t)
  const sample = (resourceId: string, endpoint = '/api/invoices/inv_7f3a9c21') =>
    storage.recordResourceSample({
      runId: run.id,
      ownerPersona: 'user_a',
      resourceKey: 'id',
      resourceId,
      origin: ORIGIN,
      endpoint,
      method: 'get',
      authenticated: true,
    })
  const first = sample('inv_7f3a9c21')
  assert.equal(first?.resourceId, 'inv_7f3a9c21')
  assert.equal(first?.method, 'GET')
  assert.equal(first?.authenticated, true)
  const kept = sample('sk-or-v1-0123456789abcdef0123456789abcdef', '/api/invoices/inv_7f3a9c21?v=2')
  assert.equal(kept?.id, first?.id)
  assert.equal(
    kept?.resourceId,
    'inv_7f3a9c21',
    'a redacted sample never overwrites a replayable one',
  )
  assert.equal(
    kept?.endpoint,
    '/api/invoices/inv_7f3a9c21',
    'the skipped upsert leaves every column as stored',
  )
  const updated = sample('inv_8b4d0e55', '/api/invoices/inv_8b4d0e55')
  assert.equal(updated?.id, first?.id)
  assert.equal(updated?.resourceId, 'inv_8b4d0e55')
  assert.equal(updated?.createdAt, first?.createdAt)
  const listed = storage.listResourceSamples(run.id)
  assert.equal(listed.length, 1)
  assert.equal(listed[0]?.resourceId, 'inv_8b4d0e55')
  assert.equal(typeof listed[0]?.authenticated, 'boolean')
})
