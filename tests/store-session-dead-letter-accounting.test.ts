/**
 * Exchange-queue dead-letter contract on a real `Store`: a repeated non-FK poison row is never
 * dropped silently — it charges `runs.spent_requests` / `assignments.requests_used` (the request
 * already hit the wire) and emits a durable `broker.exchange_dead_letter` run event.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { runCommand } from '../src/domain.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'
import { placeRun } from './helpers/place-run.ts'

type RawClient = {
  exec: (sql: string) => void
  prepare: (sql: string) => {
    all: (...args: unknown[]) => unknown[]
    get: (...args: unknown[]) => unknown
  }
}

test('repeated poison exchange is dead-lettered with a budget charge and a run event', t => {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const dir = mkdtempSync(join(tmpdir(), 'kovo-dead-letter-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })

  const project = store.createProject({
    requestId: randomUUID(),
    name: 'Dead-letter accounting',
    seeds: ['http://127.0.0.1:9999'],
    environment: 'local-lab',
  })
  const { id: runId } = store.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Dead-letter accounting',
    sourceMode: 'public',
    capabilityTier: 2,
  } as Parameters<Store['createRun']>[0])
  store.command(
    runCommand.parse({ requestId: randomUUID(), runId, action: 'discover', consent: true }),
  )
  const discovered = store.run(runId)
  store.command(
    runCommand.parse({
      requestId: randomUUID(),
      runId,
      action: 'scope',
      assetIds: discovered.candidates.map(c => c.id),
      expectedScopeRevision: discovered.scopeRevision,
      consent: true,
    }),
  )
  placeRun(store, runId, { phase: 'investigation', status: 'running' })
  const run = store.run(runId)
  const worker = store.makeWorker(run, 'investigation', run.candidates[0]!, 'worker-dl', 'Work')

  const client = (store as unknown as { session: { client: RawClient } }).session.client
  client.exec(`
    CREATE TRIGGER test_poison_row BEFORE INSERT ON broker_exchanges
    WHEN NEW.path_and_query = '/poison'
    BEGIN
      SELECT RAISE(ABORT, 'simulated poison row');
    END;
  `)
  const record = (pathAndQuery: string) =>
    store.recordExchange({
      runId,
      assignmentId: worker.id,
      scopeRevision: run.scopeRevision,
      origin: 'http://127.0.0.1:9999',
      finalOrigin: 'http://127.0.0.1:9999',
      redirectOrigins: [],
      method: 'GET',
      pathAndQuery,
      personaHandle: null,
      status: 200,
      mediaType: 'text/plain',
      reqHeaders: {},
      respHeaders: {},
      body: 'ok',
      extent: 'whole',
      durationMs: 1,
    })
  const spentBefore = store.run(runId).spentRequests
  const poison = record('/poison')
  const healthy = record('/healthy')

  // Attempt 1: poison is requeued and surfaced; the healthy sibling lands.
  assert.throws(
    () => store.flushNow(),
    (e: unknown) => e instanceof Error && /simulated poison row/.test(String(e.cause)),
  )
  assert.equal(store.getExchange(runId, healthy.id)?.pathAndQuery, '/healthy')
  // Attempt 2: dead-lettered, flush recovers cleanly.
  assert.doesNotThrow(() => store.flushNow())
  assert.throws(() => store.getExchange(runId, poison.id), /exchange not found/)

  assert.equal(
    store.run(runId).spentRequests,
    spentBefore + 2,
    'dead-lettered request still spends budget',
  )
  const used = client
    .prepare('SELECT requests_used AS n FROM assignments WHERE id = ?')
    .get(worker.id) as { n: number }
  assert.equal(used.n, 2)
  const events = client
    .prepare("SELECT detail FROM events WHERE run_id = ? AND kind = 'broker.exchange_dead_letter'")
    .all(runId) as Array<{ detail: string }>
  assert.equal(events.length, 1, 'exactly one dead-letter event')
  const detail = JSON.parse(events[0]!.detail) as { exchangeId: string; error: string }
  assert.equal(detail.exchangeId, poison.id)
  assert.match(detail.error, /simulated poison row/)
})
