/**
 * The tables behind the endpoint map and the benchmark history of the real `Store`: rows survive a write, a reopen and an
 * upgrade from the database form before those tables existed.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import type { BenchmarkFunnel, FailureTaxonomyBucket } from '../src/domain.ts'
import { normalizeEndpointTemplate } from '../src/server/core/dedup/finding-fingerprint.ts'
import { Store } from '../src/server/store.ts'
import {
  hasTable,
  makeStore,
  makeTempDir,
  setupApprovedRun,
  tableColumns,
  tableIndexes,
} from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:9'
const NEW_TABLES = [
  ...['endpoints', 'endpoint_params', 'api_dependencies', 'second_order_canaries'],
  'benchmark_runs',
]
const NEW_COLUMNS = {
  model_profiles: ['role_affinity'],
  projects: ['sandbox_write_allowlist'],
  runs: ['dynamic_step_budget', 'multi_trial_enabled', 'phase0_completed_at'],
  chain_steps: ['specialist_profile', 'trial_group_id', 'trial_index'],
  replay_specs: ['attempt_count', 'verified_inline', 'last_verification_diff'],
}

async function runOn(t: TestContext) {
  const { dir, storage } = makeStore(t)
  const { runId } = await setupApprovedRun(storage)
  const add = (
    method: string,
    pathTemplate: string,
    source: 'openapi' | 'spa_crawl' = 'openapi',
  ) => ({
    ...{ runId, scopeRevision: 1, origin: ORIGIN, method, pathTemplate, source },
  })
  return { dir, storage, runId, add }
}

test('the same route found twice is one endpoint', async t => {
  const { storage, runId, add } = await runOn(t)
  const first = storage.upsertEndpoint(add('GET', '/api/orders/{id}', 'spa_crawl'))
  const again = storage.upsertEndpoint(add('GET', '/api/orders/{id}'))
  storage.upsertEndpoint(add('POST', '/api/orders/{id}'))
  assert.equal(first.id, again.id)
  assert.equal(storage.listEndpoints(runId).length, 2)
  for (let i = 0; i < 20; i += 1) storage.upsertEndpoint(add('GET', `/ep/${i}`))
  assert.equal(storage.listEndpoints(runId).length, 22)
})

test('numbers and UUIDs in a path become :id', () => {
  assert.equal(normalizeEndpointTemplate('/orders/12345/items/67'), '/orders/:id/items/:id')
  assert.equal(normalizeEndpointTemplate(`/users/${randomUUID()}/profile`), '/users/:id/profile')
})

test('a parameter keeps its place and what it is known to be', async t => {
  const { storage, runId, add } = await runOn(t)
  const { id: endpointId } = storage.upsertEndpoint(add('POST', '/api/orders/:id'))
  const param = { runId, endpointId, source: 'spa_crawl' }
  storage.upsertEndpointParam({ ...param, name: '_csrf', location: 'form', isCsrf: true })
  storage.upsertEndpointParam({ ...param, name: 'id', location: 'path', isObjectId: true })
  const known = storage
    .listEndpointParams(runId, endpointId)
    .map(p => [p.name, p.location, p.isCsrf, p.isObjectId])
  assert.deepEqual(known, [
    ['_csrf', 'form', true, false],
    ['id', 'path', false, true],
  ])
})

test('endpoints can be asked for by the check they still lack, and the run detail lists them', async t => {
  const { storage, runId, add } = await runOn(t)
  storage.upsertEndpoint({ ...add('GET', '/tested'), testedClasses: ['sqli_boolean'] })
  storage.upsertEndpoint({ ...add('GET', '/untested'), testedClasses: [] })
  const untested = storage.listEndpoints(runId, { untestedClass: 'sqli_boolean' })
  assert.deepEqual(
    untested.map(e => e.pathTemplate),
    ['/untested'],
  )
  const listed = storage.runDetail(runId).endpoints?.map(e => e.pathTemplate) ?? []
  assert.deepEqual(listed.toSorted(), ['/tested', '/untested'])
})

test('an endpoint of a run that does not exist is refused', async t => {
  const { storage, add } = await runOn(t)
  assert.throws(
    () => storage.upsertEndpoint({ ...add('GET', '/x'), runId: randomUUID() }),
    (error: Error) => /FOREIGN KEY/i.test(String(error.cause)),
  )
})

test('the time the surface map was finished is kept', async t => {
  const { storage, runId } = await runOn(t)
  storage.updateRunPhase0Completed(runId, 1_700_000_000_000)
  assert.equal(storage.run(runId).phase0CompletedAt, 1_700_000_000_000)
})

test('a new store has every table, index and column', t => {
  const { storage } = makeStore(t)
  for (const table of NEW_TABLES) assert.ok(hasTable(storage, table), table)
  assert.ok(tableIndexes(storage, 'endpoints').includes('endpoints_run_route'))
  for (const [table, columns] of Object.entries(NEW_COLUMNS))
    for (const column of columns)
      assert.ok(tableColumns(storage, table).includes(column), `${table}.${column}`)
})

test('a second store on an open directory is refused; after a close the rows are still there', async t => {
  const { dir, storage, runId, add } = await runOn(t)
  storage.upsertEndpoint(add('GET', '/persisted'))
  assert.throws(
    () => new Store(dir),
    /Another Kovo(?: Hunter)? server is using this data directory/,
  )
  storage.close()
  const reopened = new Store(dir)
  t.after(() => reopened.close())
  assert.deepEqual(reopened.migrationReport.applied, [], 'nothing left to migrate')
  assert.deepEqual(
    reopened.listEndpoints(runId).map(e => e.pathTemplate),
    ['/persisted'],
  )
})

test('a database from before these tables is upgraded without losing a row, and then used', async t => {
  const dir = makeTempDir(t, 'kovo-store-upgrade-')
  const seed = new Store(dir)
  const { projectId, runId } = await setupApprovedRun(seed)
  seed.close()

  // Back to form 2: what steps 3 and later added is taken away, with the triggers that read it.
  const raw = new DatabaseSync(join(dir, 'kovo.sqlite'))
  raw.exec('PRAGMA foreign_keys = OFF')
  for (const trigger of raw.prepare("SELECT name FROM sqlite_master WHERE type = 'trigger'").all())
    raw.exec(`DROP TRIGGER "${String(trigger['name'])}"`)
  for (const table of NEW_TABLES) raw.exec(`DROP TABLE ${table}`)
  for (const [table, columns] of Object.entries(NEW_COLUMNS))
    for (const column of columns) raw.exec(`ALTER TABLE ${table} DROP COLUMN ${column}`)
  const oldFinding = { id: 'old-1', title: 'Old', status: 'candidate', origin: ORIGIN }
  raw
    .prepare(
      `INSERT INTO findings (id, run_id, asset_id, goal_revision, check_id, case_id, finding_kind, source_origins, finding)
       VALUES ('old-1', ?, 'asset-1', 1, 'chain', 'old-1', 'multi_step_chain', ?, ?)`,
    )
    .run(runId, JSON.stringify([ORIGIN]), JSON.stringify(oldFinding))
  // What v22 dropped is back.
  raw.exec("ALTER TABLE projects ADD COLUMN environment TEXT NOT NULL DEFAULT 'local-lab'")
  raw.exec('PRAGMA user_version = 2')
  raw.close()

  const upgraded = new Store(dir)
  t.after(() => upgraded.close())
  assert.equal(upgraded.migrationReport.fromVersion, 2)
  assert.equal(upgraded.run(runId).projectId, projectId)
  const findings = upgraded.client.prepare('SELECT id, finding FROM findings').all()
  assert.deepEqual(
    findings.map(row => [row['id'], JSON.parse(String(row['finding'])).title]),
    [['old-1', 'Old']],
  )
  const endpoint = { runId, scopeRevision: 1, origin: ORIGIN, method: 'GET', pathTemplate: '/new' }
  upgraded.upsertEndpoint({ ...endpoint, source: 'spa_crawl' })
  assert.equal(upgraded.listEndpoints(runId).length, 1)
})

test('benchmark runs are kept, the latest first, also one without a target', t => {
  const { storage } = makeStore(t)
  const taxonomy: Record<FailureTaxonomyBucket, number> = {
    ...{ surface_miss: 1, hypothesis_miss: 0, form_encoding_missing: 0, csrf_blocked: 0 },
    ...{ context_reset: 0, tier_blocked: 0, trigger_miss: 4, jq_assertion_bug: 0 },
    ...{ spa_catchall_fp: 0, replay_spec_miss: 0, budget_exhausted: 0 },
  }
  const funnel: BenchmarkFunnel = {
    ...{ targetVulns: 25, surfaceDiscovered: 24, hypothesisFormed: 23 },
    ...{ signalObserved: 22, specSubmitted: 21, zeroLlmConfirmed: 20 },
  }
  const insert = (suite: string, gitSha: string, targetsTotal: number, confirmedCount: number) =>
    storage.insertBenchmarkRun({
      ...{ suite, gitSha, targetsTotal, confirmedCount, falsePositiveCount: 0 },
      ...{
        funnelCounts: funnel,
        failureTaxonomy: taxonomy,
        totalCostUsd: 3.45,
        durationMs: 42_000,
      },
    })
  const older = insert('suite-a', 'sha-1', 25, 11)
  // Both rows would carry the same millisecond: the first one is put a second back.
  storage.client
    .prepare('UPDATE benchmark_runs SET created_at = created_at - 1000 WHERE id = ?')
    .run(older.id)
  insert('suite-a', 'sha-2', 25, 20)
  insert('empty', 'sha-3', 0, 0)
  assert.deepEqual(
    storage.listBenchmarkRuns('suite-a', 10).map(r => r.gitSha),
    ['sha-2', 'sha-1'],
  )
  const latest = storage.getLatestBenchmarkRun('suite-a')
  assert.deepEqual([latest?.gitSha, latest?.confirmedCount], ['sha-2', 20])
  assert.deepEqual([latest?.funnelCounts, latest?.failureTaxonomy], [funnel, taxonomy])
  assert.equal(storage.getLatestBenchmarkRun('empty')?.targetsTotal, 0)
})
