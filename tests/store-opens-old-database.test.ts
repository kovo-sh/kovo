/**
 * A data folder an older Kovo wrote opens in this one: the rows survive, the columns and tables added since are there and
 * work, and what the older Kovo left unfinished (a run waiting for its replay, a stored browser chain) is still handled.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import type { BenchmarkFunnel, FailureTaxonomyBucket } from '../src/domain.ts'
import { browserChainReplaySpecSchema, type DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { Execution } from '../src/server/execution.ts'
import { exportReportMarkdown } from '../src/server/report-export.ts'
import { findings as findingsTable } from '../src/server/storage/schema.ts'
import { ALLOWED_LAZY_RUNTIME_COLUMNS } from '../src/server/storage/store-facade-schema.ts'
import { On } from '../src/server/storage/run-machine.ts'
import { lookAtStore } from '../src/server/storage/store-before-migration.ts'
import { STORE_SCHEMA_VERSION } from '../src/server/storage/store-session.ts'
import { Store } from '../src/server/store.ts'
import { STORE_COLUMNS } from './fixtures/store-columns.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { stubWorkerBackend } from './helpers/worker-backend-stub.ts'
import { placeRun } from './helpers/place-run.ts'
import { placeWorker } from './helpers/place-worker.ts'

const ORIGIN = 'https://app.old-store.localhost'
const NOW = 1_700_000_000_000

/**
 * Columns a later step adds to a table of the first one. The DDL of the first step has gained them since (it writes a new
 * database in one go), so the database the first Kovo wrote is that DDL without them.
 */
const ADDED_COLUMNS: readonly (readonly [table: string, columns: string])[] = [
  ['model_profiles', 'role_affinity'],
  ['projects', 'sandbox_write_allowlist tenant_id'],
  [
    'runs',
    'dynamic_step_budget multi_trial_enabled phase0_completed_at tenant_id allow_web_search',
  ],
  ['runs', 'auth_origins asset_origins environment_mode route_denylist'],
  ['chain_steps', 'specialist_profile trial_group_id trial_index'],
  ['assignments', 'approval_parked_at'],
  ['replay_specs', 'attempt_count verified_inline last_verification_diff'],
  ['replay_specs', 'proof_kind proof_verdict proof_runtime proof_script_sha256'],
  ['replay_specs', 'proof_artifact_id proof_receipt'],
]

/** Those of them that step v22 dropped again. */
const DROPPED_COLUMNS: ReadonlySet<string> = new Set(['environment_mode', 'route_denylist'])

const FINDING = {
  ...{ id: 'find-1', origin: ORIGIN, title: 'Old finding', status: 'pending', severity: 'high' },
  ...{ reason: 'r', remediation: 'f', evidenceIds: [], scopeRevision: 1 },
}

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-old-store-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Writes a database of the first Kovo, one row in each table that changed since, then takes it up to `form`. */
function writeOldDatabase(dir: string, form: number): void {
  mkdirSync(dir, { recursive: true })
  const db = new DatabaseSync(join(dir, 'kovo.sqlite'))
  try {
    Store.runMigrations(db, Store.migrations.slice(0, 1))
    for (const [table, columns] of ADDED_COLUMNS)
      for (const column of columns.split(' ')) db.exec(`ALTER TABLE ${table} DROP COLUMN ${column}`)
    db.exec(`
      INSERT INTO workspaces (id, actor_id, name, created_at) VALUES ('ws-1', 'actor-1', 'Old', ${NOW});
      INSERT INTO model_profiles (id, workspace_id, name, endpoint, model, protocol, credential_id, updated_at)
        VALUES ('mp-1', 'ws-1', 'Old profile', 'https://api.example/v1', 'm1', 'responses', 'cred-1', ${NOW});
      INSERT INTO projects (id, workspace_id, name, seeds, default_scope, created_at)
        VALUES ('proj-1', 'ws-1', 'Old project', '["${ORIGIN}"]', '[]', ${NOW});
      INSERT INTO runs (id, project_id, workspace_id, original_goal, goal, goal_revision, scope_revision, coordinator_id,
          phase, status, approved_persona_ids, candidates, approved, created_at)
        VALUES ('run-1', 'proj-1', 'ws-1', 'Audit', 'Audit', 1, 1, 'coord-1',
          'investigation', 'paused', '[]', '[]', '[]', ${NOW});
      INSERT INTO assignments (id, run_id, phase, status, scope_revision, goal_revision, session_id, parent_fact_ids,
          source_origins, title, objective, created_at)
        VALUES ('assign-1', 'run-1', 'investigation', 'complete', 1, 1, 'sess-1', '[]', '[]', 'Step', 'Obj', ${NOW});
      INSERT INTO chain_steps (id, run_id, goal_revision, scope_revision, seq, title, hypothesis, target_asset_ids, skills,
          depends_on_fact_ids, depends_on_step_ids, status, source_origins, created_at, updated_at)
        VALUES ('step-1', 'run-1', 1, 1, 1, 'Old step', 'Hyp', '[]', '[]', '[]', '[]', 'ready', '[]', ${NOW}, ${NOW});
      INSERT INTO replay_specs (id, run_id, finding_id, assignment_id, scope_revision, goal_revision, spec, spec_sha256,
          source_origins, created_at)
        VALUES ('spec-1', 'run-1', 'find-1', 'assign-1', 1, 1, '{"version":1,"kind":"http_chain"}', 'sha',
          '["${ORIGIN}"]', ${NOW});
    `)
    db.prepare(
      `INSERT INTO findings (id, run_id, asset_id, goal_revision, check_id, case_id, finding_kind, replay_spec_id,
         source_origins, verification_class, finding)
       VALUES ('find-1', 'run-1', 'asset-1', 1, 'chain', 'find-1', 'multi_step_chain', 'spec-1', ?, 'open_proof_gap', ?)`,
    ).run(JSON.stringify([ORIGIN]), JSON.stringify(FINDING))
    Store.runMigrations(
      db,
      Store.migrations.filter(step => step.version <= form),
    )
  } finally {
    db.close()
  }
}

function openStore(t: TestContext, dir: string): Store {
  const storage = new Store(dir, { autoRecover: false })
  t.after(() => storage.close())
  return storage
}

const columnsOf = (db: Pick<DatabaseSync, 'prepare'>, table: string): string[] =>
  db
    .prepare('SELECT name FROM pragma_table_info(?)')
    .all(table)
    .map(row => String(row.name))

/** `table.column` of all that a start made, and of what this Kovo adds on first use. SQLite's own tables and those of its search are left out. */
function columnsIn(db: Pick<DatabaseSync, 'prepare'>): Set<string> {
  const made = db
    .prepare(
      `SELECT t.name || '.' || c.name AS path FROM pragma_table_list AS t, pragma_table_info(t.name) AS c
       WHERE t.schema = 'main' AND t.type = 'table' AND t.name NOT LIKE 'sqlite~_%' ESCAPE '~'`,
    )
    .all()
    .map(row => String(row.path))
  const lazy = Object.entries(ALLOWED_LAZY_RUNTIME_COLUMNS).flatMap(([table, columns]) =>
    Object.keys(columns).map(column => `${table}.${column}`),
  )
  return new Set([...made, ...lazy])
}

function assertColumnsOfTheForm(db: Pick<DatabaseSync, 'prepare'>): void {
  const pinned = new Set(
    Object.entries(STORE_COLUMNS.tables).flatMap(([table, columns]) =>
      columns.split(' ').map(column => `${table}.${column}`),
    ),
  )
  const found = columnsIn(db)
  const added = [...found].filter(path => !pinned.has(path))
  const gone = [...pinned].filter(path => !found.has(path))
  assert.deepEqual(
    { form: STORE_SCHEMA_VERSION, added, gone },
    { form: STORE_COLUMNS.form, added: [], gone: [] },
    `Kovo's database no longer has the columns of form ${STORE_COLUMNS.form}.
  added: ${added.join(', ') || 'none'}
  gone: ${gone.join(', ') || 'none'}
  form of this Kovo: ${STORE_SCHEMA_VERSION}
A change of tables or columns needs a numbered step:
  1. Raise STORE_SCHEMA_VERSION (src/server/storage/store-session.ts) above ${STORE_COLUMNS.form}, and make the change in a step with that
     number in buildStoreMigrations (src/server/storage/store-facade-migrations.ts), not in a list that every start applies.
     Declare the columns in src/server/storage/schema.ts.
  2. Then write the columns and the number into tests/fixtures/store-columns.ts.
Why: Kovo saves a copy of the database only when the number rises, and \`kovo upgrade --back\` puts that copy back. Without a new number
there is no copy, and the Kovo from before refuses the database because of a column it does not know.`,
  )
}

test('a new database has the columns that are pinned for its form', t => {
  const storage = openPrimedStore(join(tempDir(t), 'data'), { autoRecover: false })
  t.after(() => storage.close())
  assertColumnsOfTheForm(storage.client)
})

test('a database of every earlier form opens with its rows, the newer columns and the confirmation guard', async t => {
  const root = tempDir(t)
  for (const { version: form } of Store.migrations) {
    await t.test(`form ${form}`, t => {
      const dir = join(root, String(form))
      writeOldDatabase(dir, form)
      const old = new DatabaseSync(join(dir, 'kovo.sqlite'), { readOnly: true })
      const before = columnsOf(old, 'replay_specs')
      old.close()
      assert.equal(before.includes('last_verification_diff'), form >= 3)

      const storage = openStore(t, dir)
      assert.deepEqual(
        storage.migrationReport.applied.map(step => step.version),
        Store.migrations.map(step => step.version).filter(version => version > form),
      )
      for (const [table, columns] of ADDED_COLUMNS) {
        const present = columnsOf(storage.client, table)
        for (const column of columns.split(' '))
          assert.equal(present.includes(column), !DROPPED_COLUMNS.has(column), `${table}.${column}`)
      }
      assertColumnsOfTheForm(storage.client)

      assert.equal(storage.listWorkspace().projects[0]?.name, 'Old project')
      assert.deepEqual(storage.project('proj-1').sandboxWriteAllowlist, [])
      const [profile] = storage.modelProfileRows.list()
      assert.deepEqual([profile?.name, profile?.roleAffinity], ['Old profile', 'any'])
      const run = storage.run('run-1')
      assert.equal(run.goal, 'Audit')
      assert.equal(run.multiTrialEnabled, true)
      assert.equal(run.dynamicStepBudget, null)
      assert.equal(run.phase0CompletedAt, null)
      const [step] = storage.listChainSteps('run-1')
      assert.deepEqual(
        [step?.title, step?.trialIndex, step?.specialistProfile],
        ['Old step', 0, null],
      )
      const spec = storage.getReplaySpec('run-1', 'spec-1')
      assert.deepEqual(
        [spec.attemptCount, spec.verifiedInline, spec.lastVerificationDiff],
        [1, false, null],
      )
      const finding = storage.db.select().from(findingsTable).get()
      assert.deepEqual(finding?.finding, FINDING)
      assert.deepEqual(
        [finding?.status, finding?.severity, finding?.origin],
        ['pending', 'high', ORIGIN],
      )

      // The guard reads `last_verification_diff`: nothing backs this finding yet, then a confirming record does.
      const confirm = () =>
        storage.client.exec(`UPDATE findings SET verification_class = 'runtime_confirmed',
          finding = json_set(finding, '$.status', 'confirmed') WHERE id = 'find-1'`)
      assert.throws(confirm, /invariant\.confirmation_evidence/)
      storage.client.exec(
        `UPDATE replay_specs SET last_verification_diff = '{"verdict":"confirmed"}' WHERE id = 'spec-1'`,
      )
      confirm()
      storage.close()

      const again = openStore(t, dir)
      assert.deepEqual(again.migrationReport.applied, [])
      assert.equal(again.migrationReport.toVersion, STORE_SCHEMA_VERSION)
      assert.equal(again.listWorkspace().projects.length, 1)
    })
  }
})

const FUNNEL: BenchmarkFunnel = {
  ...{ targetVulns: 25, surfaceDiscovered: 24, hypothesisFormed: 23 },
  ...{ signalObserved: 22, specSubmitted: 21, zeroLlmConfirmed: 20 },
}
const MISSES: Record<FailureTaxonomyBucket, number> = {
  ...{ surface_miss: 1, hypothesis_miss: 1, form_encoding_missing: 0, csrf_blocked: 0 },
  ...{ context_reset: 0, tier_blocked: 0, trigger_miss: 1, jq_assertion_bug: 1 },
  ...{ spa_catchall_fp: 0, replay_spec_miss: 1, budget_exhausted: 0 },
}

test('before form 15, where each model names its own key: a look at the database says whether each model that is on finds it', t => {
  const dir = tempDir(t)
  writeOldDatabase(dir, 14)
  const credentials = join(dir, 'credentials')
  mkdirSync(credentials, { mode: 0o700 })
  const modelKey = () => {
    const look = lookAtStore(dir)
    return look.kind === 'database' && look.modelKey
  }
  const withKey = () => {
    const look = lookAtStore(dir)
    return look.kind === 'database' && look.modelsWithKey
  }
  assert.equal(modelKey(), 'missing')
  assert.deepEqual(withKey(), [])
  writeFileSync(join(credentials, 'cred-1'), 'key', { mode: 0o600 })
  assert.equal(modelKey(), 'there')
  const db = new DatabaseSync(join(dir, 'kovo.sqlite'))
  db.exec(`INSERT INTO model_profiles (id, workspace_id, name, endpoint, model, protocol, credential_id, updated_at, enabled)
    VALUES ('mp-2', 'ws-1', 'Second', 'https://api.example/v1', 'm2', 'responses', 'cred-2', ${NOW}, 0)`)
  assert.equal(modelKey(), 'there', 'one that is off needs none')
  db.exec("UPDATE model_profiles SET enabled = 1 WHERE id = 'mp-2'")
  assert.equal(modelKey(), 'missing')
  assert.deepEqual(withKey(), [
    String(db.prepare("SELECT id FROM model_profiles WHERE credential_id = 'cred-1'").get()?.id),
  ])
  db.close()
})

test('a run under a status word of an older Kovo does not keep the store from opening, and its row stays as it was', t => {
  for (const [word, ended] of [
    ['queued', false],
    ['completed', true],
    ['cancelled', true],
    ['canceled', true],
  ] as const) {
    const dir = tempDir(t)
    writeOldDatabase(dir, 2)
    const old = new DatabaseSync(join(dir, 'kovo.sqlite'))
    old.prepare('UPDATE runs SET status = ?').run(word)
    old.close()
    const storage = openStore(t, dir)
    assert.equal(storage.run('run-1').status, word)
    const stop = () => storage.send('run-1', On.Stop())
    if (ended) assert.throws(stop, /already ended/)
    else assert.equal(stop().status, 'stopped')
  }
})

test('the trial of a patch that an older Kovo stored as a Verify Fix ends at the next start, and a real Verify Fix goes on', t => {
  const dir = tempDir(t)
  writeOldDatabase(dir, 18)
  const old = new DatabaseSync(join(dir, 'kovo.sqlite'))
  old.exec("UPDATE runs SET status = 'complete', phase = 'complete'")
  const insert =
    old.prepare(`INSERT INTO assignments (id, run_id, phase, status, lease, lease_expires_at, scope_revision,
      goal_revision, session_id, parent_fact_ids, source_origins, title, objective, created_at)
    VALUES (?, 'run-1', 'retest', 'running', 'dead', 1, 1, 1, ?, '[]', '[]', ?, 'Obj', ${NOW})`)
  insert.run('trial', 'sess-2', 'Patch Gate 6 retest · Cross-tenant read')
  insert.run('asked', 'sess-3', 'Verify Fix · Cross-tenant read')
  old.close()

  const storage = openStore(t, dir)
  storage.recover()
  const left = ['trial', 'asked'].map(id => storage.worker(id))
  assert.deepEqual(
    left.map(w => [w.phase, w.status, w.lease]),
    [
      ['patch_trial', 'canceled', null],
      ['retest', 'queued', null],
    ],
  )
})

test('the tables a later form added take and merge rows in an upgraded database', t => {
  const dir = tempDir(t)
  writeOldDatabase(dir, 2)
  const storage = openStore(t, dir)
  const at = { runId: 'run-1', scopeRevision: 1, origin: ORIGIN }

  const orders = { ...at, pathTemplate: '/api/orders/{orderId}' }
  const first = storage.upsertEndpoint({
    ...orders,
    ...{ method: 'get', source: 'openapi', framework: 'nextjs' },
    ...{ sinkKinds: ['db_query'], testedClasses: ['sqli_boolean'] },
  })
  const merged = storage.upsertEndpoint({
    ...{ ...orders, scopeRevision: 2, method: 'GET', source: 'spa_crawl' },
    ...{ authRequirement: 'bearer', sinkKinds: ['authz'], testedClasses: ['authz_matrix'] },
  })
  assert.equal(merged.id, first.id, 'the same route is one row, whatever the case of its method')
  assert.deepEqual([...merged.sinkKinds].sort(), ['authz', 'db_query'])
  assert.deepEqual([...merged.testedClasses].sort(), ['authz_matrix', 'sqli_boolean'])
  assert.deepEqual([merged.framework, merged.authRequirement], ['nextjs', 'bearer'])
  storage.upsertEndpoint({ ...at, method: 'POST', pathTemplate: '/api/orders', source: 'js_ast' })
  assert.equal(storage.listEndpoints('run-1', { untestedClass: 'authz_matrix' }).length, 1)
  assert.equal(storage.listEndpoints('run-1', { limit: Number.NaN }).length, 2)

  const orderId = {
    runId: 'run-1',
    endpointId: first.id,
    name: 'orderId',
    location: 'path',
  } as const
  const param = storage.upsertEndpointParam({
    ...{ ...orderId, inferredType: 'uuid', isObjectId: true, source: 'openapi' },
  })
  const seenAgain = storage.upsertEndpointParam({ ...orderId, isCsrf: true, source: 'spa_crawl' })
  assert.deepEqual(
    [seenAgain.id, seenAgain.inferredType, seenAgain.isObjectId, seenAgain.isCsrf],
    [param.id, 'uuid', true, true],
  )
  assert.equal(storage.listEndpointParams('run-1', first.id).length, 1)

  const canary = storage.insertSecondOrderCanary({
    ...{ runId: 'run-1', assignmentId: 'assign-1', marker: `gn2o_${'deadbeef'.repeat(4)}` },
    ...{ injectedOrigin: ORIGIN, injectedEndpoint: '/profile', injectedParam: 'bio' },
  })
  assert.equal(canary.status, 'planted')
  assert.equal(storage.updateRunPhase0Completed('run-1', NOW).phase0CompletedAt, NOW)
})

test('a benchmark row keeps no credential of its model routing and no number that is not finite', t => {
  const storage = openPrimedStore(join(tempDir(t), 'data'), { autoRecover: false })
  t.after(() => storage.close())
  const row = { suite: 'suite-a', funnelCounts: FUNNEL, failureTaxonomy: MISSES }
  const credentials = {
    headers: {
      'x-api-key': 'opaque-api-key-value',
      'X-Auth-Token': 'opaque-auth-token-value',
      'X-Csrf-Token': 'opaque-csrf-token-value',
    },
    access_token: 'opaque-access-token-value',
    refreshToken: 'opaque-refresh-token-value',
    id_token: 'opaque-id-token-value',
    bearer_token: 'opaque-bearer-token-value',
    privateKey: 'opaque-private-key-value',
    session_id: 'opaque-session-id-value',
    credentials: 'opaque-credentials-value',
  }
  const counts = { targetsTotal: 25, confirmedCount: 20, falsePositiveCount: 0 }
  const stored = storage.insertBenchmarkRun({
    ...{ ...row, ...counts, gitSha: 'abc111', totalCostUsd: 1.5, durationMs: 12_000 },
    modelRoutingConfig: { ...credentials, reasoning: 'model-a' },
  })
  assert.equal(storage.getLatestBenchmarkRun('suite-a')?.id, stored.id)
  const routing = JSON.stringify(storage.getLatestBenchmarkRun('suite-a')?.modelRoutingConfig)
  assert.match(routing, /model-a/)
  assert.doesNotMatch(routing, /opaque-/)
  assert.deepEqual([stored.targetsTotal, stored.totalCostUsd, stored.durationMs], [25, 1.5, 12_000])

  const broken = storage.insertBenchmarkRun({
    ...{ ...row, suite: 'suite-b', gitSha: 'abc222', targetsTotal: Number.NaN },
    ...{ confirmedCount: Infinity, falsePositiveCount: -Infinity },
    ...{ totalCostUsd: Number.NaN, durationMs: Number.NaN },
  })
  assert.deepEqual(
    [broken.targetsTotal, broken.confirmedCount, broken.falsePositiveCount],
    [0, 0, 0],
  )
  assert.deepEqual([broken.totalCostUsd, broken.durationMs], [0, 0])
  assert.equal(storage.listBenchmarkRuns('suite-b', Number.NaN).length, 1)
  assert.equal(storage.listBenchmarkRuns(undefined, 10).length, 2)
})

const SPEC_BASE = {
  version: 1 as const,
  origin: ORIGIN,
  title: 'Old chain',
  category: 'broken-access-control' as const,
  cwe: 'CWE-639',
  severity: 'high' as const,
  severityRationale: 'One tenant reads the record of another.',
  impact: 'Unauthorized access across tenants.',
  remediation: 'Check the tenant in the handler.',
  recheckInstructions: 'Replay the control and probe steps.',
}

/** A store with one approved run on `ORIGIN`, whose investigation is over. */
function approvedRun(t: TestContext) {
  const storage = openPrimedStore(join(tempDir(t), 'data'), { autoRecover: false })
  t.after(() => storage.close())
  const requestId = () => ({ requestId: randomUUID() })
  const { id: projectId } = storage.createProject({
    ...{ ...requestId(), name: 'Old', seeds: [ORIGIN] },
  })
  const { id: runId } = storage.createRun({
    ...{ ...requestId(), projectId, goal: 'g', capabilityTier: 2 },
    ...{ budgetUsd: 5, budgetRequests: 100, maxRpsPerOrigin: 5, workerConcurrency: 1 },
    ...{ workerMaxTurns: 10 },
  })
  storage.command({ ...requestId(), runId, action: 'discover', consent: true })
  const asset = storage.run(runId).candidates[0]
  assert.ok(asset)
  storage.command({
    ...{ ...requestId(), runId, action: 'scope', expectedScopeRevision: 0 },
    ...{ assetIds: [asset.id], consent: true },
  })
  const run = storage.run(runId)
  const worker = storage.makeWorker(run, 'investigation', asset, 'Old work', 'Old work')
  placeWorker(storage, worker.id, { status: 'complete' })
  return { storage, run, asset, worker }
}

test('a run an older Kovo left waiting for a replay finishes: the finding is dismissed, and no replay starts', async t => {
  const { storage, run, asset, worker } = approvedRun(t)

  const request = { origin: ORIGIN, method: 'GET' as const, followRedirects: false }
  const spec: DeclarativeReplaySpec = {
    ...SPEC_BASE,
    kind: 'http_chain',
    spaCatchallControl: false,
    steps: [
      { id: 'c1', role: 'control', description: 'C', request: { ...request, pathAndQuery: '/a' } },
      { id: 'p1', role: 'probe', description: 'P', request: { ...request, pathAndQuery: '/b' } },
    ],
    assertionsJq: '{ controlPassed: true, confirmed: true, observed: "ok", expected: "ok" }',
  }
  const findingId = randomUUID()
  const stored = storage.createReplaySpec(run, worker, findingId, spec, [ORIGIN])
  const finding = { ...FINDING, id: findingId, status: 'pending', severity: 'high' } as const
  storage.upsertChainFinding(run, asset.id, finding, stored.id, [ORIGIN])
  placeRun(storage, run.id, { phase: 'verification', status: 'running' })

  const { promise: finished, resolve } = Promise.withResolvers<void>()
  t.after(
    storage.onRunEvent(run.id, () => {
      if (storage.run(run.id).status !== 'running') resolve()
    }),
  )
  let sent = 0
  const execution = new Execution(storage, {
    broker: new SealedRunBroker({
      resolve: async () => [{ address: '127.0.0.1', family: 4 }],
      transport: async () => {
        sent += 1
        throw new Error('a retired replay sends nothing')
      },
    }),
    backend: stubWorkerBackend(),
  })
  t.after(() => execution.stop())
  execution.start()
  await finished
  await execution.stop()

  assert.deepEqual(
    [storage.run(run.id).phase, storage.run(run.id).status],
    ['complete', 'complete'],
  )
  assert.equal(sent, 0)
  const row = storage.db
    .select()
    .from(findingsTable)
    .all()
    .find(f => f.id === findingId)
  assert.equal(row?.finding.status, 'dismissed')
  assert.match(row?.finding.reason ?? '', /retired_legacy_spec_kind/)
  assert.deepEqual(
    storage.workerList(run.id).filter(w => w.stepId === stored.id),
    [],
    'no worker is made for the replay',
  )
})

const CHAIN = {
  ...SPEC_BASE,
  kind: 'browser_chain' as const,
  assertionsJq: '{ controlPassed: true, confirmed: true, observed: "ok", expected: "ok" }',
}
type ChainStep = Readonly<Record<string, unknown>>
const page = (id: string, role: string, over: ChainStep = {}): ChainStep => ({
  ...{ id, role, description: `Open ${id}`, origin: ORIGIN, pathAndQuery: `/${id}` },
  ...over,
})
const click = (id: string, role: string, over: ChainStep = {}): ChainStep => ({
  ...{ id, role, description: `Click ${id}`, origin: ORIGIN, action: 'click', selector: '#btn' },
  ...over,
})
const accepts = (...steps: ChainStep[]) =>
  browserChainReplaySpecSchema.safeParse({ ...CHAIN, steps }).success

test('a stored browser chain may stay on the open page only within one session', () => {
  const [control, probe] = [page('c1', 'control'), page('p1', 'probe')]
  assert.equal(accepts(control, probe, click('p2', 'probe')), true)
  for (const [why, ...steps] of [
    ['the first step names no page', click('c1', 'control'), probe],
    ['from control to probe', control, click('p1', 'probe')],
    ['from control over setup to probe', control, click('m1', 'setup'), click('p1', 'probe')],
    ['from control over cleanup to probe', control, click('m1', 'cleanup'), click('p1', 'probe')],
    ['from probe over cleanup to control', probe, click('m1', 'cleanup'), click('c1', 'control')],
    [
      'to another persona',
      control,
      page('p1', 'probe', { persona: 'user_a' }),
      click('p2', 'probe', { persona: 'user_b' }),
    ],
    [
      'to another origin',
      control,
      probe,
      click('p2', 'probe', { origin: 'https://other.old-store.example' }),
    ],
    ['after a reset', control, probe, click('p2', 'probe', { resetContext: true })],
    ['on a new page', control, probe, click('p2', 'probe', { reusePage: false })],
  ] as const)
    assert.equal(accepts(...steps), false, why)
})

test('the report of a finding with a stored browser chain says which step stays on the open page', t => {
  const { storage, run, asset, worker } = approvedRun(t)
  const spec = browserChainReplaySpecSchema.parse({
    ...CHAIN,
    steps: [
      page('c1', 'control', { persona: 'user_a' }),
      page('p1', 'probe', { persona: 'user_a', action: 'navigate' }),
      click('p2', 'probe', { persona: 'user_a' }),
    ],
  })
  const findingId = randomUUID()
  const evidence = storage.addArtifact(run, worker, 'replay', 'Spec', '{}')
  const stored = storage.createReplaySpec(run, worker, findingId, spec, [ORIGIN])
  storage.recordReplaySpecVerification(
    run.id,
    stored.id,
    { verdict: 'confirmed', controlPassed: true, retriesRemaining: 0, stepStatuses: [] },
    'recorded by an older Kovo',
  )
  storage.upsertChainFinding(
    run,
    asset.id,
    {
      ...{ ...FINDING, id: findingId, status: 'confirmed', severity: 'high' },
      ...{ evidenceIds: [evidence.id], scopeRevision: run.scopeRevision },
    },
    stored.id,
    [ORIGIN],
  )
  const reportId = storage.writeReport(storage.run(run.id), false)
  const { content } = exportReportMarkdown(storage, run.id, reportId)
  const steps = content.split('\n').filter(line => line.includes('[Replay'))
  assert.equal(steps.length, 3)
  assert.match(steps[1] ?? '', /\/p1/)
  assert.match(steps[2] ?? '', /reusePage/)
})
