/**
 * From form 17 (v0.0.7-rc.3) to the newest one, with a paused scan and a worker that waits for an approval. Kovo asks for no
 * approval any more: the worker ends canceled, its open request stays readable in the scan's history, and the scan resumes.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { checkRunLiveness } from '../src/server/orchestration/execution-liveness.ts'
import { On } from '../src/server/storage/run-machine.ts'
import { Store } from '../src/server/store.ts'

const NOW = 1_700_000_000_000
const LAB = 'http://app-b.localhost:3000'
const RULE = JSON.stringify([{ origin: LAB, method: 'POST', pathPattern: '/api/*' }])
const FORM_17 = readFileSync(join(import.meta.dirname, 'fixtures', 'store-form-17.sql'), 'utf8')

function dataDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-store-v24-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function openStore(t: TestContext, dir: string, options: { readOnly?: boolean } = {}): Store {
  const store = new Store(dir, options)
  t.after(() => store.close())
  return store
}

function withDatabase(dir: string, use: (db: DatabaseSync) => void): void {
  const db = new DatabaseSync(join(dir, 'kovo.sqlite'))
  try {
    use(db)
  } finally {
    db.close()
  }
}

/** What rc.3 left: a paused scan with a finding, one worker done, two that wait, and a request open beside a decided one. */
function writeForm17(dir: string): void {
  const finding = {
    ...{ id: 'find-1', origin: LAB, title: 'Old finding', status: 'pending', severity: 'high' },
    ...{ reason: 'r', remediation: 'f', evidenceIds: [], scopeRevision: 1 },
  }
  withDatabase(dir, db => {
    db.exec(FORM_17)
    db.exec(`
      INSERT INTO workspaces (id, actor_id, name, created_at) VALUES ('ws-1', 'actor-1', 'Old', ${NOW});
      INSERT INTO projects (id, workspace_id, name, environment, seeds, default_scope, sandbox_write_allowlist, created_at)
        VALUES ('proj-1', 'ws-1', 'Lab', 'local-lab', '["${LAB}"]', '["${LAB}"]', '${RULE}', ${NOW});
      INSERT INTO runs (id, project_id, workspace_id, original_goal, goal, goal_revision, scope_revision, coordinator_id,
          phase, status, capability_tier, approved_persona_ids, candidates, approved, created_at)
        VALUES ('run-1', 'proj-1', 'ws-1', 'Audit', 'Audit', 1, 1, 'coord-1',
          'investigation', 'paused', 3, '[]', '[]', '[]', ${NOW});
      INSERT INTO events (workspace_id, run_id, kind, message, detail, created_at)
        VALUES ('ws-1', 'run-1', 'approval.requested', 'Tier 3 approval requested.', '{}', ${NOW});`)
    const worker = db.prepare(
      `INSERT INTO assignments (id, run_id, phase, status, approval_parked_at, scope_revision, goal_revision, session_id,
         parent_fact_ids, source_origins, title, objective, created_at)
       VALUES (?, 'run-1', ?, ?, ?, 1, 1, ?, '[]', '[]', ?, 'Obj', ${NOW})`,
    )
    worker.run('done', 'investigation', 'complete', null, 'sess-1', 'Read orders')
    worker.run('parked', 'investigation', 'waiting_approval', NOW, 'sess-2', 'Write orders')
    worker.run('parked-fix', 'retest', 'waiting_approval', null, 'sess-3', 'Verify Fix')
    const request = db.prepare(
      `INSERT INTO approval_requests (id, run_id, assignment_id, scope_revision, origin, method, path_and_query,
         persona_handle, rationale, request_preview, status, expires_at, created_at)
       VALUES (?, 'run-1', ?, 1, '${LAB}', 'DELETE', ?, 'alice', 'Is the owner checked?', 'p', ?, ${NOW}, ${NOW})`,
    )
    request.run('ask-open', 'parked', '/api/orders/7', 'pending')
    request.run('ask-decided', 'done', '/api/orders/8', 'denied')
    db.prepare(
      `INSERT INTO findings (id, run_id, asset_id, goal_revision, check_id, case_id, finding_kind, source_origins,
         verification_class, finding)
       VALUES ('find-1', 'run-1', 'asset-1', 1, 'chain', 'find-1', 'multi_step_chain', ?, 'open_proof_gap', ?)`,
    ).run(JSON.stringify([LAB]), JSON.stringify(finding))
  })
}

function toForm23(dir: string): void {
  withDatabase(dir, db =>
    Store.runMigrations(
      db,
      Store.migrations.filter(step => step.version <= 23),
    ),
  )
}

const hasWriteRules = (store: Store): boolean =>
  store.client
    .prepare("SELECT 1 FROM pragma_table_info('projects') WHERE name = 'sandbox_write_allowlist'")
    .get() !== undefined

const told = (store: Store, kind: string) =>
  store.client
    .prepare('SELECT run_id, message, detail FROM events WHERE kind = ? ORDER BY id')
    .all(kind)
    .map(row => ({
      runId: row.run_id,
      message: String(row.message),
      detail: JSON.parse(String(row.detail)) as Record<string, unknown>,
    }))

test('from form 17, a waiting approval ends closed with its reason, and the paused scan resumes', t => {
  const dir = dataDir(t)
  writeForm17(dir)
  const store = openStore(t, dir)
  assert.equal(store.migrationReport.fromVersion, 17)
  assert.equal(store.migrationReport.toVersion, 24)

  // Scan history and findings are all there.
  assert.equal(store.project('proj-1').name, 'Lab')
  assert.equal(hasWriteRules(store), false)
  assert.equal(store.run('run-1').status, 'paused')
  assert.equal(store.worker('done').status, 'complete')
  const finding = store.client.prepare("SELECT finding FROM findings WHERE id = 'find-1'").get()
  assert.equal(JSON.parse(String(finding?.finding)).title, 'Old finding')
  assert.equal(told(store, 'approval.requested').length, 1)

  // Each waiting worker says why it ended, also the fix check that a restart would otherwise queue again.
  for (const id of ['parked', 'parked-fix']) {
    const { status, outcome, approvalParkedAt, lease } = store.worker(id)
    assert.deepEqual([status, approvalParkedAt, lease], ['canceled', null, null], id)
    assert.match(outcome ?? '', /waiting for an approval\. Kovo no longer asks for approvals/)
  }
  const ended = told(store, 'worker.canceled').filter(
    event => event.detail.reason === 'approvals_retired',
  )
  assert.deepEqual(
    ended.map(event => [event.runId, event.detail.assignmentId]),
    [
      ['run-1', 'parked'],
      ['run-1', 'parked-fix'],
    ],
  )
  assert.match(ended[0]?.message ?? '', /^Write orders canceled: it was waiting for an approval/)

  // The open request is kept as history; the decided one had its event when it was decided.
  const retired = told(store, 'approval.retired')
  assert.equal(retired.length, 1)
  assert.match(retired[0]?.message ?? '', /DELETE .*\/api\/orders\/7 .* was not sent/)
  assert.deepEqual(retired[0]?.detail, {
    ...{ approvalId: 'ask-open', assignmentId: 'parked', method: 'DELETE', origin: LAB },
    ...{ pathAndQuery: '/api/orders/7', personaHandle: 'alice' },
    ...{ rationale: 'Is the owner checked?', requestedAt: NOW },
  })

  // Nothing waits for an approval, so nothing holds the scan back.
  assert.equal(store.runActivity('run-1').hasParkedApprovals, false)
  assert.equal(store.send('run-1', On.Resume()).status, 'running')
  assert.equal(store.worker('parked').status, 'canceled')
  const violations = checkRunLiveness({
    run: store.run('run-1'),
    assignments: store.workerList('run-1'),
    chainSteps: store.listChainSteps('run-1'),
    boardMembers: store.listBoardMembers('run-1'),
  })
  assert.deepEqual(violations, [])

  store.close()
  const again = openStore(t, dir)
  assert.deepEqual(again.migrationReport.applied, [])
  assert.equal(told(again, 'approval.retired').length, 1)
})

test('from form 23, where the requests are already gone, the waiting worker still ends with its reason', t => {
  const dir = dataDir(t)
  writeForm17(dir)
  toForm23(dir)
  const store = openStore(t, dir)
  assert.deepEqual(store.migrationReport.applied, [
    { version: 24, name: 'v24_parked_approvals_and_write_rules' },
  ])
  assert.equal(store.worker('parked').status, 'canceled')
  assert.equal(hasWriteRules(store), false)
})

test('a step that fails takes the whole upgrade back: the worker, its request and the write rules are as before', t => {
  const dir = dataDir(t)
  writeForm17(dir)
  withDatabase(dir, db => db.exec('CREATE INDEX blocks_it ON projects (sandbox_write_allowlist)'))
  assert.throws(() => new Store(dir), /Migration v24/)
  withDatabase(dir, db => {
    assert.equal(db.prepare('PRAGMA user_version').get()?.user_version, 17)
    const open = db.prepare("SELECT id FROM approval_requests WHERE status = 'pending'").all()
    assert.deepEqual(
      open.map(row => row.id),
      ['ask-open'],
    )
    const parked = db.prepare("SELECT status FROM assignments WHERE id = 'parked'").get()
    assert.equal(parked?.status, 'waiting_approval')
    assert.equal(
      db.prepare('SELECT sandbox_write_allowlist AS rules FROM projects').get()?.rules,
      RULE,
    )
  })
})

test('a read-only open of form 23 reads it and changes nothing', t => {
  const dir = dataDir(t)
  writeForm17(dir)
  toForm23(dir)
  const store = openStore(t, dir, { readOnly: true })
  assert.equal(store.migrationReport.toVersion, 23)
  assert.equal(store.worker('parked').status, 'waiting_approval')
  assert.equal(store.project('proj-1').name, 'Lab')
  assert.equal(hasWriteRules(store), true)
})

test('a new database has neither write rules nor anything to tell', t => {
  const store = openStore(t, dataDir(t))
  assert.equal(store.client.prepare('PRAGMA user_version').get()?.user_version, 24)
  assert.equal(hasWriteRules(store), false)
  assert.deepEqual([...told(store, 'approval.retired'), ...told(store, 'worker.canceled')], [])
})
