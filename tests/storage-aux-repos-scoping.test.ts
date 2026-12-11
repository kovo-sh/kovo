/**
 * Auxiliary storage repositories: canonical terminal-status / method-semantics reuse, workspace scoping on every
 * mutating row access, the emitted budget-stop event kind, and the durable frontier / funnel-ledger lifecycles.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { BoundaryRowsRepository } from '../src/server/storage/repos/boundary-rows.ts'
import { FrontierStore } from '../src/server/storage/repos/frontier-store.ts'
import { ModelProfilesRepository } from '../src/server/storage/repos/model-profiles.ts'
import { bindRunFunnelLedger } from '../src/server/storage/repos/run-funnel-ledger.ts'
import { readRunTelemetrySnapshot } from '../src/server/storage/repos/telemetry-settings.ts'
import { Store } from '../src/server/store.ts'

const FOREIGN_WS = 'ws-foreign'

function withStore(fn: (store: Store) => void) {
  return () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-aux-repos-'))
    const store = new Store(dir)
    try {
      store.client
        .prepare('INSERT INTO workspaces (id, name, actor_id, created_at) VALUES (?, ?, ?, ?)')
        .run(FOREIGN_WS, 'Foreign', 'actor-foreign', Date.now())
      fn(store)
    } finally {
      store.close()
      rmSync(dir, { recursive: true, force: true })
    }
  }
}

function projectWithRuns(store: Store, statuses: readonly string[]) {
  const project = store.createProject({
    requestId: randomUUID(),
    name: 'Aux',
    seeds: ['https://app.test'],
    environment: 'public',
  })
  const runIds = statuses.map(status => {
    const run = store.createRun({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Aux repo contract',
      sourceMode: 'public',
      capabilityTier: 1,
      budgetUsd: 1,
      budgetRequests: 0,
      maxRpsPerOrigin: 1,
      workerConcurrency: 1,
      workerMaxTurns: 1,
    })
    store.client.prepare('UPDATE runs SET status = ? WHERE id = ?').run(status, run.id)
    return run.id
  })
  return { projectId: project.id, runIds }
}

test(
  'nonTerminalProjectRunIds excludes legacy terminal aliases',
  withStore(store => {
    const { projectId, runIds } = projectWithRuns(store, [
      'running',
      'completed',
      'cancelled',
      'complete',
      'budget_paused',
    ])
    assert.deepEqual(
      new Set(store.boundaryRows.nonTerminalProjectRunIds(projectId)),
      new Set([runIds[0], runIds[4]]),
    )
  }),
)

test(
  'runWriteExchanges uses canonical method semantics (case-insensitive, QUERY is a read)',
  withStore(store => {
    const { runIds } = projectWithRuns(store, ['running'])
    const runId = runIds[0]!
    const assignmentId = store.client
      .prepare('SELECT id FROM assignments WHERE run_id = ? LIMIT 1')
      .get(runId) as { id: string } | undefined
    store.client.exec('PRAGMA foreign_keys = OFF')
    const insert = store.client
      .prepare(`INSERT INTO broker_exchanges (id, run_id, assignment_id, scope_revision, origin, final_origin,
    redirect_origins, method, path_and_query, status, media_type, req_headers, resp_headers, body_preview, body_sha256, duration_ms, created_at)
    VALUES (?, ?, ?, 0, 'https://app.test', 'https://app.test', '[]', ?, '/x', 200, 'application/json', '{}', '{}', '', '', 1, 1)`)
    for (const method of ['Get', ' head ', 'query', 'Options', 'post', 'DELETE', 'PROPFIND'])
      insert.run(randomUUID(), runId, assignmentId?.id ?? 'a', method)
    const methods = store.boundaryRows
      .runWriteExchanges([runId])
      .map(r => r.method)
      .sort()
    assert.deepEqual(methods, ['DELETE', 'PROPFIND', 'post'])
  }),
)

test(
  'deletePersona never deletes a foreign-workspace persona',
  withStore(store => {
    const { projectId } = projectWithRuns(store, [])
    store.client.exec('PRAGMA foreign_keys = OFF')
    const foreign = new BoundaryRowsRepository(store, FOREIGN_WS)
    foreign.insertPersona({
      id: 'p-foreign',
      projectId,
      handle: 'h',
      roleLabel: 'r',
      originAllowlist: [],
      authKind: 'bearer',
      credentialId: 'c',
      canaryMarkers: [],
      createdAt: 1,
      headerName: null,
      tenantRef: null,
      privilege: null,
      loginConfig: null,
    })
    store.boundaryRows.deletePersona('p-foreign')
    assert.ok(
      foreign.findProjectPersona(projectId, 'p-foreign'),
      'home workspace delete must not reach a foreign row',
    )
    foreign.deletePersona('p-foreign')
    assert.equal(foreign.findProjectPersona(projectId, 'p-foreign'), undefined)
  }),
)

test(
  'model profile update/delete are workspace-scoped',
  withStore(store => {
    const foreign = new ModelProfilesRepository(store, FOREIGN_WS)
    foreign.insert('mp-foreign', {
      name: 'foreign',
      endpoint: 'http://127.0.0.1:1',
      model: 'm',
      protocol: 'responses',
      credentialId: 'c',
      updatedAt: 1,
    })
    store.modelProfileRows.update('mp-foreign', { name: 'hijacked' })
    store.modelProfileRows.delete('mp-foreign')
    assert.equal(foreign.find('mp-foreign')?.name, 'foreign')
    foreign.update('mp-foreign', { name: 'renamed' })
    assert.equal(foreign.find('mp-foreign')?.name, 'renamed')
    foreign.delete('mp-foreign')
    assert.equal(foreign.find('mp-foreign'), undefined)
  }),
)

test('budgetStopped reads the emitted run.budget_paused event', () => {
  const client = new DatabaseSync(':memory:')
  client.exec(`
    CREATE TABLE runs (id TEXT PRIMARY KEY, project_id TEXT, status TEXT, phase TEXT, created_at INTEGER);
    CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, kind TEXT);
    CREATE TABLE findings (id TEXT PRIMARY KEY, run_id TEXT, status TEXT, severity TEXT,
      superseded_by_finding_id TEXT, triage_status TEXT DEFAULT 'open');
    INSERT INTO runs VALUES ('r1', 'p', 'complete', 'complete', 1), ('r2', 'p', 'complete', 'complete', 1);
    INSERT INTO events (run_id, kind) VALUES ('r1', 'run.budget_paused'), ('r2', 'run.wall_clock_budget');
  `)
  assert.equal(readRunTelemetrySnapshot({ client }, 'r1')?.budgetStopped, true)
  assert.equal(readRunTelemetrySnapshot({ client }, 'r2')?.budgetStopped, false)
  client.close()
})

test('FrontierStore is write-through: a reopened store sees every row', () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-frontier-'))
  const db = join(dir, 'f.sqlite')
  try {
    const a = new FrontierStore({ db, runId: 'r' })
    const item = (itemKey: string, status: string) => ({
      itemKey,
      lane: 'lead',
      protocol: 'rest',
      origin: 'o',
      classSig: 'c',
      status,
      score: 1,
      tieKey: itemKey,
      features: {},
      payload: { k: itemKey },
      attempts: 0,
    })
    a.transaction(() => {
      for (let i = 0; i < 300; i += 1) a.put(item(`k${i}`, i % 2 ? 'queued' : 'confirmed'))
    })
    a.put(item('k0', 'blocked'))
    a.close()
    const b = new FrontierStore({ db, runId: 'r' })
    assert.equal(b.count(), 300)
    assert.equal(b.count({ status: 'queued' }), 150)
    assert.equal([...b.scan({ lane: 'lead' })].length, 300, 'keyset scan crosses page boundaries')
    assert.deepEqual(b.get('k0')?.payload, { k: 'k0' })
    assert.equal(b.get('k0')?.status, 'blocked')
    assert.throws(
      () =>
        b.transaction(() => {
          b.put(item('rolled', 'queued'))
          throw new Error('boom')
        }),
      /boom/,
    )
    assert.equal(b.get('rolled'), undefined)
    b.close()
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('funnel ledger binding writes nothing after release', () => {
  const client = new DatabaseSync(':memory:')
  client.exec("CREATE TABLE runs (id TEXT PRIMARY KEY); INSERT INTO runs VALUES ('r1')")
  const binding = bindRunFunnelLedger('r1', { client })
  const emitted: Array<Record<string, unknown>> = []
  const index = {
    rows: [
      {
        sinkKey: 's',
        lineKey: 'l',
        rowKind: 'route' as const,
        family: null,
        method: 'GET',
        pathTemplate: '/a',
        opId: 'op',
        operationKey: null,
        sinkFile: 'a.ts',
        sinkLine: 1,
        truncated: false,
      },
    ],
    digest: {
      routeRows: 1,
      sinkRows: 0,
      distinctSinkKeys: 1,
      distinctLineKeys: 1,
      sinkKeySetDigest: 'd',
      byFamily: {},
      stageTruncatedRows: 0,
    },
  }
  binding.persistStaticSurface(index, (_k, _m, d) => emitted.push(d))
  assert.equal(emitted[0]?.storage, 'sqlite')
  binding.release()
  binding.release()
  binding.persistStaticSurface(index, (_k, _m, d) => emitted.push(d))
  assert.equal(emitted[2]?.storage, 'unavailable')
  const tables = client
    .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'swarm_unit_ledger'")
    .all()
  assert.deepEqual(tables, [], 'the retired Stage-1 unit lane is never created')
  client.close()
})
