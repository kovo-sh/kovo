/**
 * The "Known vulnerabilities" page on a run an older Kovo wrote: its saved surface is read without a write, and a flaw's
 * score is looked up by the ID the run's report knows it by. Every app, route and flaw here is made up.
 */
import assert from 'node:assert/strict'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import {
  readSurfaceCheckpoint,
  writeSurfaceCheckpoint,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { createAnswerKeyStore } from '../tools/run-viewer/server/known-vulns-keys.ts'
import { knownVulnsOf } from '../tools/run-viewer/server/known-vulns.ts'
import { RunRecords } from '../tools/run-viewer/server/run-records.ts'
import {
  LOAN,
  ORIGIN,
  answerKey,
  flaw,
  keysDirWith,
  makeRun,
  scoredBy,
  tempDir,
  type Made,
} from './helpers/known-vulns-run.ts'

/** What an older Kovo made beside the table, and a current one drops when it opens the table to write. */
const OLD_INDEXES = `
CREATE INDEX frontier_items_pull ON frontier_items (run_id, status, score DESC, tie_key, id);
CREATE INDEX frontier_items_class_pull
  ON frontier_items (run_id, lane, status, class_sig, score DESC, tie_key, id);`

const indexesOf = (db: DatabaseSync) =>
  db
    .prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND name LIKE '%_pull'")
    .all()
    .map(({ name }) => name)
    .sort()

/** A surface that declares `GET /api/loans/export`, which also has the shape of the `loan` flaw's route. */
function surface() {
  const ledger = new RunSurfaceLedger()
  ledger.recordDiscovery({
    ...{ source: 'served_spec', origin: ORIGIN, method: 'GET', path: '/api/loans/export' },
  })
  return ledger.snapshot()
}

function saveOldSurface(db: DatabaseSync, runId: string): void {
  writeSurfaceCheckpoint({ db, runId }, surface())
  db.exec(OLD_INDEXES)
}

function pageOf(t: TestContext, { dataDir, runId }: Made, ...cases: readonly object[]) {
  const keys = createAnswerKeyStore(keysDirWith(t, answerKey(cases)), () => null).current()
  using records = new RunRecords(dataDir, runId, tempDir(t))
  return knownVulnsOf(records, keys.get('app-a')!, null)
}

test('a read-only database with the old indexes gives back its surface, unchanged', t => {
  const path = join(tempDir(t), 'old.sqlite')
  const writer = new DatabaseSync(path)
  saveOldSurface(writer, 'run-1')
  writer.close()

  const db = new DatabaseSync(path, { readOnly: true })
  t.after(() => db.close())
  for (const from of [db, path]) {
    const read = readSurfaceCheckpoint({ db: from, runId: 'run-1' })
    assert.ok(read.kind === 'loaded')
    assert.deepEqual(
      read.surface.operations.map(({ identity }) => identity.operation.key),
      ['GET /api/loans/export'],
    )
    assert.deepEqual(readSurfaceCheckpoint({ db: from, runId: 'run-2' }), { kind: 'absent' })
  }
  assert.deepEqual(indexesOf(db), ['frontier_items_class_pull', 'frontier_items_pull'])
})

test('a database without the table, or no database, has no surface, and none is made', t => {
  const path = join(tempDir(t), 'empty.sqlite')
  assert.deepEqual(readSurfaceCheckpoint({ db: path, runId: 'run-1' }), { kind: 'absent' })
  const writer = new DatabaseSync(path)
  writer.exec('CREATE TABLE other (id INTEGER)')
  assert.deepEqual(readSurfaceCheckpoint({ db: writer, runId: 'run-1' }), { kind: 'absent' })
  assert.deepEqual(
    writer
      .prepare('SELECT name FROM sqlite_master')
      .all()
      .map(({ name }) => name),
    ['other'],
  )
  writer.close()
  const db = new DatabaseSync(path, { readOnly: true })
  t.after(() => db.close())
  assert.deepEqual(readSurfaceCheckpoint({ db, runId: 'run-1' }), { kind: 'absent' })
})

test('the page of an older run opens and uses the routes the run declared', t => {
  const run = makeRun(t)
  run.send({ id: 'x1', path: '/api/loans/1' }, { id: 'x2', path: '/api/loans/export' })
  saveOldSurface(run.db, run.runId)
  const [loan] = pageOf(t, run, LOAN).cases
  assert.deepEqual(
    loan!.records!.groups.map(({ route }) => route),
    ['GET /api/loans/1'],
  )
})

test('a surface that cannot be read leaves out only the declared routes', t => {
  const run = makeRun(t)
  run.send({ id: 'x1', path: '/api/loans/1' })
  saveOldSurface(run.db, run.runId)
  run.db.prepare("UPDATE frontier_items SET payload_json = '{'").run()
  const errors = t.mock.method(console, 'error', () => {})
  const [loan] = pageOf(t, run, LOAN).cases
  assert.equal(loan!.headline, 'Furthest step on record: a request')
  assert.match(String(errors.mock.calls[0]?.arguments[0]), /declared routes .* cannot be read/)
})

test('a score is looked up by scoreId, else by caseId', t => {
  const run = makeRun(t)
  run.report(
    scoredBy(run.runId, ['AA-1', 'own'], ['AA-2', 'shadowed'], {
      belowFloorLow: { expectedIds: ['AA-3'] },
    }),
  )
  const known = (caseId: string, more: object) => flaw(caseId, 'GET', `/api/${caseId}/{id}`, more)
  const { cases, summary } = pageOf(
    t,
    run,
    known('VULN-001', { scoreId: 'AA-1', solutionMatch: 'exact_id' }),
    known('VULN-002', { scoreId: 'AA-2', solutionMatch: 'unique_route' }),
    known('VULN-003', { scoreId: 'AA-3', solutionMatch: 'exact_id' }),
    known('shadowed', { scoreId: 'AA-1', solutionMatch: 'exact_id' }),
    known('own', {}),
    known('VULN-006', { scoreId: null, solutionMatch: 'number_only' }),
  )
  assert.deepEqual(
    cases.map(({ id, score }) => [id, score.kind]),
    [
      ['VULN-001', 'found'],
      ['VULN-002', 'missed'],
      ['VULN-003', 'not_counted'],
      ['shadowed', 'found'],
      ['own', 'found'],
      ['VULN-006', 'not_scored'],
    ],
  )
  assert.ok(summary.includes('1 not scored'))
})
