/**
 * Guard: the four always-empty artifact tables (`sast_runs`, `surface_probes`, `graph_digests`,
 * `lab_telemetry`) lost their only writers and are dropped by the forward v14 migration. A fresh
 * store never carries them, a legacy v13 store loses them on open, and their dead readers stay gone.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'

import { runsRpc } from '../src/server/app/rpc/runs.ts'
import { CITING_COLUMNS } from '../src/server/evidence-citations.ts'
import * as schema from '../src/server/storage/schema.ts'
import { FindingsRepository } from '../src/server/storage/repos/findings.ts'
import { RunsRepository } from '../src/server/storage/repos/runs.ts'
import { Store } from '../src/server/store.ts'

const DROPPED_TABLES = ['sast_runs', 'surface_probes', 'graph_digests', 'lab_telemetry'] as const

function tempDir(t: { after: (fn: () => void) => void }): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-dead-tables-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function droppedTablesPresent(client: DatabaseSync): string[] {
  const rows = client
    .prepare(`SELECT name FROM sqlite_master WHERE type = 'table' AND name IN (?, ?, ?, ?)`)
    .all(...DROPPED_TABLES) as Array<{ name: string }>
  return rows.map(row => row.name).sort()
}

test('a freshly initialized store has none of the dropped artifact tables', t => {
  const store = new Store(tempDir(t))
  t.after(() => store.close())
  assert.deepEqual(droppedTablesPresent(store.client), [])
  assert.doesNotThrow(() => store.verifySchema())
})

test('reopening a legacy v13 store drops the artifact tables via the v14 migration', t => {
  const dir = tempDir(t)
  new Store(dir).close()
  const raw = new DatabaseSync(join(dir, 'kovo.sqlite'))
  try {
    for (const table of DROPPED_TABLES) {
      raw.exec(`CREATE TABLE ${table} (id TEXT PRIMARY KEY NOT NULL, run_id TEXT NOT NULL)`)
    }
    raw.exec('PRAGMA user_version = 13')
    assert.deepEqual(droppedTablesPresent(raw), [...DROPPED_TABLES].sort())
  } finally {
    raw.close()
  }
  const migrated = new Store(dir)
  t.after(() => migrated.close())
  assert.equal(migrated.migrationReport.fromVersion, 13)
  assert.deepEqual(
    migrated.migrationReport.applied.map(step => step.name),
    ['v14_drop_dead_artifact_tables'],
  )
  assert.deepEqual(droppedTablesPresent(migrated.client), [])
})

test('dead readers, Drizzle tables, and citation entries for the dropped tables stay deleted', () => {
  for (const name of ['graphDigests', 'sastRuns', 'surfaceProbes', 'labTelemetry']) {
    assert.equal(name in schema, false, `schema.${name} resurrected`)
  }
  for (const name of ['listSastRuns', 'listSurfaceProbes', 'listLabTelemetry']) {
    assert.equal(
      name in FindingsRepository.prototype,
      false,
      `FindingsRepository.${name} resurrected`,
    )
    assert.equal(name in Store.prototype, false, `Store.${name} forwarder resurrected`)
  }
  for (const name of ['listDigests', 'getDigest']) {
    assert.equal(name in RunsRepository.prototype, false, `RunsRepository.${name} resurrected`)
    assert.equal(name in Store.prototype, false, `Store.${name} forwarder resurrected`)
  }
  assert.equal('readGraphDigest' in runsRpc, false, 'runsRpc.readGraphDigest resurrected')
  const dropped: ReadonlySet<string> = new Set(DROPPED_TABLES)
  assert.deepEqual(
    CITING_COLUMNS.filter(column => dropped.has(column.table)),
    [],
  )
})
