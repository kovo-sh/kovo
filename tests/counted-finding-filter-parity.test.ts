/**
 * Counted-finding / live-lead SQL filter parity: `scripts/lib/sqlite-funnel-reader.mjs` mirrors the product filters
 * without importing `src/server`, so the mirror is pinned against `storage/repos/telemetry-settings.ts`
 * (`COUNTED_FINDING_FILTER`) and against `FindingCodec.countLiveLeadsByRunIds` (the live-lead `operator_disposition`
 * clause) over a real in-memory sqlite.
 */
import assert from 'node:assert/strict'
import { dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, it } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

import { FindingCodec } from '../src/server/core/dedup/finding-codec.ts'
import { COUNTED_FINDING_FILTER } from '../src/server/storage/repos/telemetry-settings.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const reader = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/sqlite-funnel-reader.mjs')).href
)) as {
  COUNTED_FINDING_FILTER: string
  LIVE_LEAD_FILTER: string
}

describe('counted-finding filter parity (telemetry-settings vs sqlite-funnel-reader)', () => {
  it('the reader mirrors the product COUNTED_FINDING_FILTER exactly', () => {
    assert.equal(reader.COUNTED_FINDING_FILTER, COUNTED_FINDING_FILTER)
  })

  it('the reader live-lead filter counts exactly what FindingCodec.countLiveLeadsByRunIds counts', () => {
    const db = new DatabaseSync(':memory:')
    db.exec(`CREATE TABLE verification_leads (id TEXT PRIMARY KEY, run_id TEXT NOT NULL, superseded_by_finding_id TEXT,
      operator_disposition TEXT NOT NULL DEFAULT 'open')`)
    const lead = db.prepare('INSERT INTO verification_leads VALUES (?, ?, ?, ?)')
    lead.run('l1', 'r1', null, 'open')
    lead.run('l2', 'r1', null, 'confirmed')
    lead.run('l3', 'r1', null, 'dismissed')
    lead.run('l4', 'r1', 'f1', 'open')
    lead.run('l5', 'r2', null, 'dismissed')
    const readerCount = (runId: string) =>
      (
        db
          .prepare(
            `SELECT count(*) AS c FROM verification_leads WHERE run_id = ? AND ${reader.LIVE_LEAD_FILTER}`,
          )
          .get(runId) as { c: number }
      ).c
    const product = FindingCodec.countLiveLeadsByRunIds(db, ['r1', 'r2'])
    assert.deepEqual([readerCount('r1'), readerCount('r2')], [product.get('r1'), product.get('r2')])
    assert.deepEqual([product.get('r1'), product.get('r2')], [2, 0])
    db.close()
  })
})
