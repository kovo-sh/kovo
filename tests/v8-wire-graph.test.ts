/**
 * v8 graph wiring integration suite (real Store SQLite WAL DB, zero Docker, zero benchmark literals):
 *  1. Zero v8 benchmark literals appear in our wired `src/server/` modules.
 *  2. `Store` initializes the capability-ledger schema at startup (the tables stay for migrations and
 *     the run-delete cascade; the runtime ledger API retired with the frontier scheduler).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { makeStore } from './v4-tier-helpers.ts'
import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), '..')

describe('v8 M0/M2/M3 Graph & Orchestrator Wiring', () => {
  test('zero benchmark literals exist in wired src/server modules', () => {
    // Zero benchmark contamination across our wired src/server/ files.
    const forbidden = [
      ['pay', 'grid'].join(''),
      ['ship', 'forge'].join(''),
      ['nexus', 'iam'].join(''),
      ['connect', 'hub'].join(''),
      ['vault', '.internal'].join(''),
      ['registry', '.internal'].join(''),
      ['billing', '.internal'].join(''),
      'PG-C', 'SF-C', 'NX-C', 'CH-C',
    ]
    for (const rel of [
      'src/server/store.ts',
      'src/server/exec-recon-planner.ts',
      resolveCanonicalPath('src/server/exec-dispatch.ts', loadRepoMoveLedger(repoRoot)),
    ]) {
      // W3-B: read the canonical module through the move ledger (legacy paths are pure shims).
      const text = readFileSync(join(repoRoot, resolveCanonicalPath(rel, loadRepoMoveLedger(repoRoot))), 'utf8').toLowerCase()
      for (const token of forbidden) {
        assert.equal(text.includes(token.toLowerCase()), false, `${rel} must not contain benchmark literal '${token}'`)
      }
    }
  })

  test('Store initializes the capability-ledger schema on startup on its WAL connection', async (t) => {
    const { storage } = makeStore(t, 'kovo-v8-wire-store-')
    const tables = (storage.client.prepare(
      "SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'capability_%' ORDER BY name",
    ).all() as Array<{ name: string }>).map(r => r.name)
    assert.deepEqual(tables, ['capability_causal_edges', 'capability_negative_edges', 'capability_nodes'])

    const journal = storage.client.prepare('PRAGMA journal_mode').get() as { journal_mode: string }
    assert.equal(journal.journal_mode.toLowerCase(), 'wal')
  })
})
