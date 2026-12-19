/**
 * v8 graph wiring integration suite (real Store SQLite WAL DB, zero Docker): `Store` initializes the capability-ledger
 * schema at startup (the tables stay for migrations and the run-delete cascade; the runtime ledger API retired with the
 * frontier scheduler). Zero v8 benchmark literals in the wired `src/server/` modules is
 * `scripts/static-invariants/v8-wire-graph.mts` (`check-repo-invariants`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { makeStore } from './v4-tier-helpers.ts'

describe('v8 M0/M2/M3 Graph & Orchestrator Wiring', () => {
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
