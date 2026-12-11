/**
 * Static guard: the unwired frontier scheduler and the runtime capability-ledger API stay deleted
 * (bl-w8-2). Only the capability-ledger SQLite schema init survives (migrations + run-delete cascade).
 */
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import * as capabilityLedgerSchema from '../src/server/capability-ledger.ts'

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), '..')

test('frontier-scheduler and the capability-ledger runtime helper modules stay deleted', () => {
  for (const rel of [
    'src/server/frontier-scheduler.ts',
    'src/server/core/proof-draft-sanitize.ts',
    'src/server/storage/capability-ledger-brief.ts',
    'src/server/storage/capability-ledger-read-layer.ts',
    'src/server/storage/capability-ledger-rows.ts',
    'src/server/storage/capability-ledger-types.ts',
  ]) {
    assert.equal(existsSync(join(repoRoot, rel)), false, `${rel} must stay deleted`)
  }
})

test('capability-ledger.ts exports only the schema initializer', () => {
  assert.deepEqual(Object.keys(capabilityLedgerSchema), ['initCapabilityLedgerSchema'])
})
