import assert from 'node:assert/strict'
import type {
  DbScopeRead,
  DbSnapshotReadOutcome,
} from '../../src/server/runtime/lab/db-row-snapshot.ts'

/** The one database's read of a whole-scope read over a lab holding exactly one tabled database. */
export function loneScopeOf(read: DbScopeRead): DbSnapshotReadOutcome {
  if (read.kind !== 'complete') return assert.fail(JSON.stringify(read))
  const [only, ...more] = read.byPlant.values()
  assert.equal(more.length, 0)
  return only ?? assert.fail('no database read')
}
