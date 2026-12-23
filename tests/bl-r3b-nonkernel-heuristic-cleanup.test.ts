/**
 * BL R3b: the deep entity-id extractor rides the one opaque-id primitive's whitespace refusal instead of a second local
 * whitespace regex. The baseline-id helper's row-attested path (`siblingRowIdColumn`) binds a collection's sole distinct
 * opaque column under any key name.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { extractDeepEntityIds } from '../src/server/engine/deep-entity-ids.ts'
import { extractBaselineObjectIds } from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'

test('ids carrying any whitespace (ASCII or Unicode) never enter the ledger', () => {
  const ok = '7c9e6679-7425-40de-944b-e07fc1f90ae7'
  for (const bad of ['7c9e6679\u00a07425', 'abc\u2003def123', 'abc\tdef123']) {
    assert.deepEqual(
      extractDeepEntityIds({ invoices: [{ id: bad }] }, { path: '/api/invoices' }),
      [],
      JSON.stringify(bad),
    )
  }
  const got = extractDeepEntityIds({ invoices: [{ id: ok }] }, { path: '/api/invoices' })
  assert.deepEqual(
    got.map(g => [g.resourceId, g.entityKind]),
    [[ok, 'invoice']],
  )
})

test('row-attested column: a key-less collection binds its sole distinct opaque column under any key name', () => {
  const rows = [
    { handle: 'rowA_9f8e7d6c5b4a', name: 'x', scope: 'scope_1234567890' },
    { handle: 'rowB_1a2b3c4d5e6f', name: 'y', scope: 'scope_1234567890' },
  ]
  assert.deepEqual(extractBaselineObjectIds(rows), ['rowA_9f8e7d6c5b4a', 'rowB_1a2b3c4d5e6f'])
  // Two distinct opaque columns are ambiguous (an FK beside the row id): fail closed.
  const ambiguous = rows.map((r, i) => ({ ...r, scope: `scope_${i}234567890` }))
  assert.deepEqual(extractBaselineObjectIds(ambiguous), [])
})
