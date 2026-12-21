/**
 * BL R3b: the persona ledger reads codec-minted operation bodies by their own head tag (`persisted:` / `truncated`),
 * never by guessing whether a procedure part "looks like" a hex hash, and rides the one opaque-id primitive's
 * whitespace refusal instead of a second local whitespace regex. The baseline-id helper's row-attested path
 * (`siblingRowIdColumn`) binds a collection's sole distinct opaque column under any key name.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  entityKindsFromOpId,
  extractDeepEntityIds,
  inferEntityKindFromPath,
} from '../src/server/engine/persona-object-ledger.ts'
import { extractBaselineObjectIds } from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'

const SHA = 'a'.repeat(32) + '0123456789abcdef0123456789abcdef'

test('a codec persisted-query member names no entity, by its head tag rather than its hash shape', () => {
  assert.deepEqual(
    entityKindsFromOpId(`gql:batch:[gql:persisted:${SHA}|gql:mutation:createInvoice]`),
    ['invoice'],
  )
  // The codec mints `persisted:unknown` / `persisted:invalid` for hashless envelopes: still no entity.
  assert.deepEqual(
    entityKindsFromOpId('gql:batch:[gql:persisted:unknown|gql:query:listProjects]'),
    ['project'],
  )
  assert.deepEqual(
    entityKindsFromOpId('gql:batch:[gql:persisted:invalid|gql:query:listProjects]'),
    ['project'],
  )
  assert.deepEqual(entityKindsFromOpId(`gql:persisted:${SHA}`), [])
  assert.equal(inferEntityKindFromPath('/graphql', 'gql:persisted:unknown'), 'resource')
})

test('a hex-shaped procedure namespace is opaque segment equality, never dropped as a guessed hash', () => {
  assert.deepEqual(entityKindsFromOpId('trpc:batch:abcdef0123456789abcd.get'), [
    'abcdef0123456789abcd',
  ])
  assert.deepEqual(entityKindsFromOpId('trpc:batch:post.create,user.get'), ['post', 'user'])
})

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
