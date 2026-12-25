/** TTL retention keeps every cited evidence / artifact ID, however deeply the citing JSON column nests it. */
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import {
  CITING_COLUMNS,
  collectProtectedEvidenceIdsForRun,
} from '../src/server/evidence-citations.ts'

const nest = (value: unknown, depth: number): unknown => {
  let out = value
  for (let i = 0; i < depth; i += 1) out = i % 2 === 0 ? { child: out } : [out]
  return out
}

test('citations nested 12 and 5000 levels deep stay protected from TTL pruning', t => {
  const db = new DatabaseSync(':memory:')
  t.after(() => db.close())
  const columns = new Map<string, Set<string>>()
  for (const { table, column } of CITING_COLUMNS)
    columns.set(table, (columns.get(table) ?? new Set(['id', 'run_id'])).add(column))
  for (const [table, names] of columns) db.exec(`CREATE TABLE ${table} (${[...names].join(', ')})`)
  const insert = db.prepare('INSERT INTO findings (id, run_id, finding) VALUES (?, ?, ?)')
  insert.run(
    'f1',
    'r1',
    JSON.stringify(nest({ evidence_ids: ['ev-12'], artifact_id: 'art-12' }, 12)),
  )
  // Built as text: `JSON.stringify` itself recurses.
  insert.run('f2', 'r1', `${'['.repeat(5_000)}{"artifactId":"art-deep"}${']'.repeat(5_000)}`)
  insert.run('f3', 'other-run', JSON.stringify({ artifact_id: 'art-other' }))
  assert.deepEqual(
    collectProtectedEvidenceIdsForRun(db, 'r1', new Set()),
    new Set(['ev-12', 'art-12', 'art-deep']),
  )
})
