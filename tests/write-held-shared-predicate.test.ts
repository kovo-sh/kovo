/**
 * @kernel
 * The ONE shared write-held predicate (`src/server/kernel/support/write-held.ts`): every kernel site that credits a write
 * by an owner readback judges the later reads through it.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'

test('every write-credit site routes through the one predicate', () => {
  const root = join(import.meta.dirname, '../src/server/kernel')
  for (const file of ['authz/authz-effect-witness.ts'])
    assert.match(readFileSync(join(root, file), 'utf8'), /\b(?:writeHeld|transcriptWriteHeld)\(\{/)
})
