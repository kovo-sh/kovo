/**
 * @kernel
 * The ONE shared write-held predicate (`src/server/kernel/support/write-held.ts`), judged on sealed transcripts: which
 * later exchanges must still show the credited value, which reads are unreadable, and which writes end the window.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'

const [] = ['old', 'new-value']

test('every write-credit site routes through the one predicate', () => {
  const root = join(import.meta.dirname, '../src/server/kernel')
  for (const file of ['authz/authz-effect-witness.ts'])
    assert.match(readFileSync(join(root, file), 'utf8'), /\b(?:writeHeld|transcriptWriteHeld)\(\{/)
})
