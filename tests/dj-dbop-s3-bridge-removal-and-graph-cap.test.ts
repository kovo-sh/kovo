/**
 * @kernel DJ-DB-OWNERSHIP-PLANE S3: the planted-row HTTP bridges stay deleted (`planted-row-read-binding.ts`,
 * `tenancy-created-id-html-read-dbplant.ts`, `planted-row-target.ts`; `dbPlantedInPlaceHtmlReadId` exports nowhere).
 */
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import * as idSegment from '../src/server/kernel/support/id-segment.ts'

const ROOT = join(import.meta.dirname, '..')

test('bridge removal: the planted-row HTTP bridges and their orphaned helpers are gone', () => {
  for (const f of [
    'planted-row-read-binding.ts',
    'tenancy-created-id-html-read-dbplant.ts',
    'planted-row-target.ts',
  ])
    assert.equal(existsSync(join(ROOT, 'src/server/kernel/support', f)), false, f)
  assert.equal('dbPlantedInPlaceHtmlReadId' in idSegment, false)
})
