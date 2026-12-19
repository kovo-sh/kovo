/**
 * `shard-partition.ts`: a quirk shard split across sibling part files runs every planned row exactly once, auto-discovers
 * its part count from the files on disk, fails closed on a missing / non-contiguous part, and keeps stale open-FN
 * records visible to every slice.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { pathToFileURL } from 'node:url'
import {
  discoverShardSlice,
  ownsSoloCells,
  sliceItems,
  sliceOpenFnTargets,
  WHOLE_SHARD,
} from './helpers/quirk-kit/shard-partition.ts'

const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))

function dirWith(files: readonly string[]): string {
  const dir = mkdtempSync(join(tmpdir(), 'quirk-shard-partition-'))
  roots.push(dir)
  for (const f of files) writeFileSync(join(dir, f), '')
  return dir
}
const urlOf = (dir: string, file: string) => pathToFileURL(join(dir, file)).href

test('part count and index come from the sibling files; a lone file is the whole shard', () => {
  const dir = dirWith([
    'quirk-matrix-shard-query-oob.test.ts',
    'quirk-matrix-shard-query-oob-part-2.test.ts',
    'quirk-matrix-shard-query-oob-part-3.test.ts',
    'quirk-matrix-shard-query.test.ts',
    'quirk-matrix-shard-authz.test.ts',
  ])
  assert.deepEqual(
    discoverShardSlice('query-oob', urlOf(dir, 'quirk-matrix-shard-query-oob.test.ts')),
    {
      kind: 'part',
      index: 0,
      of: 3,
    },
  )
  const p3 = discoverShardSlice(
    'query-oob',
    urlOf(dir, 'quirk-matrix-shard-query-oob-part-3.test.ts'),
  )
  assert.deepEqual(p3, { kind: 'part', index: 2, of: 3 })
  assert.deepEqual(
    discoverShardSlice('query', urlOf(dir, 'quirk-matrix-shard-query.test.ts')),
    WHOLE_SHARD,
  )
  assert.deepEqual(
    discoverShardSlice('authz', urlOf(dir, 'quirk-matrix-shard-authz.test.ts')),
    WHOLE_SHARD,
  )
})

test('fails closed on a missing part or a file that is not the named shard', () => {
  const dir = dirWith([
    'quirk-matrix-shard-authz.test.ts',
    'quirk-matrix-shard-authz-part-3.test.ts',
  ])
  assert.throws(
    () => discoverShardSlice('authz', urlOf(dir, 'quirk-matrix-shard-authz.test.ts')),
    /parts must be exactly 1\.\.2, found 1,3/,
  )
  assert.throws(
    () => discoverShardSlice('state', urlOf(dir, 'quirk-matrix-shard-authz.test.ts')),
    /not a file/,
  )
})

test('the slices of a plan are disjoint and together run every row once; only part 1 owns solo cells', () => {
  const rows = Array.from({ length: 29 }, (_, i) => i)
  const slices = [0, 1, 2].map(index => sliceItems(rows, { kind: 'part', index, of: 3 }))
  assert.deepEqual(
    slices.flat().sort((a, b) => a - b),
    rows,
  )
  assert.deepEqual(sliceItems(rows, WHOLE_SHARD), rows)
  assert.deepEqual(
    [0, 1, 2].map(index => ownsSoloCells({ kind: 'part', index, of: 3 })),
    [true, false, false],
  )
  assert.equal(ownsSoloCells(WHOLE_SHARD), true)
})

test("a slice scores its own rows' open-FN records and every stale record, never another slice's", () => {
  const row = (defect: string, wire: string) => ({ defect: { id: defect }, wire })
  const planned = [row('a', 'Q1=x'), row('b', 'Q1=y'), row('a', 'Q1=z')]
  const ran = [planned[0]!, planned[2]!]
  const target = (defect: string, wire: string) => ({ defect, wire })
  const kept = sliceOpenFnTargets(
    [target('a', 'Q1=x'), target('b', 'Q1=y'), target('c', 'Q9=stale')],
    planned,
    ran,
  )
  assert.deepEqual(kept, [target('a', 'Q1=x'), target('c', 'Q9=stale')])
})
