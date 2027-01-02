/**
 * The ticket list is one file that every room reads, and one bad line makes all of it unreadable. On 2027-01-01 a script
 * handed back the answer of `moveRow` itself instead of the row inside it, and the list stood unreadable for minutes.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { type BacklogItem, mutateBacklog, readBacklog } from '../scripts/lib/coord-backlog.mts'

const TS = '2026-01-01T00:00:00.000Z'
const row = (id: string): BacklogItem => ({
  ...{ id, source: 'qa', track: 'infra', priority: 'p2', urgency: 'pull', files: ['a.ts'] },
  ...{ summary: `row ${id}`, status: 'open', createdAt: TS, updatedAt: TS },
})

test('a change that holds something that is no row is refused, and the list stays as it was', t => {
  const dir = mkdtempSync(join(tmpdir(), 'backlog-rows-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const store = join(dir, 'coord-backlog.jsonl')
  const put = (items: unknown[]) =>
    mutateBacklog(store, () => ({ items: items as BacklogItem[], result: null }))
  put([row('one'), row('two')])
  const before = readFileSync(store, 'utf8')
  assert.throws(() => put([row('one'), { ok: true, value: row('two') }]), /unknown key\(s\) ok/)
  assert.throws(() => put([row('one'), row('one')]), /duplicate id one/)
  assert.equal(readFileSync(store, 'utf8'), before)
  put([row('one')])
  assert.deepEqual(
    readBacklog(store).map(i => i.id),
    ['one'],
    'the refused change gave its lock back',
  )
})
