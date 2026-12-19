/**
 * QA bug hunt d0fc1d6d8 (P2): the lease-rebase backlog row deduped on its id alone (`lease-rebase-<stream>`), so once
 * an earlier run's row was `done`, a later lease refusal of a REUSED stream name (a new head) was silently reported
 * `exists` and never re-dispatched. The id now keys on stream + head sha: only an exact duplicate is skipped.
 */
import { it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { mutateBacklog, readBacklog } from '../scripts/lib/coord-backlog.mts'
import {
  type LeaseRebaseSubject,
  fileLeaseRebase,
} from '../scripts/lib/kovo-dispatch-lease-rebase.mts'

const subject = (sha: string): LeaseRebaseSubject => ({
  stream: 'reused',
  branch: 'agents/reused',
  sha,
  lease: ['scripts/lib/a.mts'],
  violation: { outOfLease: ['scripts/lib/b.mts'], touched: null, reasons: [] },
})

it('a refused new head of a reused stream files a fresh row past the done one; the same head is an exact duplicate', t => {
  const state = mkdtempSync(join(tmpdir(), 'kovo-lease-rebase-reuse-'))
  t.after(() => rmSync(state, { recursive: true, force: true }))
  const env = { KOVO_STATE_DIR: state }
  const file = join(state, 'coord-backlog.jsonl')
  const first = fileLeaseRebase(subject('a'.repeat(40)), { env })
  assert.equal('action' in first && first.action, 'added')
  // The drainer re-dispatched and landed the first refusal: its row is done.
  mutateBacklog(file, items => ({
    items: items.map(i => ({ ...i, status: 'done' as const })),
    result: null,
  }))
  const again = fileLeaseRebase(subject('b'.repeat(40)), { env })
  assert.equal('action' in again && again.action, 'added', 'the reused stream refusal was dropped')
  assert.ok('item' in again && again.item.status === 'open')
  const dup = fileLeaseRebase(subject('b'.repeat(40)), { env })
  assert.equal('action' in dup && dup.action, 'exists')
  assert.deepEqual(
    readBacklog(file).map(i => [i.id, i.status]),
    [
      [`lease-rebase-reused-${'a'.repeat(12)}`, 'done'],
      [`lease-rebase-reused-${'b'.repeat(12)}`, 'open'],
    ],
  )
})
