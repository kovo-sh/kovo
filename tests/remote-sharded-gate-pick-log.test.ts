/**
 * remote-sharded-gate `appendPickLog` (runOnPoolTip): a pick-log write that throws releases the pick's lease before
 * the error propagates (never a leaked merge-gate lease held until TTL); a good write keeps the lease held.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { appendPickLog } from '../scripts/lib/remote-sharded-gate.mts'

function dir(t: TestContext) {
  const d = mkdtempSync(join(tmpdir(), 'kovo-pick-log-'))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

test('a failed pick-log write releases the lease, then rethrows', t => {
  const released: string[] = []
  const d = dir(t)
  assert.throws(
    () => appendPickLog(d, 'stderr', 'lease-1', id => released.push(id)),
    (err: NodeJS.ErrnoException) => err.code === 'EISDIR',
  )
  assert.deepEqual(released, ['lease-1'])
  assert.throws(() => appendPickLog(d, 'stderr', null, id => released.push(id)), /EISDIR/)
  assert.deepEqual(released, ['lease-1'], 'no lease, nothing to release')
})

test('a good write appends and keeps the lease held', t => {
  const released: string[] = []
  const log = join(dir(t), 'gate.log')
  appendPickLog(log, 'pick stderr\n', 'lease-2', id => released.push(id))
  assert.deepEqual(released, [])
  assert.equal(readFileSync(log, 'utf8'), 'pick stderr\n')
})
