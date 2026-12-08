/**
 * Per-repo operation lock: a queued waiter that aborts must not unlink the lock chain while an earlier
 * holder is still inside `fn()`, and the busy flag must stay set until every holder finishes.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  isRepoOperationLocked,
  withRepoOperationLock,
} from '../src/server/remediation/github-repo-sync-helpers.ts'

const ROOT = '/tmp/kovo-repo-lock-abort-root'
const SLUG = 'acme/lock-abort'

function deferred(): { promise: Promise<void>; resolve: () => void } {
  let resolve!: () => void
  const promise = new Promise<void>(r => {
    resolve = r
  })
  return { promise, resolve }
}

const tick = () => new Promise<void>(r => setImmediate(r))

test('repo lock keeps mutual exclusion when a queued waiter aborts while the holder is inside fn', async () => {
  const timeline: string[] = []
  const holderGate = deferred()
  const holderEntered = deferred()
  const holder = withRepoOperationLock(ROOT, SLUG, async () => {
    timeline.push('A:start')
    holderEntered.resolve()
    await holderGate.promise
    assert.equal(isRepoOperationLocked(ROOT, SLUG), true)
    timeline.push('A:end')
    return 'A'
  })
  await holderEntered.promise
  assert.equal(isRepoOperationLocked(ROOT, SLUG), true)

  const ac = new AbortController()
  const waiter = withRepoOperationLock(
    ROOT,
    SLUG,
    async () => {
      timeline.push('B:ran')
      return 'B'
    },
    { signal: ac.signal },
  )
  ac.abort(new Error('waiter cancelled'))
  await assert.rejects(() => waiter, /waiter cancelled/)
  await tick()
  assert.equal(isRepoOperationLocked(ROOT, SLUG), true, 'busy flag must survive the aborted waiter')

  const late = withRepoOperationLock(ROOT, SLUG, async () => {
    timeline.push('C:start')
    assert.equal(isRepoOperationLocked(ROOT, SLUG), true)
    return 'C'
  })
  await tick()
  await tick()
  assert.deepEqual(timeline, ['A:start'], 'caller C must wait for holder A')
  assert.equal(isRepoOperationLocked(ROOT, SLUG), true)

  holderGate.resolve()
  assert.deepEqual(await Promise.all([holder, late]), ['A', 'C'])
  assert.deepEqual(timeline, ['A:start', 'A:end', 'C:start'])
  await tick()
  assert.equal(isRepoOperationLocked(ROOT, SLUG), false)

  // The chain fully drains: a fresh caller enters immediately with no stale predecessor.
  assert.equal(await withRepoOperationLock(ROOT, SLUG, () => 'D'), 'D')
})
