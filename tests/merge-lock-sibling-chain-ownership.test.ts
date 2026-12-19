/**
 * QA shift-left f11287cc3: one dispatcher process runs many sibling job chains. While chain A holds the repo merge
 * lock (`withMergeLock`, owner pid = this process), chain B spawns `merge-stream.sh` as a DIRECT child
 * (runMergeStreamOffLoop). That child is a descendant of the owner pid but holds no lease: it must wait as a normal
 * contender, never re-enter A's critical section (two merges inside one lock).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import {
  gateSaw,
  LOCK_LIB,
  makeMergeLockRepo,
  mergeStatus,
  runChild,
} from './helpers/merge-stream-lock-fixture.ts'

type Lease = { lockDir: string; pid: number; nonce: string | null }
const { withMergeLock } = (await import(pathToFileURL(LOCK_LIB).href)) as {
  withMergeLock<T>(lockDir: string, fn: (lease: Lease) => Promise<T>): Promise<T>
}

test(
  'a sibling chain’s merge-stream.sh child never re-enters the lock its parent pid holds',
  { timeout: 5000 },
  async t => {
    const fx = makeMergeLockRepo(t)
    let release = () => {}
    const held = new Promise<void>(r => (release = r))
    let entered = (_owner: string) => {}
    const inside = new Promise<string>(r => (entered = r))
    const chainA = withMergeLock(fx.lockDir, async lease => {
      assert.equal(lease.pid, process.pid)
      entered(readFileSync(join(fx.lockDir, 'owner.json'), 'utf8'))
      await held
    })
    const ownerSeen = await Promise.race([
      inside,
      chainA.then(() => assert.fail('chain A never held the lock')),
    ])
    // Chain B: a sibling async chain of the SAME process, outside chain A's withMergeLock scope.
    const chainB = await runChild(t, fx, 'bash', fx.argv)
    assert.equal(chainB.code, 1, chainB.stderr)
    assert.equal(mergeStatus(chainB.stdout), 'LOCK_TIMEOUT')
    assert.match(chainB.stderr, new RegExp(`waiting for merge lock .*held by pid ${process.pid}`))
    assert.doesNotMatch(chainB.stderr, /merge lock: inherited|inherited from its holder/)
    assert.equal(
      gateSaw(fx),
      null,
      'the merged-tree gate never ran inside chain A’s critical section',
    )
    assert.equal(fx.mainSha(), fx.baseSha, 'base untouched')
    assert.equal(
      readFileSync(join(fx.lockDir, 'owner.json'), 'utf8'),
      ownerSeen,
      'chain A’s lock untouched',
    )
    release()
    await chainA
  },
)
