/**
 * systemic-883fe5cd5a P2-1: the post-merge sweep's red-lock stamp fails closed on a base-heads read fault. The swept
 * head S was tested and confirmed red, so a git fault re-reading the heads stamps `main-red.lock` for S and logs the
 * fault (a read error never decides "not red"). Control (4776b96ca2): a successful read showing main moved past S
 * records `not_locked` and writes no lock.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { stampSweptRedLock } from '../scripts/lib/post-merge-full-sweep-red-lock.mts'

const S = 'a'.repeat(40)
const NEWER = 'b'.repeat(40)

function rig(t: TestContext, heads: () => readonly string[]) {
  const dir = mkdtempSync(join(tmpdir(), 'sweep-lock-read-fault-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const lockFile = join(dir, 'main-red.lock')
  const lines: string[] = []
  const lock = stampSweptRedLock({
    lockFile,
    base: 'main',
    sha: S,
    tests: ['tests/red.test.ts'],
    checks: [],
    heads,
    say: l => lines.push(l),
  })
  return { lock, lockFile, lines }
}

test('a base-heads read fault with a confirmed-red S stamps the lock for S and logs the fault', t => {
  const { lock, lockFile, lines } = rig(t, () => {
    throw new Error('fatal: unable to read refs')
  })
  assert.deepEqual(lock, { kind: 'locked', file: lockFile })
  assert.ok(existsSync(lockFile), 'the lock is written')
  assert.match(readFileSync(lockFile, 'utf8'), new RegExp(`^sha=${S}$`, 'm'))
  assert.equal(lines.length, 1)
  assert.match(lines[0]!, /POST_MERGE_FULL_SWEEP_RED_LOCK_ON_READ_FAULT/)
  assert.match(lines[0]!, /base_heads_unreadable: fatal: unable to read refs/)
})

test('a successful read showing main moved past S keeps 4776b96ca2: not_locked, no lock file', t => {
  const { lock, lockFile, lines } = rig(t, () => [NEWER])
  assert.deepEqual(lock, { kind: 'not_locked', reason: 'base_moved', heads: [NEWER] })
  assert.equal(existsSync(lockFile), false)
  assert.match(lines.join('\n'), /POST_MERGE_FULL_SWEEP_RED_NOT_LOCKED .*reason=base_moved/)
})

test('a successful read with S still a base head locks S', t => {
  const { lock, lockFile } = rig(t, () => [S])
  assert.deepEqual(lock, { kind: 'locked', file: lockFile })
  assert.ok(existsSync(lockFile))
})
