/**
 * scripts/lib/merge-train-dispatch-owners.mts — the shared orphan-sweep / `--status` ownership predicate: a live
 * dispatcher owns a non-failed ticket it declares, but a failed ticket only while a live descendant still works it.
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  liveDispatchOwners,
  liveDispatchOwns,
  type ProcessRow,
} from '../scripts/lib/merge-train-dispatch-owners.mts'

const SELF = -1
const ticket = (stream: string, state = 'failed') => ({ stream, branch: `agents/${stream}`, state })

describe('merge-train dispatch owners', () => {
  test('a --dag dispatcher owns queued nodes it declares, failed ones only while working them', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-owners-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    writeFileSync(
      join(dir, 'w.json'),
      JSON.stringify({ jobs: [{ stream: 'a' }, { stream: 'b' }, { stream: 'c' }] }),
    )
    const table: ProcessRow[] = [
      { pid: 10, ppid: 1, argv: ['node', 'kovo-dispatch.mjs', '--dag', 'w.json'], cwd: dir },
      { pid: 11, ppid: 10, argv: ['bash', '-c', "exec node x worker-exec --stream 'a'"], cwd: dir },
      // A grandchild naming the branch (merge step) counts as live work too.
      { pid: 12, ppid: 11, argv: ['bash', 'scripts/merge-stream.sh', 'agents/c'], cwd: dir },
    ]
    const live = liveDispatchOwners(table, SELF)
    assert.equal(liveDispatchOwns(live, ticket('a')), true)
    assert.equal(liveDispatchOwns(live, ticket('b')), false, 'idle failed node is an orphan')
    assert.equal(
      liveDispatchOwns(live, ticket('b', 'queued')),
      true,
      'not failed yet: declared is owned',
    )
    assert.equal(liveDispatchOwns(live, ticket('c')), true, 'merge step names the branch')
    assert.equal(liveDispatchOwns(live, ticket('d', 'queued')), false, 'undeclared: never owned')
    assert.deepEqual(live.unreadable, [])
  })

  test('--target-branch repair works the branch under its own stream; self is never an owner', () => {
    const table: ProcessRow[] = [
      {
        pid: 20,
        ppid: 1,
        argv: ['node', 'kovo-dispatch.mjs', '--stream', 'fix', '--target-branch', 'agents/x'],
        cwd: '/',
      },
      {
        pid: 21,
        ppid: 20,
        argv: ['node', 'kovo-dispatch.mjs', 'worker-exec', '--stream=fix'],
        cwd: '/',
      },
    ]
    assert.equal(liveDispatchOwns(liveDispatchOwners(table, SELF), ticket('x')), true)
    assert.equal(liveDispatchOwns(liveDispatchOwners(table, 20), ticket('x')), false)
    assert.equal(liveDispatchOwns(liveDispatchOwners(table.slice(0, 1), SELF), ticket('x')), false)
  })

  test('an unreadable manifest owns only what it is working, and is reported', () => {
    const table: ProcessRow[] = [
      {
        pid: 30,
        ppid: 1,
        argv: ['node', 'kovo-dispatch.mjs', '--batch', 'gone.json'],
        cwd: '/nonexistent',
      },
      { pid: 31, ppid: 30, argv: ['ssh', 'n1', "node x worker-exec --stream 'busy'"], cwd: '/' },
    ]
    const live = liveDispatchOwners(table, SELF)
    assert.deepEqual(
      live.unreadable.map(u => u.pid),
      [30],
    )
    assert.equal(liveDispatchOwns(live, ticket('busy')), true)
    assert.equal(liveDispatchOwns(live, ticket('other')), false)
    assert.equal(liveDispatchOwns(live, ticket('other', 'queued')), true, 'non-failed: fail closed')
  })
})
