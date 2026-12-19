/**
 * Post-job placement wakes on a pool lease release (scripts/lib/post-job-release-wake.mts), never a fixed sleep:
 *  - fake clock: a saturated pool whose lease is released 1 s into the wait is placed after ONE wake, with no
 *    POST_JOB_WAIT_PROBE_MS sleep, and `place_wait`'s `waited_ms` still measures the full wait;
 *  - real process: the watcher child wakes on a `release` journaled by another process after the mark, and a
 *    release already journaled before the wait began (during the probe) wakes it at once.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { appendFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  POST_JOB_KIND,
  POST_JOB_WAIT_PROBE_MS,
  type SpawnFn,
  type WaitClock,
  wallClock,
  withPostJobPlacement,
} from '../scripts/lib/post-job-placement.mts'

const REPO_ROOT = join(import.meta.dirname, '..')
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
const scratch = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-release-wake-'))
  dirs.push(d)
  return d
}
const RELEASE = `${JSON.stringify({ v: 1, ts: 1, type: 'release', node: 'kovo-worker-1' })}\n`
const PROBE = `${JSON.stringify({ v: 1, ts: 1, type: 'probe', node: 'kovo-worker-1' })}\n`

describe('post-job placement wakes on lease release', () => {
  it('places within one wake when a lease is released 1 s into a saturated wait', () => {
    const state = join(scratch(), 'state')
    mkdirSync(state, { recursive: true })
    const pool = { nodes: [{ name: 'local', disabled: true }, 'kovo-worker-1'] }
    writeFileSync(join(state, 'compute-pool.json'), JSON.stringify(pool))
    const env = { HOME: process.env.HOME, PATH: process.env.PATH, KOVO_STATE_DIR: state }
    let t = 0
    let picks = 0
    const sleeps: number[] = []
    const wakes: number[] = []
    const clock: WaitClock = {
      now: () => t,
      sleep: ms => void (sleeps.push(ms), (t += ms)),
      mark: () => ({ path: null, offset: picks }),
      wake: (since, ms) => {
        assert.equal(
          since.offset,
          picks - 1,
          'the wake cursor is the one taken before the last probe',
        )
        wakes.push(ms)
        t += 1_000
        return 'release'
      },
    }
    const spawnSync: SpawnFn = (_cmd, args) => {
      const sub = args[1]
      if (sub === 'release') return { status: 0, stdout: '{}\n', stderr: '' } as never
      assert.equal(sub, 'pick')
      picks++
      const d =
        picks === 1
          ? { action: 'wait', reason: 'pool_saturated' }
          : { action: 'place', node: 'kovo-worker-1', host: 'kovo-worker-1', leaseId: 'L1' }
      return { status: 0, stdout: `${JSON.stringify(d)}\n`, stderr: '' } as never
    }
    const lines: string[] = []
    const job = { stream: 's', branch: 'agents/s', localWorktree: REPO_ROOT }
    const deps = { repoRoot: REPO_ROOT, env, say: (l: string) => lines.push(l), spawnSync, clock }
    const where = withPostJobPlacement(job, POST_JOB_KIND.preEnqueue, deps, p => p.where)
    assert.equal(where, 'remote')
    assert.equal(picks, 2)
    assert.deepEqual(
      wakes,
      [POST_JOB_WAIT_PROBE_MS],
      'one wake, bounded only by the safety re-probe',
    )
    assert.deepEqual(sleeps, [], 'never a fixed sleep')
    assert.ok(
      lines.some(l => l.includes('PLACE_WAKE job=s reason=release slept_ms=1000')),
      lines.join('\n'),
    )
    assert.ok(
      lines.some(l => /POST_JOB_PLACEMENT .*host=kovo-worker-1 .*waited_ms=1000/.test(l)),
      lines.join('\n'),
    )
  })

  it('the real watcher wakes on a release another process journals after the mark', () => {
    const path = join(scratch(), 'pool-events.jsonl')
    writeFileSync(path, PROBE)
    const env = { KOVO_POOL_EVENTS_PATH: path }
    const mark = wallClock.mark(env)
    assert.deepEqual(mark, { path, offset: PROBE.length })
    // A backgrounded job of a shell that exits at once: another process journals the release 1 s later.
    const writer = '(sleep 1; printf %s "$1" >> "$2") </dev/null >/dev/null 2>&1 &'
    spawnSync('sh', ['-c', writer, 'sh', `${PROBE}${RELEASE}`, path], { stdio: 'ignore' })
    assert.equal(wallClock.wake(mark, POST_JOB_WAIT_PROBE_MS), 'release')
  })

  it('a release journaled before the wait began (during the probe) wakes it at once', () => {
    const path = join(scratch(), 'pool-events.jsonl')
    writeFileSync(path, PROBE)
    const mark = wallClock.mark({ KOVO_POOL_EVENTS_PATH: path })
    appendFileSync(path, RELEASE)
    assert.equal(wallClock.wake(mark, POST_JOB_WAIT_PROBE_MS), 'release')
  })

  it('a release from before the mark never wakes it: the safety re-probe fires as `timeout`', () => {
    const path = join(scratch(), 'pool-events.jsonl')
    writeFileSync(path, RELEASE)
    const mark = wallClock.mark({ KOVO_POOL_EVENTS_PATH: path })
    assert.equal(wallClock.wake(mark, 300), 'timeout')
  })

  it('an exhausted bound (ms <= 0) returns at once instead of blocking unbounded on the watcher', () => {
    const path = join(scratch(), 'pool-events.jsonl')
    writeFileSync(path, PROBE)
    const mark = wallClock.mark({ KOVO_POOL_EVENTS_PATH: path })
    // Pre-fix each call spawned a watcher with no timer: it never returned `timeout` (only a later release ended it).
    for (const ms of [0, -1, -250]) assert.equal(wallClock.wake(mark, ms), 'timeout', `ms=${ms}`)
    // Structurally: no watcher child is spawned (one on an absent directory would fail as `watch_failed`).
    const absent = { path: join(scratch(), 'missing', 'pool-events.jsonl'), offset: 0 }
    assert.equal(wallClock.wake(absent, 0), 'timeout', 'answered in-process, no watcher spawned')
    appendFileSync(path, RELEASE)
    assert.equal(
      wallClock.wake(mark, 0),
      'release',
      'a release already journaled past the mark still wins',
    )
  })
})
