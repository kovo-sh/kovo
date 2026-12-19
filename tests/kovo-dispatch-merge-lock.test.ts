/**
 * Merge-lock discipline for kovo-dispatch --auto-repair (hermetic, zero LLM / network / git):
 * `.git/kovo-dispatch-merge.lock` is held ONLY for the mechanical merge gate, released before an
 * AUTO_REPAIR worker spawns (a concurrent acquisition — another process's mkdir — succeeds during the
 * repair), and held again when the repaired branch re-runs merge-batch.mjs.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Mod = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Mod
const dag = await load('scripts/lib/kovo-dispatch-dag.mjs')
const lockMod = await load('scripts/lib/kovo-dispatch-merge-lock.mjs')
const results = await load('scripts/lib/kovo-dispatch-results.mjs')

const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))
const tmp = () => {
  const d = realpathSync(mkdtempSync(join(REPO_ROOT, '.kovo-merge-lock-test-')))
  roots.push(d)
  return d
}

/** Owner pid of the lock dir, or null when the lock is not held. */
const ownerPid = (lock: string): number | null =>
  existsSync(lock) ? JSON.parse(readFileSync(join(lock, 'owner.json'), 'utf8')).pid : null

/** A concurrent acquisition from ANOTHER process (mkdir is the lock primitive; merge-stream.sh uses it too). */
const otherProcessAcquires = (lock: string) => {
  const r = spawnSync('mkdir', [lock])
  if (r.status === 0) rmSync(lock, { recursive: true, force: true })
  return r.status === 0
}

const OPUS_LINE = 'merge-batch: BLOCKED_OPUS_REVIEW agents/s — opus seam review blocked'
const FINDING = {
  severity: 'P0',
  rule: 'R1',
  file: 'scripts/x.mjs',
  line: 1,
  title: 'hollow',
  proof: 'p',
}

function harness() {
  const dir = tmp()
  const lock = join(dir, 'kovo-dispatch-merge.lock')
  const plan = {
    repoRoot: dir,
    baseSha: 'a'.repeat(40),
    mergeLock: lock,
    timeoutSec: null,
    pool: 'local',
    jobs: [{ stream: 's', local: { worktree: join(dir, 'wt') } }],
  }
  const events: string[] = []
  const say: string[] = []
  const tips = ['b'.repeat(40), 'c'.repeat(40)]
  const row = {
    stream: 's',
    branch: 'agents/s',
    model: 'claude-opus-5-5',
    mode: 'implement',
    exit: 1,
    detail: 'merge-failed',
    opusFindings: [FINDING],
    merge: { exit: 1, line: OPUS_LINE, summary: OPUS_LINE, opusFindings: [FINDING] },
  }
  const run = () =>
    dag.repairMergeFailedRow(row, {
      plan,
      attempts: 1,
      env: { KOVO_TMPDIR: join(dir, 'kt'), KOVO_GATE_STATE_DIR: join(dir, 'gate') },
      say: (l: string) => say.push(l),
      git: () => ({ code: 0, stdout: tips.shift() ?? 'f'.repeat(40) }),
      rebaseStream: () => ({ ok: true, conflict: false, note: 'rebased onto main' }),
      mergeDeps: {
        exists: () => true,
        lockDeps: { pollMs: 5 },
        spawn: (_cmd: string, args: string[]) => {
          assert.ok(args.some(a => a.endsWith('merge-batch.mjs')))
          events.push(`merge-gate:owner=${ownerPid(lock)}`)
          assert.equal(otherProcessAcquires(lock), false, 'merge gate runs under the lock')
          const summary = {
            results: [{ branch: 'agents/s', status: 'MERGED', sha: 'c'.repeat(40) }],
          }
          return { status: 0, stdout: JSON.stringify(summary), stderr: '' }
        },
      },
      dispatchRepair: async () => {
        events.push(`repair-worker:owner=${ownerPid(lock)}`)
        assert.equal(otherProcessAcquires(lock), true, 'lock is free while the repair worker runs')
        await new Promise(r => setTimeout(r, 10)) // the worker spans event-loop turns
        assert.equal(ownerPid(lock), null)
        return { rows: [{ stream: 's', exit: 0, detail: null, merge: null }] }
      },
    })
  return { lock, run, events, say }
}

describe('kovo-dispatch merge lock vs AUTO_REPAIR', () => {
  it('a batch holding the merge lock releases it for the repair worker and re-acquires it for the merge gate', async () => {
    const h = harness()
    const out = await results.withMergeLock(
      h.lock,
      async () => {
        assert.equal(ownerPid(h.lock), process.pid)
        const repaired = await h.run()
        assert.equal(ownerPid(h.lock), process.pid, 'holder gets its lock back after the repair')
        return repaired
      },
      { pollMs: 5 },
    )
    assert.equal(out.exit, 0)
    assert.equal(out.repaired, 1)
    assert.deepEqual(h.events, ['repair-worker:owner=null', `merge-gate:owner=${process.pid}`])
    assert.ok(h.say.some(l => l.startsWith('[kovo-dispatch] MERGE_LOCK_RELEASED_FOR_REPAIR')))
    assert.ok(h.say.some(l => l.startsWith('[kovo-dispatch] MERGE_LOCK_REACQUIRED')))
    assert.equal(existsSync(h.lock), false, 'released after the outer holder finishes')
  })

  it('without an outer holder, the lock is taken only around the merge gate', async () => {
    const h = harness()
    const out = await h.run()
    assert.equal(out.exit, 0)
    assert.deepEqual(h.events, ['repair-worker:owner=null', `merge-gate:owner=${process.pid}`])
    assert.ok(!h.say.some(l => l.includes('MERGE_LOCK_RELEASED_FOR_REPAIR')), 'nothing to release')
    assert.equal(existsSync(h.lock), false)
  })

  it('re-acquire waits for a holder that grabbed the lock during the repair window', async () => {
    const lock = join(tmp(), 'kovo-dispatch-merge.lock')
    const order: string[] = []
    let other: Promise<unknown> = Promise.resolve()
    await lockMod.withMergeLock(
      lock,
      async () => {
        await lockMod.withMergeLockReleased(
          lock,
          async () => {
            // A concurrent chain in the same process (another row's remerge) takes the lock now.
            other = lockMod.withMergeLock(
              lock,
              async () => {
                order.push('other:start')
                await new Promise(r => setTimeout(r, 30))
                order.push('other:end')
              },
              { pollMs: 5 },
            )
            await new Promise(r => setTimeout(r, 5))
          },
          { pollMs: 5 },
        )
        order.push('holder:reacquired')
        assert.equal(ownerPid(lock), process.pid)
      },
      { pollMs: 5 },
    )
    await other
    assert.deepEqual(order, ['other:start', 'other:end', 'holder:reacquired'])
    assert.equal(existsSync(lock), false)
  })

  it('is re-entrant within one async chain but still serializes concurrent chains', async () => {
    const lock = join(tmp(), 'kovo-dispatch-merge.lock')
    const nested = await lockMod.withMergeLock(
      lock,
      () => lockMod.withMergeLock(lock, () => 'inner'),
      {
        pollMs: 5,
        timeoutMs: 50,
      },
    )
    assert.equal(nested, 'inner')
    assert.equal(existsSync(lock), false)
    const order: string[] = []
    const holder = (id: string) =>
      lockMod.withMergeLock(
        lock,
        async () => {
          order.push(`${id}:in`)
          await new Promise(r => setTimeout(r, 15))
          order.push(`${id}:out`)
        },
        { pollMs: 5 },
      )
    await Promise.all([holder('a'), holder('b')])
    assert.deepEqual(order, ['a:in', 'a:out', 'b:in', 'b:out'])
  })

  it('a failed re-acquire never lets the holder remove a lock another process now owns', async () => {
    const lock = join(tmp(), 'kovo-dispatch-merge.lock')
    await assert.rejects(
      lockMod.withMergeLock(
        lock,
        () =>
          lockMod.withMergeLockReleased(
            lock,
            async () => assert.equal(spawnSync('mkdir', [lock]).status, 0), // foreign live owner, no owner.json
            { pollMs: 5, timeoutMs: 20 },
          ),
        { pollMs: 5 },
      ),
      /still held after/,
    )
    assert.equal(existsSync(lock), true, 'foreign lock left in place')
  })

  it('release preserves an owner whose PID no longer matches', async () => {
    const lock = join(tmp(), 'kovo-dispatch-merge.lock')
    const ownerFile = join(lock, 'owner.json')
    const replacement = await lockMod.withMergeLock(lock, () => {
      const owner = JSON.parse(readFileSync(ownerFile, 'utf8'))
      assert.ok(owner.nonce)
      const next = { ...owner, pid: process.pid + 1 }
      writeFileSync(ownerFile, JSON.stringify(next))
      return next
    })
    assert.deepEqual(JSON.parse(readFileSync(ownerFile, 'utf8')), replacement)
  })
})
