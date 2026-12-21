/**
 * Fourth QA cycle of the consumer-flock class: merge-stream.sh `acquire_queue_lock` took the merge-train consumer flock
 * with a blocking `flock -w` and never read `fast-lane-wait.json`, so a hand or train merge-stream run grabbed the lock
 * ahead of a waiting operator `--fast-lane`. It now acquires through the one helper
 * (scripts/lib/merge-train-consumer-flock.mts `hold`). Real process, the REAL merge-stream.sh on a throwaway repo:
 *   - a live fast-lane marker: the run yields (YIELD_FAST_LANE), never takes the flock, never gates or lands;
 *   - the marker clears while it waits: the same run then takes the flock and lands (a yield, not a failure);
 *   - clean twin (no marker): it lands; a flock held elsewhere still times out as LOCK_TIMEOUT, naming the holder.
 * Static: consumer-flock-via-helper rejects a raw shell `flock` on the consumer lock and accepts the helper route.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { createRepoContext, runInvariants } from '../scripts/check-repo-invariants.mts'
import {
  acquireConsumerFlockAsFastLane,
  consumerFlockPath,
} from '../scripts/lib/merge-train-consumer-flock.mts'
import { clearFastLaneWait, writeFastLaneWait } from '../scripts/lib/merge-train-fast-lane-wait.mts'
import { invariant } from '../scripts/static-invariants/consumer-flock-via-helper.mts'
import {
  gateSaw,
  makeMergeLockRepo,
  mergeStatus,
  runChild,
  type MergeLockRepo,
} from './helpers/merge-stream-lock-fixture.ts'

function stream(t: TestContext, waitSec: number) {
  const fx = makeMergeLockRepo(t)
  const state = dirname(fx.lockDir)
  t.after(() => clearFastLaneWait(state))
  const run = () => runChild(t, fx, 'bash', fx.argv, { KOVO_MERGE_LOCK_WAIT_SEC: String(waitSec) })
  return { fx, state, lockPath: consumerFlockPath(state), run }
}

const reason = (stdout: string): string =>
  (JSON.parse(stdout.trim().split('\n').pop() ?? '{}') as { reason?: string }).reason ?? ''

/** A file's text, or '' when it is gone (the run removes its ready file once it holds the flock). */
function readIfPresent(file: string): string {
  try {
    return readFileSync(file, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return ''
    throw err
  }
}

const landed = (fx: MergeLockRepo): boolean => fx.mainSha() !== fx.baseSha

// Each process case owns its repo, state dir, merge-lock dir and (the yield case) TMPDIR: they run concurrently, so the
// two 1 s lock-wait cases overlap the two landings instead of queueing behind them.
describe('merge-stream consumer flock (real process)', { concurrency: true }, () => {
  test('a live fast-lane marker makes merge-stream yield the consumer flock: no gate, no landing', async t => {
    const s = stream(t, 1)
    writeFastLaneWait(s.state, { since: 'now', branches: ['agents/fast'], holderPid: null })
    const r = await s.run()
    const ctx = `exit=${r.code}\nstdout=${r.stdout}\nstderr=${r.stderr}`
    assert.equal(mergeStatus(r.stdout), 'LOCK_TIMEOUT', ctx)
    assert.match(
      reason(r.stdout),
      new RegExp(`YIELD_FAST_LANE pid=${process.pid} branches=agents/fast`),
      ctx,
    )
    assert.match(`${r.stdout}${r.stderr}`, /left to the waiting fast lane/, ctx)
    assert.equal(gateSaw(s.fx), null, 'the gate never ran')
    assert.equal(landed(s.fx), false, 'main untouched')
    assert.equal(existsSync(`${s.lockPath}.owner`), false, 'the consumer flock was never taken')
    const fast = acquireConsumerFlockAsFastLane(s.lockPath)
    assert.ok(fast, 'the waiting fast lane takes the flock next')
    fast.release()
  })

  test('a fast lane that stops waiting hands the flock to the yielding merge-stream run, which lands', async t => {
    const fx = makeMergeLockRepo(t)
    const state = dirname(fx.lockDir)
    t.after(() => clearFastLaneWait(state))
    // A private TMPDIR: the run's consumer-flock `hold` ready file (`kovo-queue-lock.*`) is observable here, so the
    // marker clears only once the run has actually yielded (its startup before the acquire takes seconds on a busy host).
    const tmp = mkdtempSync(join(tmpdir(), 'merge-stream-yield-tmp-'))
    t.after(() => rmSync(tmp, { recursive: true, force: true }))
    writeFastLaneWait(state, { since: 'now', branches: ['agents/fast'], holderPid: null })
    const run = runChild(t, fx, 'bash', fx.argv, { KOVO_MERGE_LOCK_WAIT_SEC: '60', TMPDIR: tmp })
    let settled = false
    void run.then(() => (settled = true))
    const yielded = () =>
      readdirSync(tmp).some(
        f =>
          f.startsWith('kovo-queue-lock.') &&
          readIfPresent(join(tmp, f)).startsWith('YIELD_FAST_LANE'),
      )
    while (!yielded() && !settled) await sleep(50)
    assert.equal(gateSaw(fx), null, 'no gate while the fast lane waits')
    clearFastLaneWait(state)
    const r = await run
    const ctx = `exit=${r.code}\nstdout=${r.stdout}\nstderr=${r.stderr}`
    assert.match(`${r.stdout}${r.stderr}`, /YIELD_FAST_LANE/, ctx)
    assert.equal(mergeStatus(r.stdout), 'PASS', ctx)
    assert.equal(r.code, 0, ctx)
    assert.equal(landed(fx), true, ctx)
  })

  test('clean twin: no fast lane waits, merge-stream takes the consumer flock and lands', async t => {
    const s = stream(t, 5)
    const r = await s.run()
    const ctx = `exit=${r.code}\nstdout=${r.stdout}\nstderr=${r.stderr}`
    assert.equal(mergeStatus(r.stdout), 'PASS', ctx)
    assert.equal(r.code, 0, ctx)
    assert.notEqual(gateSaw(s.fx), null, ctx)
    assert.equal(landed(s.fx), true, ctx)
    // The run's holder lets go of the flock once the run exits (it never outlives its merge-stream pid).
    let next = acquireConsumerFlockAsFastLane(s.lockPath)
    while (!next) {
      await sleep(100)
      next = acquireConsumerFlockAsFastLane(s.lockPath)
    }
    next.release()
  })

  test('a consumer flock held elsewhere still times out, naming the holder (no fast lane involved)', async t => {
    const s = stream(t, 1)
    const held = acquireConsumerFlockAsFastLane(s.lockPath)
    assert.ok(held)
    t.after(() => held.release())
    const r = await s.run()
    const ctx = `exit=${r.code}\nstdout=${r.stdout}\nstderr=${r.stderr}`
    assert.equal(mergeStatus(r.stdout), 'LOCK_TIMEOUT', ctx)
    assert.match(reason(r.stdout), new RegExp(`waiting ${process.pid}\\b`), ctx)
    assert.equal(gateSaw(s.fx), null, ctx)
  })
})

function tree(t: TestContext, files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'consumer-flock-shell-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

test('consumer-flock-via-helper rejects a raw shell flock on the consumer lock, accepts the helper route', t => {
  const { violating, clean } = invariant.fixtures
  const bad = runInvariants([invariant], createRepoContext(tree(t, violating))).rules[0]!.violations
  const shell = bad.filter(
    v => v.startsWith('scripts/merge-stream.sh') || v.startsWith('scripts/lib/hand-land.sh'),
  )
  assert.equal(shell.filter(v => v.includes('bash -c')).length, 1, bad.join('\n'))
  assert.equal(shell.filter(v => v.includes('flock -w 5 "$qfd"')).length, 1, bad.join('\n'))
  assert.equal(
    shell.filter(v => v.startsWith('scripts/lib/hand-land.sh')).length,
    1,
    bad.join('\n'),
  )
  assert.equal(shell.length, 3, bad.join('\n'))
  const good = runInvariants([invariant], createRepoContext(tree(t, clean))).rules[0]!.violations
  assert.deepEqual(good, [])
})
