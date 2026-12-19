/**
 * Merge train reliability (TRAIN-RELIABILITY e):
 *   - an unowned GATE_FAILED / CONFLICT_DEFERRED ticket is repaired at once (no sweep-interval idle wait); the idle
 *     wait stays only while a live dispatcher declares the stream (it may still repair the ticket itself);
 *   - drainRollingTrain sweeps right after a cycle settles a ticket failed;
 *   - a re-slice (`<x>-r2`) retires its older queued / failed slices and re-points holds naming them, and a landed
 *     slice retires its queued siblings (scripts/lib/merge-train-reslice.mts).
 * Real-process case: the actual `merge-train-queue.mjs enqueue` CLI retires the older slice.
 */
import { after, describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { activeHold } from '../scripts/lib/merge-train-operator.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

type Rec = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LIB = join(REPO_ROOT, 'scripts', 'lib')
const QUEUE_CLI = join(LIB, 'merge-train-queue.mjs')
const q = (await import(pathToFileURL(QUEUE_CLI).href)) as Rec
const sweep = (await import(pathToFileURL(join(LIB, 'merge-train-orphan-sweep.mts')).href)) as Rec
const key = (await import(pathToFileURL(join(LIB, 'merge-train-stream-key.mts')).href)) as Rec

const MINUTE = 60_000
const sha = (i: number) => i.toString(16).padStart(40, 'c')
const roots: string[] = []
after(() => roots.forEach(d => rmSync(d, { recursive: true, force: true })))
const tmp = (prefix: string) => {
  const d = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  roots.push(d)
  return d
}
const freshQueue = () => join(tmp('kovo-mtq-reslice-'), 'merge-train-queue.json')
const ticket = (file: string, branch: string) =>
  q.readQueue(file).entries.find((e: Rec) => e.branch === branch) as Rec
const stateOf = (file: string, branch: string) => {
  const e = ticket(file, branch)
  return `${e.state}/${e.status}`
}

/** A dispatcher process row declaring `stream` with no live descendant working it. */
const declaringDispatcher = (stream: string) => ({
  pid: 9001,
  ppid: 1,
  argv: [process.execPath, '/repo/scripts/kovo-dispatch.mjs', '--stream', stream, '--auto-merge'],
  cwd: '/repo',
})

function freshOrphanSweep(table: Rec[], nowMs: number) {
  const state = tmp('kovo-orphan-instant-')
  const file = join(state, 'merge-train-queue.json')
  q.enqueueBranch({ branch: 'agents/fresh', sha: sha(1), lease: ['docs/**'] }, { file })
  q.markFailed('agents/fresh', sha(1), {
    file,
    status: 'GATE_FAILED',
    reason: 'red',
    mainSha: sha(99),
  })
  // A gate log naming one failing test file: the bounded-repair round shape.
  const logPath = join(state, 'gate.log')
  writeFileSync(logPath, 'FAIL tests/fresh-fixture.test.ts\n')
  q.withQueue(file, (qq: Rec) => (qq.entries[0].logPath = logPath))
  const launched: Rec[] = []
  const out = sweep.sweepOrphanRepairs({
    file,
    env: { KOVO_STATE_DIR: seedThisHostTrainRecord(state), KOVO_GATE_STATE_DIR: state },
    repo: state,
    intervalMs: MINUTE,
    now: () => nowMs,
    say: () => {},
    processTable: () => table,
    acquireClaim: () => ({ release() {} }),
    kernelDiff: () => [],
    spawnDispatch: (job: Rec) => (launched.push(job), 4242),
  })
  return { out, launched }
}

describe('orphan repair eligibility', () => {
  test('a fresh failure with no live owner is repaired at once', () => {
    const { out, launched } = freshOrphanSweep([], Date.now())
    assert.equal(launched.length, 1)
    assert.deepEqual(
      out.map((j: Rec) => j.branch),
      ['agents/fresh'],
    )
  })

  test('a live declaring dispatcher keeps the idle wait; once idle the ticket is repaired', () => {
    const table = [declaringDispatcher('fresh')]
    assert.equal(freshOrphanSweep(table, Date.now()).launched.length, 0)
    assert.equal(freshOrphanSweep(table, Date.now() + 2 * MINUTE).launched.length, 1)
  })

  test('an unrelated live dispatcher does not delay the repair', () => {
    assert.equal(freshOrphanSweep([declaringDispatcher('other')], Date.now()).launched.length, 1)
  })

  test('drainRollingTrain sweeps right after a cycle settles a ticket failed (once, not twice)', async () => {
    const state = tmp('kovo-drain-failed-sweep-')
    const events: string[] = []
    const cycles = [
      {
        dequeued: 1,
        queue: { settled: { landed: [], requeued: [], failed: ['agents/x'], stale: [] } },
      },
      {
        dequeued: 1,
        queue: { settled: { landed: ['agents/y'], requeued: [], failed: [], stale: [] } },
      },
      { dequeued: 0 },
    ]
    const r = await q.drainRollingTrain(
      { repo: state },
      {
        file: join(state, 'merge-train-queue.json'),
        lockPath: join(state, 'consumer.lock'),
        redLock: join(state, 'main-red.lock'),
        stopped: () => false,
        coalesce: async () => null,
        sweepOrphans: async (point: string) => void events.push(point),
        runCycle: async () => (events.push('cycle'), cycles.shift()),
      },
    )
    assert.equal(r.status, 'DRAINED')
    assert.deepEqual(events, [
      'cycle_start',
      'cycle',
      'after_failure',
      'cycle',
      'cycle_start',
      'cycle',
    ])
  })
})

describe('re-slice retirement', () => {
  test('a branch name alone never makes a slice: `<x>-r2` without resliceOf retires nothing (pmr-418f5805ba90)', () => {
    const file = freshQueue()
    q.enqueueBranch({ branch: 'agents/foo', sha: sha(1) }, { file })
    q.enqueueBranch({ branch: 'agents/foo-r2', sha: sha(2) }, { file })
    assert.equal(stateOf(file, 'agents/foo'), 'queued/null')
    assert.equal(ticket(file, 'agents/foo-r2').slice, null)
    q.enqueueBranch({ branch: 'agents/foo-r3', sha: sha(3), resliceOf: 'foo' }, { file })
    assert.deepEqual(ticket(file, 'agents/foo-r3').slice, { base: 'foo', n: 2 })
    assert.equal(stateOf(file, 'agents/foo'), 'superseded/DROPPED')
    assert.equal(
      stateOf(file, 'agents/foo-r2'),
      'queued/null',
      'an undeclared look-alike is not a sibling',
    )
    assert.throws(() =>
      q.enqueueBranch({ branch: 'agents/z', sha: sha(4), resliceOf: '-bad' }, { file }),
    )
    assert.equal(key.streamSliceOf, undefined, 'no name-suffix lineage helper remains')
  })

  test('r2 enqueue retires queued + failed older slices, re-points a hold, never touches in-flight', () => {
    const file = freshQueue()
    q.enqueueBranch({ branch: 'agents/inflight', sha: sha(5) }, { file })
    q.dequeueReadyBatch({ file, soloSlots: 4 })
    q.enqueueBranch({ branch: 'agents/foo', sha: sha(1) }, { file })
    q.enqueueBranch({ branch: 'agents/bar', sha: sha(2) }, { file })
    q.setHold('agents/bar', 'agents/foo', 'needs foo', file)
    q.setHold('agents/foo', 'agents/base', 'foo waits on base', file)
    q.enqueueBranch({ branch: 'agents/inflight-r2', resliceOf: 'inflight', sha: sha(6) }, { file })
    q.enqueueBranch({ branch: 'agents/foo-r2', resliceOf: 'foo', sha: sha(3) }, { file })

    const foo = ticket(file, 'agents/foo')
    assert.equal(stateOf(file, 'agents/foo'), 'superseded/DROPPED')
    assert.equal(foo.reason, 'superseded by agents/foo-r2')
    assert.equal(stateOf(file, 'agents/foo-r2'), 'queued/null')
    assert.equal(
      ticket(file, 'agents/inflight').state,
      'in_flight',
      'an in-flight slice is the consumer’s',
    )
    const holds = q.readQueue(file).holds as Rec[]
    assert.deepEqual(holds.map(h => `${h.branch}->${h.untilLanded}`).sort(), [
      'agents/bar->agents/foo-r2',
      'agents/foo-r2->agents/base',
    ])
    // A retired slice is never claimed and never reaches the orphan-repair sweep.
    const claimed = q.dequeueReadyBatch({ file, soloSlots: 8 }).map((e: Rec) => e.branch)
    assert.ok(!claimed.includes('agents/foo'))

    q.enqueueBranch({ branch: 'agents/baz', sha: sha(7) }, { file })
    q.markFailed('agents/baz', sha(7), {
      file,
      status: 'GATE_FAILED',
      reason: 'red',
      mainSha: sha(99),
    })
    q.enqueueBranch({ branch: 'agents/baz-r3', resliceOf: 'baz', sha: sha(8) }, { file })
    assert.equal(stateOf(file, 'agents/baz'), 'superseded/DROPPED')
    const cands = sweep.orphanCandidates(q.readQueue(file), {
      intervalMs: 1,
      nowMs: Date.now() + MINUTE,
    })
    assert.ok(!cands.some((e: Rec) => e.branch === 'agents/baz'))
  })

  test('re-enqueueing the original never retires a newer slice', () => {
    const file = freshQueue()
    q.enqueueBranch({ branch: 'agents/foo-r2', resliceOf: 'foo', sha: sha(1) }, { file })
    q.enqueueBranch({ branch: 'agents/foo', sha: sha(2) }, { file })
    assert.equal(stateOf(file, 'agents/foo-r2'), 'queued/null')
    assert.equal(stateOf(file, 'agents/foo'), 'queued/null')
  })

  test('landing r1 retires a queued r2 and releases a hold waiting on r2', () => {
    const file = freshQueue()
    q.enqueueBranch({ branch: 'agents/foo', sha: sha(1) }, { file })
    q.dequeueReadyBatch({ file, soloSlots: 4 })
    q.enqueueBranch({ branch: 'agents/foo-r2', resliceOf: 'foo', sha: sha(2) }, { file })
    q.enqueueBranch({ branch: 'agents/dep', sha: sha(3) }, { file })
    q.setHold('agents/dep', 'agents/foo-r2', 'needs the stream', file)
    assert.equal(activeHold(q.readQueue(file), 'agents/dep')?.untilLanded, 'agents/foo-r2')

    assert.equal(q.markLanded('agents/foo', sha(1), { file, landedSha: sha(9) }), true)
    assert.equal(stateOf(file, 'agents/foo'), 'landed/MERGED')
    assert.equal(stateOf(file, 'agents/foo-r2'), 'superseded/DROPPED')
    assert.equal(ticket(file, 'agents/foo-r2').reason, 'superseded by agents/foo')
    assert.equal(
      activeHold(q.readQueue(file), 'agents/dep'),
      null,
      'the hold now names the landed slice',
    )
  })

  test('an in-flight r1 that fails after r2 was enqueued retires instead of awaiting repair', () => {
    const file = freshQueue()
    q.enqueueBranch({ branch: 'agents/foo', sha: sha(1) }, { file })
    const claimed = q.dequeueReadyBatch({ file, soloSlots: 4 })
    q.enqueueBranch({ branch: 'agents/foo-r2', resliceOf: 'foo', sha: sha(2) }, { file })
    q.applyBatchResults(claimed, [{ branch: 'agents/foo', status: 'GATE_FAILED' }], {
      file,
      mainSha: sha(99),
    })
    assert.equal(stateOf(file, 'agents/foo'), 'superseded/DROPPED')
    assert.equal(ticket(file, 'agents/foo').reason, 'superseded by agents/foo-r2')
    assert.equal(stateOf(file, 'agents/foo-r2'), 'queued/null')
  })

  test('real process: `merge-train-queue.mjs enqueue` of an r2 retires the r1 ticket', () => {
    const state = tmp('kovo-mtq-reslice-cli-')
    const file = join(state, 'merge-train-queue.json')
    q.enqueueBranch({ branch: 'agents/cli', sha: sha(1) }, { file })
    const r = spawnSync(
      process.execPath,
      [
        QUEUE_CLI,
        'enqueue',
        '--branch',
        'agents/cli-r2',
        '--reslice-of',
        'cli',
        '--sha',
        sha(2),
        '--skip-check',
        '--repo',
        state,
      ],
      {
        encoding: 'utf8',
        env: { ...process.env, KOVO_STATE_DIR: seedThisHostTrainRecord(state), KOVO_POOL_OFF: '1' },
      },
    )
    assert.equal(r.status, 0, r.stderr)
    assert.equal(JSON.parse(r.stdout).state, 'queued')
    assert.match(r.stderr, /RESLICE_SUPERSEDED branch=agents\/cli by=agents\/cli-r2/)
    assert.equal(stateOf(file, 'agents/cli'), 'superseded/DROPPED')
  })
})
