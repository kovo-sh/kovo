/**
 * A branch's place in the landing line counts from when its pre-enqueue check was asked for, not from when the check
 * ended (2027-01-01: 18 checks waited 10 minutes for a machine, and their branches joined behind later ones). The real
 * queue (temp file, injected clock), then the real `enqueue` command and the real dispatcher with its job-done check.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createDagMergeTrain } from '../scripts/lib/merge-train-dag-train.mts'
import { queueAgeStart } from '../scripts/lib/merge-train-first-enqueue.mts'
import { queueClockMs, ticketLane } from '../scripts/lib/merge-train-priority.mts'
import {
  enqueueBranch,
  queuePath,
  readQueue,
  type TrainEntry,
  withQueue,
} from '../scripts/lib/merge-train-queue-store.mts'
import { markFailed, markLanded } from '../scripts/lib/merge-train-settlement.mts'
import {
  deferredResult,
  preEnqueueAskedAt,
  recordPreEnqueueVerdict,
  skippedResult,
} from '../scripts/lib/pre-enqueue-deferral.mts'
import { fixture, run, writes } from './helpers/dag-early-start-fixture.ts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const CLI = fileURLToPath(new URL('../scripts/lib/merge-train-queue.mjs', import.meta.url))
const { dequeueReadyBatch } = (await import(CLI)) as {
  dequeueReadyBatch(o: object): TrainEntry[]
}

const MIN = 60_000
const T0 = Date.parse('2027-01-01T07:00:00.000Z')
const stamp = (min: number) => new Date(T0 + min * MIN).toISOString()
const sha = (i: number) => String(i).repeat(40)
const MAIN = 'b'.repeat(40)
const MOVED_MAIN = 'd'.repeat(40)
const [X, Y] = ['agents/x', 'agents/y']

function queue(t: TestContext) {
  const dir = seedThisHostTrainRecord(mkdtempSync(join(tmpdir(), 'kovo-asked-age-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'merge-train-queue.json')
  const env = {
    ...process.env,
    KOVO_STATE_DIR: dir,
    KOVO_GATE_STATE_DIR: dir,
    KOVO_PRIORITY_AGE_BOOST_SEC: '0',
  }
  const ticket = (branch = X) => readQueue(file).entries.find(e => e.branch === branch)!
  return {
    ticket,
    entries: () => readQueue(file).entries,
    age: (branch = X) => queueAgeStart(ticket(branch)),
    /** `branch` joins the line at `min`; its check was asked for at `asked` (null: it ran none). */
    enqueue: (branch: string, i: number, min: number, asked: string | null, extra: object = {}) =>
      enqueueBranch(
        { branch, sha: sha(i), nonKernel: true, checkAskedAt: asked, ...extra },
        { file, env, now: () => stamp(min) },
      ).enqueued,
    /** The head's verdict, settled at `min`. */
    fail: (i: number, min: number, status = 'GATE_FAILED') => {
      assert.ok(markFailed(X, sha(i), { file, status, reason: 'r', mainSha: MAIN }))
      withQueue(file, q => void (q.entries.find(e => e.branch === X)!.updatedAt = stamp(min)))
    },
    claimFirst: () => {
      const holdFacts = { nowMs: T0, tipOnMain: () => false, liveDispatcher: () => false }
      return dequeueReadyBatch({ file, env, max: 1, soloSlots: 4, holdFacts })[0]?.branch
    },
  }
}

test('the branch that asked first and waited longer is claimed first', t => {
  const f = queue(t)
  f.enqueue(Y, 2, 5, stamp(3))
  f.enqueue(X, 1, 11, stamp(0))
  const { enqueuedAt, firstEnqueuedAt, checkAskedAt } = f.ticket()
  assert.deepEqual(
    [enqueuedAt, firstEnqueuedAt, checkAskedAt],
    [stamp(11), stamp(11), stamp(0)],
    'the landing time numbers still count from the enqueue',
  )
  assert.equal(f.claimFirst(), X)
})

test('the age boost counts from the same time', t => {
  const f = queue(t)
  f.enqueue(X, 1, 11, stamp(0))
  f.enqueue(Y, 2, 20, null)
  const aging = { boostMs: 20 * MIN, nowMs: queueClockMs(f.entries()) }
  assert.equal(ticketLane(f.ticket(X), aging), 'high')
  assert.equal(ticketLane(f.ticket(Y), aging), 'normal')
})

test('after its own gate failure a branch counts from the check of its new head', t => {
  const f = queue(t)
  f.enqueue(X, 1, 11, stamp(0))
  f.fail(1, 20)
  f.enqueue(Y, 2, 28, null)
  f.enqueue(X, 3, 34, stamp(25))
  assert.deepEqual(
    f.ticket().requeues?.map(r => [r.cause.kind, r.at, r.checkAskedAt]),
    [['gate_failure', stamp(34), stamp(25)]],
  )
  assert.equal(f.age(), stamp(25), 'neither the first ask (0) nor the re-queue (34)')
  assert.equal(f.claimFirst(), X)
})

test('a new head asked for before the old one failed counts from that failure', t => {
  const f = queue(t)
  f.enqueue(X, 1, 11, stamp(0))
  f.fail(1, 20)
  f.enqueue(X, 3, 34, stamp(15))
  assert.equal(f.age(), stamp(20))
  // A third head replaces the queued one: its check, also from before that failure, gains nothing.
  f.enqueue(X, 4, 40, stamp(16))
  assert.equal(f.ticket().requeues?.at(-1)?.cause.kind, 'new_head')
  assert.equal(f.age(), stamp(20))
})

test('a failed head re-queued without a new check counts from the re-queue', t => {
  const f = queue(t)
  f.enqueue(X, 1, 11, stamp(0), { mainSha: MAIN })
  assert.equal(f.age(), stamp(0))
  f.fail(1, 20)
  assert.equal(f.enqueue(X, 1, 34, stamp(0), { mainSha: MOVED_MAIN }), true)
  assert.equal(f.age(), stamp(34), 'its one check belongs to the failed attempt')
})

test('a conflict repair keeps the first ask', t => {
  const f = queue(t)
  f.enqueue(X, 1, 11, stamp(0))
  f.fail(1, 20, 'CONFLICT')
  f.enqueue(X, 3, 34, stamp(25))
  assert.equal(f.age(), stamp(0))
})

test('the same head enqueued again while queued keeps its earliest request', t => {
  const f = queue(t)
  f.enqueue(X, 1, 5, stamp(3))
  for (const [asked, age] of [
    [stamp(4), stamp(3)],
    [null, stamp(3)],
    [stamp(1), stamp(1)], // asked first, its check ended last
  ] as const) {
    assert.equal(f.enqueue(X, 1, 11, asked), false)
    assert.equal(f.age(), age)
  }
  assert.equal(f.ticket().enqueuedAt, stamp(5))
  // After a failure the request is kept on the re-queue, and one from before the failure changes nothing.
  f.fail(1, 20)
  f.enqueue(X, 3, 34, stamp(25))
  for (const [asked, age] of [
    [stamp(30), stamp(25)],
    [stamp(22), stamp(22)],
  ] as const) {
    f.enqueue(X, 3, 36, asked)
    assert.equal(f.age(), age)
  }
})

test('a missing, unreadable or future time and an old ticket count as before', t => {
  for (const asked of [null, 'soon', '5', stamp(12)]) {
    const f = queue(t)
    f.enqueue(X, 1, 11, asked)
    assert.equal(f.ticket().checkAskedAt, null, String(asked))
    assert.equal(f.age(), stamp(11), String(asked))
    f.fail(1, 20)
    f.enqueue(X, 3, 34, asked === stamp(12) ? stamp(35) : asked)
    assert.equal(f.age(), stamp(34), String(asked))
  }
  assert.equal(queueAgeStart({ enqueuedAt: stamp(1) }), stamp(1))
})

test('a pass and "no verdict" give the asked-for time; a failure, no check and an older job do not', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-asked-row-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const head = { branch: X, sha: sha(1) }
  const passed = { ...skippedResult('x'), skipped: undefined } as ReturnType<typeof skippedResult>
  const failed = {
    ...{ ok: false, reason: 'conflict', detail: 'd', failedFiles: [], firstError: 'e' },
    ...{ elapsedMs: 1, selected: 0, deferredBuild: 0, selection: 's' },
  } as unknown as ReturnType<typeof skippedResult>
  const asked = (since: number) => preEnqueueAskedAt(dir, head, stamp(since))
  recordPreEnqueueVerdict(dir, { ...head, result: skippedResult('disabled'), askedAt: stamp(5) })
  assert.equal(asked(0), null, 'no check ran')
  for (const [result, want] of [
    [deferredResult('unplaced', 'pool_saturated', 1), stamp(5)],
    [failed, null],
    [passed, stamp(5)],
  ] as const) {
    recordPreEnqueueVerdict(dir, { ...head, result, askedAt: stamp(5) })
    assert.equal(asked(5), want)
    assert.equal(asked(6), null, 'asked for before this job began')
  }
})

test('the enqueue command states when it asked for the check, and nothing when it ran none', () => {
  const f = fixture()
  seedThisHostTrainRecord(f.env.KOVO_STATE_DIR!)
  f.git(f.repo, 'checkout', '-q', '-b', X)
  f.put(f.repo, { 'scripts/tool.sh': 'echo x\n' }, 'feat: tool')
  const enqueue = (...more: string[]) => {
    const args = [CLI, 'enqueue', '--branch', X, '--repo', f.repo, ...more]
    const r = spawnSync(process.execPath, args, { cwd: f.repo, env: f.env, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    return readQueue(queuePath(f.env)).entries[0]!
  }
  const before = new Date().toISOString()
  const checked = enqueue()
  assert.ok(checked.checkAskedAt && before <= checked.checkAskedAt, JSON.stringify(checked))
  assert.ok(checked.checkAskedAt < checked.enqueuedAt)
  withQueue(queuePath(f.env), q => void (q.entries = []))
  assert.equal(enqueue('--skip-check').checkAskedAt, null, "an earlier command's check")
})

test('the dispatcher: a finished job counts from when its own check was asked for', async () => {
  const f = fixture()
  seedThisHostTrainRecord(f.env.KOVO_STATE_DIR!)
  const file = queuePath(f.env)
  const branch = 'agents/note'
  const tickets: TrainEntry[] = []
  const began = new Date().toISOString()
  const r = await run(f, {
    launch: 'single',
    jobs: [{ stream: 'note' }],
    work: { note: writes({ 'docs/note.md': 'note\n' }, 'docs: note') },
    mergeTrain: say =>
      createDagMergeTrain({
        ...{ repo: f.repo, env: f.env, lockTimeoutMs: 5000, lockPollMs: 10 },
        say: l => {
          say(l)
          if (!l.includes('MERGE_ENQUEUED')) return
          const e = readQueue(file).entries[0]!
          tickets.push(e)
          markLanded(branch, e.sha, { file, landedSha: e.sha })
        },
      }),
  })
  assert.equal(r.code, 0, r.log)
  const [e] = tickets
  assert.ok(e?.checkAskedAt, r.log)
  assert.ok(began <= e.checkAskedAt && e.checkAskedAt < e.enqueuedAt)
  assert.equal(queueAgeStart(e), e.checkAskedAt)
  const later = new Date().toISOString() // a new job on the same head, without a check of its own
  assert.equal(preEnqueueAskedAt(dirname(file), { branch, sha: e.sha }, later), null)
})
