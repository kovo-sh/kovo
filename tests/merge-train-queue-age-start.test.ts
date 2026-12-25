/**
 * Repaired branches keep their place in the merge queue (merge-train-first-enqueue.mts `queueAgeStart`): the claim
 * order and the age boost count from a ticket's first enqueue across conflict repairs and train-side releases, and
 * restart at the re-queue after the branch's own failure, a refusal, an operator re-queue or a new head.
 * Hermetic: a temp queue dir and the real queue lib (enqueue -> settle -> re-enqueue -> claim).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  queueAgeStart,
  type RequeueCause,
  type RequeueRow,
} from '../scripts/lib/merge-train-first-enqueue.mts'
import { queueClockMs, ticketLane } from '../scripts/lib/merge-train-priority.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const q = await import(new URL('../scripts/lib/merge-train-queue.mjs', import.meta.url).href)

const MIN = 60_000
const T0 = Date.parse('2026-12-25T08:42:25.000Z')
const at = (min: number) => new Date(T0 + min * MIN).toISOString()
const sha = (i: number) => i.toString(16).padStart(40, 'a')
const MAIN = 'b'.repeat(40)
const X = 'agents/x'

interface Ticket {
  readonly branch: string
  readonly enqueuedAt: string
  readonly firstEnqueuedAt: string
  readonly requeues: readonly RequeueRow[]
}

function queue(t: TestContext, boostSec = 0) {
  const dir = seedThisHostTrainRecord(mkdtempSync(join(tmpdir(), 'kovo-queue-age-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'merge-train-queue.json')
  const env = {
    ...process.env,
    KOVO_STATE_DIR: dir,
    KOVO_GATE_STATE_DIR: dir,
    KOVO_PRIORITY_AGE_BOOST_SEC: String(boostSec),
  }
  const holdFacts = { nowMs: T0, tipOnMain: () => false, liveDispatcher: () => false }
  return {
    enqueue: (branch: string, i: number, min: number, extra: object = {}) => {
      const r = q.enqueueBranch(
        { branch, sha: sha(i), nonKernel: true, ...extra },
        { file, env, now: () => at(min) },
      )
      assert.equal(r.enqueued, true, `${branch} at +${min}m`)
    },
    fail: (branch: string, i: number, status: string) =>
      assert.equal(q.markFailed(branch, sha(i), { file, status, reason: 'r', mainSha: MAIN }), true),
    claim: (max = Infinity): Ticket[] =>
      q.dequeueReadyBatch({ file, env, max, soloSlots: 4, holdFacts }),
    release: (claims: readonly Ticket[]) => q.releaseClaims(claims, { file }),
    entries: (): Ticket[] => q.readQueue(file).entries,
    ticket: (branch: string): Ticket =>
      q.readQueue(file).entries.find((e: Ticket) => e.branch === branch),
  }
}

const REPAIR = { repairBinding: { branch: X, dispatchedAt: at(14) } }
const branches = (ts: readonly Ticket[]) => ts.map(e => e.branch)

for (const [name, extra, cause] of [
  ['conflict re-enqueue', {}, 'conflict'],
  ['bound repair of a conflict', REPAIR, 'repair'],
] as const)
  test(`${name}: sorts ahead of tickets that arrived during its repair`, t => {
    const f = queue(t)
    f.enqueue(X, 1, 0)
    f.fail(X, 1, 'CONFLICT')
    f.enqueue('agents/y', 2, 20)
    f.enqueue(X, 3, 34, extra)
    const x = f.ticket(X)
    assert.equal(x.requeues[0]?.cause.kind, cause)
    assert.equal(x.enqueuedAt, at(34), 'the metric stamp is untouched')
    assert.equal(queueAgeStart(x), at(0))
    assert.deepEqual(branches(f.claim()), [X, 'agents/y'])
  })

test('the age boost of a conflict repair counts from its first enqueue', t => {
  const f = queue(t, 20 * 60)
  f.enqueue(X, 1, 0)
  f.fail(X, 1, 'CONFLICT')
  f.enqueue('agents/high', 2, 30, { priority: 'high' })
  f.enqueue(X, 3, 34)
  const aging = { boostMs: 20 * MIN, nowMs: queueClockMs(f.entries()) }
  assert.equal(aging.nowMs, Date.parse(at(34)), 'the clock stays the newest arrival')
  assert.equal(ticketLane(f.ticket(X), aging), 'high')
})

for (const [name, extra] of [
  ['gate-failure re-enqueue', {}],
  ['bound repair of a gate failure', REPAIR],
] as const)
  test(`${name}: keeps the later time`, t => {
    const f = queue(t, 20 * 60)
    f.enqueue(X, 1, 0)
    f.fail(X, 1, 'GATE_FAILED')
    f.enqueue('agents/y', 2, 20)
    f.enqueue(X, 3, 34, extra)
    assert.equal(queueAgeStart(f.ticket(X)), at(34))
    const aging = { boostMs: 20 * MIN, nowMs: queueClockMs(f.entries()) }
    assert.equal(ticketLane(f.ticket(X), aging), 'normal')
    assert.deepEqual(branches(f.claim(1)), ['agents/y'])
  })

test('conflict, gate failure, conflict: the age starts at the gate-failure re-queue', t => {
  const f = queue(t)
  f.enqueue(X, 1, 0)
  f.fail(X, 1, 'CONFLICT')
  f.enqueue(X, 2, 10)
  f.fail(X, 2, 'GATE_FAILED')
  f.enqueue(X, 3, 20)
  f.fail(X, 3, 'CONFLICT')
  f.enqueue(X, 4, 30)
  assert.deepEqual(
    f.ticket(X).requeues.map(r => r.cause.kind),
    ['conflict', 'gate_failure', 'conflict'],
  )
  assert.equal(queueAgeStart(f.ticket(X)), at(20))
})

test('several released rows carry the first enqueue through', t => {
  const f = queue(t)
  f.enqueue(X, 1, 0)
  for (let i = 0; i < 3; i++) f.release(f.claim())
  f.enqueue('agents/y', 2, 5)
  assert.deepEqual(
    f.ticket(X).requeues.map(r => r.cause.kind),
    ['released', 'released', 'released'],
  )
  assert.equal(queueAgeStart(f.ticket(X)), at(0))
  assert.deepEqual(branches(f.claim()), [X, 'agents/y'])
})

test('a true critical ticket still takes the next batch ahead of an older conflict repair', t => {
  const f = queue(t, 20 * 60)
  f.enqueue(X, 1, 0)
  f.fail(X, 1, 'CONFLICT')
  f.enqueue(X, 2, 90)
  f.enqueue('agents/p0', 3, 91, { priority: 'critical', criticalReason: 'p0' })
  const aging = { boostMs: 20 * MIN, nowMs: queueClockMs(f.entries()) }
  assert.equal(ticketLane(f.ticket(X), aging), 'critical', 'boosted into the critical lane')
  assert.equal(f.claim(1)[0]?.branch, 'agents/p0')
})

test('every cause either carries the earlier start or stops at its row', () => {
  const start = (cause: RequeueCause, prevStatus: string | null = null) =>
    queueAgeStart({
      enqueuedAt: at(9),
      firstEnqueuedAt: at(0),
      requeues: [
        {
          sha: sha(2),
          at: at(9),
          prevSha: sha(1),
          prevState: 'failed',
          prevStatus,
          cause,
          prevClaimedAt: null,
          prevSettledAt: null,
        } satisfies RequeueRow,
      ],
    })
  for (const kind of ['conflict', 'released', 'reclaimed', 'infra_retry', 'neutral', 'flake'] as const)
    assert.equal(start({ kind }), at(0), kind)
  for (const kind of ['gate_failure', 'operator', 'new_head'] as const)
    assert.equal(start({ kind }), at(9), kind)
  assert.equal(start({ kind: 'pre_enqueue_refusal', refusedSha: sha(7) }), at(9))
  for (const kind of ['repair', 'retry'] as const) {
    for (const s of ['CONFLICT', 'CONFLICT_DEFERRED', 'STATIC_COLLISION'])
      assert.equal(start({ kind }, s), at(0), `${kind} ${s}`)
    for (const s of ['GATE_FAILED', 'BASE_MOVED', null])
      assert.equal(start({ kind }, s), at(9), `${kind} ${s}`)
  }
  assert.throws(() => start({ kind: 'bogus' } as unknown as RequeueCause), /unknown cause/)
})

test('a legacy ticket (no requeues, no firstEnqueuedAt) counts from enqueuedAt', () => {
  const legacy = { priority: 'normal', enqueuedAt: at(0) }
  assert.equal(queueAgeStart(legacy), at(0))
  assert.equal(ticketLane(legacy, { boostMs: 20 * MIN, nowMs: T0 + 21 * MIN }), 'high')
  assert.equal(ticketLane({ priority: 'normal' }, { boostMs: 20 * MIN, nowMs: T0 }), 'normal')
})
