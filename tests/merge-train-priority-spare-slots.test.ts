/**
 * E2L-BACKLOG a: an age-boosted ticket climbs into a lane where it is usually alone. A non-P0 batch keeps the chosen
 * lane's tickets first, then fills its spare slots up to `max` with the remaining ready tickets in claim-lane order
 * (higher lane first, oldest first within a lane), marked `piggybacked` so a red gate ejects them first
 * (merge-batch-piggyback.mts), instead of shrinking the batch to the one boosted branch. Pure selection + the real
 * queue claim (temp queue file, injected clock, no git).
 *
 * Queue age (merge-train-first-enqueue.mts `queueAgeStart`): the claim order and the age boost count from a ticket's
 * first enqueue across conflict repairs and train-side releases, and restart at the re-queue after the branch's own
 * failure, a refusal, an operator re-queue or a new head.
 *
 * DOCKER-BATCHES a: a claim holds only tickets whose landing runs a live-Docker suite (`needsDocker`), or only ones
 * whose does not; the lead decides, and the side left behind never starves.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  formatClaimLine,
  isPiggybackLead,
  queueClockMs,
  selectPriorityBatch,
  ticketLane,
} from '../scripts/lib/merge-train-priority.mts'
import {
  queueAgeStart,
  type RequeueCause,
  type RequeueRow,
} from '../scripts/lib/merge-train-first-enqueue.mts'
import { splitPiggybacked } from '../scripts/lib/merge-batch-piggyback.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'
import { RETRY_STATUSES } from '../scripts/lib/merge-status.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const q = {
  ...(await import(
    pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'merge-train-queue-store.mts')).href
  )),
  ...(await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href)),
  ...(await import(
    pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'merge-train-settlement.mts')).href
  )),
  ...(await import(
    pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'merge-train-queue-store.mts')).href
  )),
}

const MIN = 60_000
const NOW = Date.parse('2026-12-17T10:00:00Z')
const AGING = { boostMs: 20 * MIN, nowMs: NOW }
const at = (minAgo: number) => new Date(NOW - minAgo * MIN).toISOString()
const sha = (i: number) => i.toString(16).padStart(40, 'a')

// Oldest first (the queue's ready order): `boosted` waited 25m (normal -> high); the four normals are fresh.
const READY = [
  { branch: 'agents/boosted', sha: sha(1), priority: 'normal', enqueuedAt: at(25) },
  { branch: 'agents/n1', sha: sha(2), priority: 'normal', enqueuedAt: at(15) },
  { branch: 'agents/n2', sha: sha(3), priority: 'normal', enqueuedAt: at(10) },
  { branch: 'agents/n3', sha: sha(4), priority: 'normal', enqueuedAt: at(5) },
  { branch: 'agents/n4', sha: sha(5), priority: 'normal', enqueuedAt: at(0) },
]
const names = (xs: readonly { branch: string }[]) => xs.map(e => e.branch)

test('a low ticket lands after every other one, however long it waited', () => {
  const low = { branch: 'agents/low', sha: sha(6), priority: 'low', enqueuedAt: at(120) }
  const normal = { branch: 'agents/normal', sha: sha(7), priority: 'normal', enqueuedAt: at(5) }
  for (const lastLane of [null, 'critical', 'high', 'normal', 'low'] as const) {
    const pick = (max: number) => selectPriorityBatch([low, normal], lastLane, max, AGING, null)
    assert.deepEqual(names(pick(1).picked), ['agents/normal'], `one slot after ${lastLane}`)
    assert.deepEqual(names(pick(2).picked), ['agents/normal', 'agents/low'], 'takes a spare slot')
    // A high ticket leads, and the one spare slot goes to the normal one.
    const high = { branch: 'agents/high', sha: sha(8), priority: 'high', enqueuedAt: at(1) }
    const two = selectPriorityBatch([low, normal, high], lastLane, 2, AGING, null).picked
    assert.ok(!names(two).includes('agents/low'), `two slots after ${lastLane}`)
  }
  const alone = selectPriorityBatch([low], 'normal', 2, AGING, null)
  assert.deepEqual(names(alone.picked), ['agents/low'], 'leads when nothing else waits')
})

test('an age-boosted ticket alone in its lane leads a full batch; the oldest normals piggyback', () => {
  const sel = selectPriorityBatch(READY, null, 3, AGING, null)
  assert.equal(sel.lane, 'high')
  assert.deepEqual(names(sel.picked), ['agents/boosted', 'agents/n1', 'agents/n2'])
  assert.deepEqual(names(sel.piggybacked), ['agents/n1', 'agents/n2'])
  assert.deepEqual(
    sel.picked.map(e => isPiggybackLead(sel, e)),
    [true, false, false],
  )
  assert.equal(
    formatClaimLine(sel.picked, sel, 0),
    `claimed agents/boosted@${sha(1).slice(0, 12)} agents/n1@${sha(2).slice(0, 12)} ` +
      `agents/n2@${sha(3).slice(0, 12)} lane=high (age-boosted) n=3 (+2 normal)`,
  )
  // A red gate ejects the piggybacked normals; the boosted lead re-gates alone.
  const split = splitPiggybacked(
    sel.picked.map(e => ({ name: e.branch })),
    {
      priorities: {},
      drumLeads: sel.picked.filter(e => isPiggybackLead(sel, e)).map(e => e.branch),
    },
  )
  assert.equal(split.kind, 'eject')
  if (split.kind === 'eject')
    assert.deepEqual(
      split.piggybacked.map(b => b.name),
      ['agents/n1', 'agents/n2'],
    )
})

test('spare slots fill in claim-lane order (higher lane first), also behind the starvation-guard lane', () => {
  const ready = [
    { branch: 'agents/low', priority: 'low', enqueuedAt: at(1) },
    { branch: 'agents/norm', priority: 'normal', enqueuedAt: at(1) },
    { branch: 'agents/high', priority: 'high', enqueuedAt: at(0) },
  ]
  const top = selectPriorityBatch(ready, null, 3, AGING, null)
  assert.deepEqual(names(top.picked), ['agents/high', 'agents/norm', 'agents/low'])
  // Previous batch was `high`: the rotation goes to the oldest lower ticket's lane; the rest ride, higher lane first.
  const starved = selectPriorityBatch(ready, 'high', 2, AGING, null)
  assert.equal(starved.lane, 'normal')
  assert.deepEqual(names(starved.picked), ['agents/norm', 'agents/high'])
  assert.deepEqual(names(starved.piggybacked), ['agents/high'])
})

test('the rotation turn never passes a ticket that waited longer and ranks higher by its age', () => {
  // 2026-12-26 08:22Z: the previous claim was age-boosted `critical`; two highs of 40 minutes rank there too.
  const ticket = (n: string, priority: string, minAgo: number) => ({
    branch: `agents/${n}`,
    priority,
    enqueuedAt: at(minAgo),
  })
  const old = [ticket('old1', 'high', 45), ticket('old2', 'high', 41)]
  const fresh = [ticket('norm', 'normal', 8), ticket('high', 'high', 3)]
  const sel = selectPriorityBatch([...old, ...fresh], 'critical', 3, AGING, null)
  assert.equal(sel.lane, 'critical')
  assert.deepEqual(names(sel.picked), ['agents/old1', 'agents/old2', 'agents/high'])
  // A lower ticket older than every aged one still gets its turn.
  const first = ticket('first', 'normal', 50)
  const nowMs = NOW - 15 * MIN
  const turn = selectPriorityBatch([first, ...old], 'critical', 1, { ...AGING, nowMs }, null)
  assert.deepEqual(names(turn.picked), ['agents/first'])
  // A drum feeder ranks by its drum, not by its age: the rotation turn stands.
  const drum = { ...ticket('drum', 'high', 9), drum: { kind: 'feeds', drumId: 'd1' } }
  const rotated = selectPriorityBatch([drum, ...fresh], 'drum', 1, AGING, 'd1')
  assert.deepEqual(names(rotated.picked), ['agents/norm'])
})

test('a low burst never takes the rotation turn from a higher lane; it rides or leads alone, however old it is', () => {
  const low = (n: string, minAgo: number) => ({
    branch: `agents/${n}`,
    priority: 'low',
    enqueuedAt: at(minAgo),
  })
  const high = { branch: 'agents/high', priority: 'high', enqueuedAt: at(0) }
  // The previous batch was `high`, two older low tickets wait: high still leads, one low rides the spare slot.
  const burst = selectPriorityBatch([low('l1', 9), low('l2', 8), high], 'high', 2, AGING, null)
  assert.equal(burst.lane, 'high')
  assert.deepEqual(names(burst.picked), ['agents/high', 'agents/l1'])
  assert.deepEqual(names(burst.piggybacked), ['agents/l1'])
  // Nothing higher is ready: low leads.
  const alone = selectPriorityBatch([low('l1', 9), low('l2', 8)], 'high', 2, AGING, null)
  assert.equal(alone.lane, 'low')
  assert.deepEqual(names(alone.picked), ['agents/l1', 'agents/l2'])
  const aged = selectPriorityBatch([low('l1', 120), high], 'high', 1, AGING, null)
  assert.equal(aged.lane, 'high')
  assert.deepEqual(names(aged.picked), ['agents/high'])
})

test('a drum batch fills its spare slots down to low instead of leaving a low burst waiting', () => {
  const drum = {
    branch: 'agents/drum',
    priority: 'high',
    drum: { kind: 'feeds', drumId: 'd1' },
    enqueuedAt: at(0),
  }
  const ready = [
    { branch: 'agents/l1', priority: 'low', enqueuedAt: at(10) },
    { branch: 'agents/l2', priority: 'low', enqueuedAt: at(9) },
    { branch: 'agents/norm', priority: 'normal', enqueuedAt: at(1) },
    drum,
  ]
  const sel = selectPriorityBatch(ready, null, 3, AGING, 'd1')
  assert.equal(sel.kind, 'drum')
  assert.deepEqual(names(sel.picked), ['agents/drum', 'agents/norm', 'agents/l1'])
  assert.deepEqual(
    names(sel.piggybacked),
    ['agents/norm', 'agents/l1'],
    'ejected first on a red gate',
  )
})

test('real queue claim: the boosted ticket leads an adaptive-size batch instead of a one-branch batch', (t: TestContext) => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mtq-spare-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const env = { ...process.env, KOVO_STATE_DIR: seedThisHostTrainRecord(dir) }
  const file = join(dir, 'merge-train-queue.json')
  for (const e of READY)
    q.enqueueBranch(
      { branch: e.branch, sha: e.sha, priority: e.priority },
      { file, now: () => e.enqueuedAt },
    )
  const claimed = q.dequeueReadyBatch({ file, soloSlots: 4, max: 3, env }) as Array<{
    branch: string
    drumLead: boolean
  }>
  assert.deepEqual(names(claimed), ['agents/boosted', 'agents/n1', 'agents/n2'])
  assert.deepEqual(
    claimed.map(c => c.drumLead),
    [true, false, false],
    'the lead is flagged so merge-batch ejects the piggybacked riders first',
  )
})

// Queue age: a repaired branch keeps its place, a branch that failed its own gate does not.
const T0 = Date.parse('2026-12-25T08:42:25.000Z')
const stamp = (min: number) => new Date(T0 + min * MIN).toISOString()
const MAIN = 'b'.repeat(40)
const X = 'agents/x'

interface Ticket {
  readonly branch: string
  readonly enqueuedAt: string
  readonly firstEnqueuedAt: string
  readonly requeues: readonly RequeueRow[]
}

function ageQueue(t: TestContext, boostSec = 0) {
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
        { file, env, now: () => stamp(min) },
      )
      assert.equal(r.enqueued, true, `${branch} at +${min}m`)
    },
    fail: (branch: string, i: number, status: string) =>
      assert.equal(
        q.markFailed(branch, sha(i), { file, status, reason: 'r', mainSha: MAIN }),
        true,
      ),
    claim: (max = Infinity): Ticket[] =>
      q.dequeueReadyBatch({ file, env, max, soloSlots: 4, holdFacts }),
    release: (claims: readonly Ticket[]) => q.releaseClaims(claims, { file }),
    entries: (): Ticket[] => q.readQueue(file).entries,
    ticket: (branch: string): Ticket =>
      q.readQueue(file).entries.find((e: Ticket) => e.branch === branch),
  }
}

const REPAIR = { repairBinding: { branch: X, dispatchedAt: stamp(14) } }

for (const [name, extra, cause] of [
  ['conflict re-enqueue', {}, 'conflict'],
  ['bound repair of a conflict', REPAIR, 'repair'],
] as const)
  test(`${name}: sorts ahead of tickets that arrived during its repair`, t => {
    const f = ageQueue(t)
    f.enqueue(X, 1, 0)
    f.fail(X, 1, 'CONFLICT')
    f.enqueue('agents/y', 2, 20)
    f.enqueue(X, 3, 34, extra)
    const x = f.ticket(X)
    assert.equal(x.requeues[0]?.cause.kind, cause)
    assert.equal(x.enqueuedAt, stamp(34), 'the metric stamp is untouched')
    assert.equal(queueAgeStart(x), stamp(0))
    assert.deepEqual(names(f.claim()), [X, 'agents/y'])
  })

test('the age boost of a conflict repair counts from its first enqueue', t => {
  const f = ageQueue(t, 20 * 60)
  f.enqueue(X, 1, 0)
  f.fail(X, 1, 'CONFLICT')
  f.enqueue('agents/high', 2, 30, { priority: 'high' })
  f.enqueue(X, 3, 34)
  const aging = { boostMs: 20 * MIN, nowMs: queueClockMs(f.entries()) }
  assert.equal(aging.nowMs, Date.parse(stamp(34)), 'the clock stays the newest arrival')
  assert.equal(ticketLane(f.ticket(X), aging), 'high')
})

for (const [name, extra] of [
  ['gate-failure re-enqueue', {}],
  ['bound repair of a gate failure', REPAIR],
] as const)
  test(`${name}: keeps the later time`, t => {
    const f = ageQueue(t, 20 * 60)
    f.enqueue(X, 1, 0)
    f.fail(X, 1, 'GATE_FAILED')
    f.enqueue('agents/y', 2, 20)
    f.enqueue(X, 3, 34, extra)
    assert.equal(queueAgeStart(f.ticket(X)), stamp(34))
    const aging = { boostMs: 20 * MIN, nowMs: queueClockMs(f.entries()) }
    assert.equal(ticketLane(f.ticket(X), aging), 'normal')
    assert.deepEqual(names(f.claim(1)), ['agents/y'])
  })

test('conflict, gate failure, conflict: the age starts at the gate-failure re-queue', t => {
  const f = ageQueue(t)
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
  assert.equal(queueAgeStart(f.ticket(X)), stamp(20))
})

test('several released rows carry the first enqueue through', t => {
  const f = ageQueue(t)
  f.enqueue(X, 1, 0)
  for (let i = 0; i < 3; i++) f.release(f.claim())
  f.enqueue('agents/y', 2, 5)
  assert.deepEqual(
    f.ticket(X).requeues.map(r => r.cause.kind),
    ['released', 'released', 'released'],
  )
  assert.equal(queueAgeStart(f.ticket(X)), stamp(0))
  assert.deepEqual(names(f.claim()), [X, 'agents/y'])
})

test('a true critical ticket still takes the next batch ahead of an older conflict repair', t => {
  const f = ageQueue(t, 20 * 60)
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
      enqueuedAt: stamp(9),
      firstEnqueuedAt: stamp(0),
      requeues: [
        {
          sha: sha(2),
          at: stamp(9),
          prevSha: sha(1),
          prevState: 'failed',
          prevStatus,
          cause,
          prevClaimedAt: null,
          prevSettledAt: null,
        } satisfies RequeueRow,
      ],
    })
  for (const kind of [
    'conflict',
    'released',
    'reclaimed',
    'infra_retry',
    'neutral',
    'flake',
  ] as const)
    assert.equal(start({ kind }), stamp(0), kind)
  for (const s of RETRY_STATUSES) assert.equal(start({ kind: 'retry' }, s), stamp(0), `retry ${s}`)
  for (const kind of ['gate_failure', 'operator', 'new_head'] as const)
    assert.equal(start({ kind }), stamp(9), kind)
  assert.equal(start({ kind: 'pre_enqueue_refusal', refusedSha: sha(7) }), stamp(9))
  for (const s of ['CONFLICT', 'CONFLICT_DEFERRED', 'STATIC_COLLISION'])
    assert.equal(start({ kind: 'repair' }, s), stamp(0), `repair ${s}`)
  for (const s of ['GATE_FAILED', 'BASE_MOVED', null])
    assert.equal(start({ kind: 'repair' }, s), stamp(9), `repair ${s}`)
  assert.throws(() => start({ kind: 'bogus' } as unknown as RequeueCause), /unknown cause/)
})

test('a legacy ticket (no requeues, no firstEnqueuedAt) counts from enqueuedAt', () => {
  const legacy = { priority: 'normal', enqueuedAt: stamp(0) }
  assert.equal(queueAgeStart(legacy), stamp(0))
  assert.equal(ticketLane(legacy, { boostMs: 20 * MIN, nowMs: T0 + 21 * MIN }), 'high')
  assert.equal(ticketLane({ priority: 'normal' }, { boostMs: 20 * MIN, nowMs: T0 }), 'normal')
})

const DOCKER = { needsDocker: true }
const NONE = { needsDocker: false }

test('a mixed queue splits by Docker side: the lead ticket decides, the other side is the next claim', t => {
  const f = ageQueue(t)
  f.enqueue('agents/plain1', 1, 0, NONE)
  f.enqueue('agents/docker1', 2, 1, DOCKER)
  f.enqueue('agents/plain2', 3, 2, NONE)
  f.enqueue('agents/docker2', 4, 3, DOCKER)
  assert.deepEqual(names(f.claim()), ['agents/plain1', 'agents/plain2'])
  assert.deepEqual(names(f.claim()), ['agents/docker1', 'agents/docker2'])

  const g = ageQueue(t)
  g.enqueue('agents/docker1', 1, 0, DOCKER)
  g.enqueue('agents/plain1', 2, 1, NONE)
  g.enqueue('agents/docker-high', 3, 2, { ...DOCKER, priority: 'high' })
  g.enqueue('agents/plain-high', 4, 1, { ...NONE, priority: 'high' })
  assert.deepEqual(
    names(g.claim()),
    ['agents/plain-high', 'agents/plain1'],
    'riders of a lower lane follow the lead of the higher one',
  )
})

test('a ticket without the Docker fact rides either side and never splits a claim', t => {
  for (const side of [DOCKER, NONE]) {
    const f = ageQueue(t)
    f.enqueue('agents/legacy', 1, 0)
    f.enqueue('agents/a', 2, 1, side)
    f.enqueue('agents/unknown', 3, 2, { needsDocker: null })
    f.enqueue('agents/other', 4, 3, { needsDocker: !side.needsDocker })
    assert.deepEqual(names(f.claim()), ['agents/legacy', 'agents/a', 'agents/unknown'])
    assert.deepEqual(names(f.claim()), ['agents/other'])
  }
})

test('the Docker split keeps the gate-lane split: a claim is one lane and one side', t => {
  const f = ageQueue(t)
  f.enqueue('agents/a', 1, 0, { ...NONE, gateLane: 'scoped' })
  f.enqueue('agents/docker', 2, 1, { ...DOCKER, gateLane: 'scoped' })
  f.enqueue('agents/full', 3, 2, { ...NONE, gateLane: 'full' })
  f.enqueue('agents/b', 4, 3, { ...NONE, gateLane: 'scoped' })
  assert.deepEqual(names(f.claim()), ['agents/a', 'agents/b'])
  assert.deepEqual(names(f.claim()), ['agents/docker'])
  assert.deepEqual(names(f.claim()), ['agents/full'])
})

test('a same-head re-enqueue without the Docker fact keeps it; an illegal one is refused', t => {
  const f = ageQueue(t)
  const needsDocker = () => (f.ticket(X) as Ticket & { needsDocker?: unknown }).needsDocker
  f.enqueue(X, 1, 0, DOCKER)
  assert.throws(() => f.enqueue(X, 1, 1, { needsDocker: 'yes' }), /illegal needsDocker/)
  f.fail(X, 1, 'GATE_FAILED')
  f.enqueue(X, 1, 2, { mainSha: 'd'.repeat(40) })
  assert.equal(needsDocker(), true)
  f.enqueue(X, 2, 3, { needsDocker: null })
  assert.equal(needsDocker(), null, 'a new head never inherits it')
})

for (const [waiter, flood] of [
  [DOCKER, NONE],
  [NONE, DOCKER],
] as const)
  test(`a ticket that ${waiter.needsDocker ? 'needs' : 'needs no'} Docker never starves behind a flood of the other side`, t => {
    // Two flood tickets arrive every 5 minutes, one claim of two each time: the flood alone fills every batch.
    // The rotation gives a lower lane its turn; at the latest three age boosts (60 minutes, 12 claims) lift it to the top.
    // Only a `low` ticket waits on purpose until the flood ends.
    for (const [lane, floodLane] of [
      ['high', 'high'],
      ['normal', 'high'],
    ] as const) {
      const f = ageQueue(t, 20 * 60)
      let i = 1
      const arrive = (min: number) => {
        for (const n of [0, 1])
          f.enqueue(`agents/f${min}-${n}`, ++i, min, { ...flood, priority: floodLane })
      }
      arrive(0)
      f.enqueue(X, 1, 0, { ...waiter, priority: lane })
      let claims = 0
      let got: string[] = []
      while (!got.includes(X)) {
        assert.ok(
          ++claims <= 12,
          `${lane} behind ${floodLane}: still waiting after ${claims} claims`,
        )
        got = names(f.claim(2))
        assert.ok(!got.includes(X) || got.length === 1, 'it never shares the batch')
        arrive(claims * 5)
      }
    }
    for (const floodLane of ['high', 'normal'] as const) {
      const f = ageQueue(t, 20 * 60)
      f.enqueue(X, 1, 0, { ...waiter, priority: 'low' })
      for (let claims = 0; claims < 30; claims++) {
        for (const n of [0, 1])
          f.enqueue(`agents/f${claims}-${n}`, 2 * claims + n + 2, claims * 5, {
            ...flood,
            priority: floodLane,
          })
        const got = names(f.claim(2))
        assert.ok(!got.includes(X) && got.length === 2, `behind ${floodLane}, claim ${claims}`)
      }
      assert.deepEqual(names(f.claim(2)), [X], `it lands as soon as no ${floodLane} ticket waits`)
    }
  })
