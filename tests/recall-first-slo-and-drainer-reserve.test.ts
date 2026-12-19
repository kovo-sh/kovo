import assert from 'node:assert/strict'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import {
  isPriorityZeroRecall,
  recallReserveOrder,
  recallSloAlarms,
} from '../scripts/lib/coord-backlog-drainer-capacity.mts'
import type { PoolTarget } from '../scripts/lib/coord-backlog-drainer-capacity.mts'
import { planWave } from '../scripts/lib/coord-backlog-drainer.mts'
import type { BacklogItem } from '../scripts/lib/coord-backlog.mts'

const ROOT = join(import.meta.dirname, '..')
const CREATED = '2026-12-01T00:00:00.000Z'
const row = (id: string, options: Partial<BacklogItem> = {}): BacklogItem => ({
  id,
  source: 'defensive-qa',
  track: 'qa',
  priority: 'p1',
  urgency: 'pull',
  summary: 'Check the fixture contracts.',
  files: [`notes/${id}.md`],
  status: 'open',
  createdAt: CREATED,
  updatedAt: CREATED,
  ...options,
})
const recallRow = (id: string, options: Partial<BacklogItem> = {}) =>
  row(id, { track: 'recall', priority: 'p0', source: 'recall-cliff-detector', ...options })
const hygiene = (count: number) =>
  Array.from({ length: count }, (_, n) => row(`hygiene-${String(n).padStart(3, '0')}`))
const recalls = (count: number) => Array.from({ length: count }, (_, n) => recallRow(`recall-${n}`))

const GB_KB = 1024 * 1024
const remote = (name: string, nproc: number) => ({
  name,
  host: name,
  online: true,
  local: false,
  interactive: false,
  hasClaude: true,
  hasDocker: true,
  load1: 0.5,
  load5: 0.5,
  nproc,
  memTotalKb: nproc * 4 * GB_KB,
  memAvailKb: nproc * 4 * GB_KB - 8 * GB_KB,
})
const idleFleet = {
  red: false,
  trainStall: { stalled: false, reasons: [] },
  liveWip: 0,
  busyJobs: [],
  starting: [],
  unleased: [],
  pool: { leases: [], lastPlacedAt: {}, gateDemand: null },
  p0Streams: [],
  sprintLock: { kind: 'inactive' as const },
  subsystemLocks: {
    lockDir: '/nonexistent/subsystem-locks',
    queuePath: '/nonexistent/q.json',
    owner: 'coord-backlog-drainer',
    pid: process.pid,
  },
}
const config = (maxWip: number, nproc = 64) => ({
  maxWip,
  repoDir: ROOT,
  stateDir: join(tmpdir(), 'unused-recall-reserve-plan'),
  probe: async () => [remote('kovo-worker-1', nproc)],
  now: Date.parse('2026-12-13T00:00:00.000Z'),
})
async function wave(items: BacklogItem[], maxWip: number, nproc?: number) {
  const decision = await planWave(items, idleFleet, config(maxWip, nproc))
  assert.equal(decision.status, 'planned', JSON.stringify(decision))
  return decision.wave
}
const recallShare = (items: readonly BacklogItem[]) => items.filter(isPriorityZeroRecall).length

test('only track=recall p0 rows are Priority-0 recall', () => {
  assert.equal(isPriorityZeroRecall(recallRow('a')), true)
  assert.equal(isPriorityZeroRecall(recallRow('b', { priority: 'p1' })), false)
  assert.equal(isPriorityZeroRecall(row('c', { priority: 'p0' })), false)
})

// Proof-GT ring-fence (PROOF-GT-10X-RESET: d, proof-gt-ringfence.mts): recall rows are proof_gt, so with any recall
// row dispatchable every recall row places first and background holds <= floor(30%) of the admitted slots.
const fencedCount = (slots: number, recall: number) =>
  Math.min(slots, recall) + Math.min(slots - Math.min(slots, recall), Math.floor(0.3 * slots))

test('open P0 recall places first; background holds <= 30% of slots, even behind 400 hygiene rows', async () => {
  const flood = await wave([...hygiene(400), ...recalls(5)], 10)
  assert.equal(recallShare(flood.items), 5)
  assert.equal(flood.items.length, fencedCount(10, 5), '5 recall + floor(0.3 x 10) = 3 background')
  const items = [...hygiene(30), ...recalls(5)]
  for (let slots = 1; slots <= 12; slots++) {
    const admitted = await wave(items, slots)
    assert.equal(admitted.items.length, fencedCount(slots, 5), `${slots} slots`)
    assert.equal(recallShare(admitted.items), Math.min(5, slots), `${slots} slots`)
  }
  // Physical headroom (no operator ceiling) ends the wave: every recall row still places.
  const headroom = await wave(items, Infinity, 16)
  assert.ok(headroom.items.length < items.length, 'pool headroom bounded the wave')
  assert.equal(recallShare(headroom.items), 5)
})

test('no recall row: 100% of slots go to normal backlog in rank order (work-conserving)', async () => {
  for (const slots of [1, 3, 8]) {
    const admitted = await wave(hygiene(20), slots)
    assert.deepEqual(
      admitted.items.map(item => item.id),
      hygiene(slots).map(item => item.id),
    )
  }
  // A p1 recall row is no P0 recall (no 50% reserve) but is proof_gt work: it places first under the ring-fence.
  const p1 = await wave([...hygiene(20), recallRow('recall-p1', { priority: 'p1' })], 8)
  assert.deepEqual(
    p1.items.map(item => item.id),
    ['recall-p1', ...hygiene(2).map(item => item.id)],
  )
})

test('a P0 recall row wins a shared lease over an older hygiene row', async () => {
  const shared = ['notes/shared.md']
  const items = [
    row('hygiene-old', { priority: 'p0', files: shared, createdAt: '2026-11-01T00:00:00.000Z' }),
    recallRow('recall-shared', { files: shared }),
  ]
  assert.deepEqual(
    (await wave(items, Infinity)).items.map(item => item.id),
    ['recall-shared'],
  )
})

test('reserve order: per-pool and global prefixes hold >= half recall; identity without recall', () => {
  const pools: PoolTarget[] = ['remote', 'local']
  for (let seed = 1; seed <= 200; seed++) {
    let state = seed
    const next = () => (state = (state * 1103515245 + 12345) % 2 ** 31)
    const candidates = Array.from({ length: 1 + (next() % 24) }, () => ({
      pool: pools[next() % 2]!,
      recall: next() % 3 === 0,
    }))
    const order = recallReserveOrder(candidates)
    assert.deepEqual(
      [...order].sort((a, b) => a - b),
      candidates.map((_, i) => i),
      `seed ${seed}`,
    )
    for (const pool of [...pools, null]) {
      const seq = order.filter(i => pool === null || candidates[i]!.pool === pool)
      const total = seq.filter(i => candidates[i]!.recall).length
      let recalled = 0
      seq.forEach((index, k) => {
        if (candidates[index]!.recall) recalled++
        assert.ok(
          recalled >= Math.min(total, Math.ceil((k + 1) / 2)),
          `seed ${seed} pool ${pool ?? 'global'} prefix ${k + 1}: ${JSON.stringify(candidates)}`,
        )
      })
    }
    // Each side keeps its rank order within a pool.
    for (const pool of pools)
      for (const recall of [true, false]) {
        const side = order.filter(
          i => candidates[i]!.pool === pool && candidates[i]!.recall === recall,
        )
        assert.deepEqual(
          side,
          [...side].sort((a, b) => a - b),
        )
      }
  }
  const plain = Array.from({ length: 9 }, (_, n) => ({ pool: pools[n % 2]!, recall: false }))
  assert.deepEqual(
    recallReserveOrder(plain),
    plain.map((_, i) => i),
  )
})

const HOUR = 3_600_000
const NOW = Date.parse('2026-12-14T12:00:00.000Z')
const facts = (over: Partial<Parameters<typeof recallSloAlarms>[0]> = {}) => ({
  now: NOW,
  outstandingSince: [],
  lastRecallMergeAt: null,
  canaryScoredAt: NOW - HOUR,
  mainHeadAt: NOW - 0.5 * HOUR,
  ...over,
})
const kinds = (over: Partial<Parameters<typeof recallSloAlarms>[0]>) =>
  recallSloAlarms(facts(over)).map(alarm => alarm.kind)

test('RECALL_MERGE_STALL fires past 6h without a recall merge and stays silent when fresh', () => {
  assert.deepEqual(recallSloAlarms(facts({ outstandingSince: [NOW - 7 * HOUR, NOW - HOUR] })), [
    {
      kind: 'RECALL_MERGE_STALL',
      outstanding: 2,
      stalledSince: new Date(NOW - 7 * HOUR).toISOString(),
      hours: 7,
    },
  ])
  assert.deepEqual(kinds({ outstandingSince: [NOW - 6 * HOUR + 1] }), [])
  assert.deepEqual(kinds({ outstandingSince: [NOW - 6 * HOUR - 1] }), ['RECALL_MERGE_STALL'])
  // A recall merge resets the window; an old one does not.
  assert.deepEqual(
    kinds({ outstandingSince: [NOW - 30 * HOUR], lastRecallMergeAt: NOW - 2 * HOUR }),
    [],
  )
  assert.deepEqual(
    kinds({ outstandingSince: [NOW - 30 * HOUR], lastRecallMergeAt: NOW - 6.5 * HOUR }),
    ['RECALL_MERGE_STALL'],
  )
  // No outstanding P0 recall row is never a stall, however long since the last recall merge.
  assert.deepEqual(kinds({ lastRecallMergeAt: NOW - 100 * HOUR }), [])
})

test('CANARY_STALE fires past 12h on a newer main head and stays silent when fresh', () => {
  assert.deepEqual(recallSloAlarms(facts({ canaryScoredAt: NOW - 13 * HOUR })), [
    {
      kind: 'CANARY_STALE',
      scoredAt: new Date(NOW - 13 * HOUR).toISOString(),
      mainHeadAt: new Date(NOW - 0.5 * HOUR).toISOString(),
      hours: 13,
    },
  ])
  assert.deepEqual(kinds({ canaryScoredAt: NOW - 11 * HOUR }), [])
  // `main` has not moved past the score: no unscored SHA, so an old score is not stale.
  assert.deepEqual(kinds({ canaryScoredAt: NOW - 20 * HOUR, mainHeadAt: NOW - 21 * HOUR }), [])
  // Never scored fails closed.
  assert.deepEqual(recallSloAlarms(facts({ canaryScoredAt: null })), [
    {
      kind: 'CANARY_STALE',
      scoredAt: null,
      mainHeadAt: new Date(NOW - 0.5 * HOUR).toISOString(),
      hours: null,
    },
  ])
})
