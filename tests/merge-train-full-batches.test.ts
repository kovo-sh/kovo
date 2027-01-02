/**
 * A claim is full whenever enough tickets wait: its size is the solo-capacity ceiling or less by the measured pass rate,
 * put into the operator's band, and nothing about the batch before it. Kernel branches, full-suite branches and ones with
 * container tests ride with the others. Real `dequeueReadyBatch` / `applyBatchResults` over a temp queue file.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  QUEUE_SCHEMA,
  readQueue,
  type TrainEntry,
} from '../scripts/lib/merge-train-queue-store.mts'
import { applyBatchResults } from '../scripts/lib/merge-train-settlement.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const { dequeueReadyBatch } = await import(
  new URL('../scripts/lib/merge-train-queue.mjs', import.meta.url).href
)
const NOW = Date.now()
const MAIN = 'f'.repeat(40)
/** Four gate machines: a ceiling of eight. */
const SLOTS = 4
type Row = Record<string, unknown>

/** `n` queued tickets `<name>1`.., oldest first. */
const waiting = (name: string, n: number, extra: Row = {}): Row[] =>
  Array.from({ length: n }, (_, i) => ({ branch: `agents/${name}${i + 1}`, ...extra }))
/** `n` tickets that landed on their first try within the pass-rate window. */
const landed = (n: number): Row[] =>
  waiting('landed', n, { state: 'landed', status: 'MERGED', attempts: 1 })

function train(t: TestContext, rows: readonly Row[], fields: Row = {}) {
  const dir = seedThisHostTrainRecord(mkdtempSync(join(tmpdir(), 'kovo-full-batches-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'merge-train-queue.json')
  const entries = rows.map((r, i) => {
    const at = new Date(NOW - (rows.length - i) * 1000).toISOString()
    return {
      ...{ sha: (i + 1).toString(16).padStart(40, '0'), priority: 'normal', nonKernel: true },
      ...{ preEnqueue: { kind: 'verified' }, state: 'queued', attempts: 0, infraFaults: 0 },
      ...{ failure: null, enqueuedAt: at, updatedAt: at },
      ...r,
    }
  })
  writeFileSync(file, JSON.stringify({ schema: QUEUE_SCHEMA, ...fields, entries }))
  const env = { ...process.env, KOVO_STATE_DIR: dir, KOVO_GATE_STATE_DIR: dir }
  const lines: string[] = []
  const quiet = <T>(run: () => T): T => {
    t.mock.method(process.stderr, 'write', (chunk: string) => (lines.push(chunk), true))
    try {
      return run()
    } finally {
      t.mock.restoreAll()
    }
  }
  const claim = (): TrainEntry[] => quiet(() => dequeueReadyBatch({ file, env, soloSlots: SLOTS }))
  return {
    ...{ file, claim, lines },
    names: () => claim().map(e => e.branch.replace('agents/', '')),
    /** Settles `claimed` as a batch that split: its `red` first members failed, the others landed one by one. */
    settle: (claimed: readonly TrainEntry[], red: number) =>
      quiet(() => {
        const results = claimed.map((c, i) =>
          i < red
            ? { branch: c.branch, status: 'GATE_FAILED', sha: c.sha }
            : { branch: c.branch, status: 'MERGED', sha: (i + 1).toString(16).padStart(40, 'e') },
        )
        return applyBatchResults(claimed, results, { file, mainSha: MAIN })
      }),
    stored: () => JSON.parse(readFileSync(file, 'utf8')) as Row & { entries: Row[] },
  }
}

for (const nonKernel of [true, false])
  test(`eight waiting after a failed batch are one claim of eight (nonKernel=${nonKernel})`, t => {
    const f = train(
      t,
      [...landed(40), ...waiting('w', 16)].map(r => ({ ...r, nonKernel })),
    )
    const first = f.claim()
    assert.equal(first.length, 8)
    assert.equal(f.settle(first, 2).failed.length, 2)
    assert.equal(f.claim().length, 8)
    assert.match(
      f.lines.join(''),
      /BATCH_SIZE lane=\w+ p=0\.96 samples=48 n=8 passRate=8 queued=8 ceiling=8 slots=4 band=none\n/,
    )
  })

test('the measured pass rate still bounds the claim, and the operator band still overrides it', t => {
  const red = { state: 'failed', status: 'GATE_FAILED', attempts: 1 }
  const rows = [...landed(8), ...waiting('red', 2, red), ...waiting('w', 10)]
  assert.equal(train(t, rows).claim().length, 4, 'p = 0.8')
  assert.equal(train(t, rows, { batchBand: { min: 6, max: 7 } }).claim().length, 6)
  const green = [...landed(8), ...waiting('w', 10)]
  assert.equal(train(t, green, { batchBand: { min: 1, max: 3 } }).claim().length, 3)
  assert.equal(train(t, green, { batchBand: { min: 9, max: 12 } }).claim().length, 8, 'ceiling')
})

test('two container changes and six others are one claim of eight, oldest first', t => {
  const rows = waiting('w', 8).map((r, i) => ({ ...r, needsDocker: i === 1 || i === 4 }))
  const f = train(t, rows)
  assert.deepEqual(f.names(), ['w1', 'w2', 'w3', 'w4', 'w5', 'w6', 'w7', 'w8'])
})

const KERNEL = { nonKernel: false }

for (const [what, odd, rest] of [
  ['a kernel branch', KERNEL, {}],
  ['a branch among kernel ones', {}, KERNEL],
  ['a full-suite branch among scoped ones', { gateLane: 'full' }, { gateLane: 'scoped' }],
] as const)
  test(`${what} and four others of its priority are one claim of five, oldest first`, t => {
    const f = train(
      t,
      waiting('w', 5).map((r, i) => ({ ...r, ...(i === 2 ? odd : rest) })),
    )
    assert.deepEqual(f.names(), ['w1', 'w2', 'w3', 'w4', 'w5'])
    assert.match(f.lines.join(''), /BATCH_SIZE lane=rest /)
  })

test('a higher priority still leads a mixed claim, whichever branch is the kernel one', t => {
  for (const [low, high] of [
    [KERNEL, {}],
    [{}, KERNEL],
  ] as const) {
    const rows = [...waiting('w', 2, low), ...waiting('high', 1, { ...high, priority: 'high' })]
    assert.deepEqual(train(t, rows).names(), ['high1', 'w1', 'w2'])
  }
})

test('kernel and other branches share one measured pass rate; critical ones keep their own', t => {
  const failed = { state: 'failed', status: 'GATE_FAILED', attempts: 1 }
  const rows = [...landed(8), ...waiting('red', 2, { ...failed, ...KERNEL }), ...waiting('w', 10)]
  const f = train(t, rows)
  assert.equal(f.claim().length, 4, 'p = 0.8')
  assert.match(f.lines.join(''), /BATCH_SIZE lane=rest p=0\.80 samples=10 /)
  const critical = { priority: 'critical', laneAdmission: null }
  const p0 = train(t, [...rows, ...waiting('crit', 1, critical)])
  p0.claim()
  assert.match(p0.lines.join(''), /BATCH_SIZE lane=critical p=none samples=0 /)
})

test('a queue file with the removed fields is read without error; the next write drops them', t => {
  const old = {
    ...{ batchSize: 1, kernelBatchSize: 'broken' },
    ...{ consecutiveNonKernelSweeps: 2, consecutiveFullSweeps: 'broken' },
  }
  const rows = waiting('w', 8).map((r, i) => ({
    ...{ ...r, needsDocker: i % 2 === 0, nonKernel: i % 2 === 0 },
    gateLane: ['full', 'scoped', null, 'broken'][i % 4],
  }))
  const f = train(t, rows, old)
  const before = readFileSync(f.file, 'utf8')
  assert.equal(readQueue(f.file).entries.length, 8)
  assert.equal(readFileSync(f.file, 'utf8'), before, 'a read writes nothing')
  assert.equal(f.claim().length, 8)
  const q = f.stored()
  for (const key of Object.keys(old)) assert.ok(!(key in q), key)
  assert.ok(q.entries.every(e => !('needsDocker' in e) && !('gateLane' in e)))
})

test('what a claim still keeps apart: isolated tickets and the critical lane', t => {
  const unverified = { preEnqueue: { kind: 'unverified', diagnostic: 'timed out' } }
  const failedRow = {
    ...{ cause: { kind: 'repair' }, prevState: 'failed', prevStatus: 'GATE_FAILED' },
    ...{ prevSha: 'a'.repeat(40), at: new Date(NOW - 60_000).toISOString() },
  }
  for (const alone of [unverified, { requeues: [failedRow, failedRow] }])
    assert.deepEqual(train(t, [...waiting('solo', 1, alone), ...waiting('w', 3)]).names(), [
      'solo1',
    ])

  const critical = { priority: 'critical', laneAdmission: null }
  const p0 = train(t, [...waiting('w', 2), ...waiting('crit', 1, critical)])
  assert.deepEqual(p0.names(), ['crit1', 'w1', 'w2'])
})
