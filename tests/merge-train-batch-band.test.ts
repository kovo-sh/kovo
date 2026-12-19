/**
 * Operator batch band (scripts/lib/merge-train-batch-size.mts `batchBand`, set via the merge-train-queue.mjs
 * `batch-band` verb): every claim holds between band.min and band.max tickets, overriding the pass-rate bound, with
 * the solo-capacity ceiling still winning; no band leaves sizing unchanged; a malformed band throws. Hermetic temp
 * queue files, injected clock, and a real `merge-train-queue.mjs batch-band` process round trip.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  applyBatchBand,
  formatBatchSizeLine,
  parseBatchBand,
  sizeReadyBatch,
} from '../scripts/lib/merge-train-batch-size.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LIB = join(REPO_ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')
const q = await import(pathToFileURL(LIB).href)

const NOW = Date.parse('2026-12-15T08:30:00.000Z')
const MIN = 60_000
const iso = (msAgo: number) => new Date(NOW - msAgo).toISOString()
const sha = (i: number) => i.toString(16).padStart(40, '0')

const settled = (i: number, status: string, priority: string) => ({
  branch: `agents/hist-${i}`,
  sha: sha(1000 + i),
  priority,
  state: status === 'MERGED' ? 'landed' : 'failed',
  status,
  attempts: 1,
  updatedAt: iso(5 * MIN),
  failure: null,
})
/** p = 3/11 ~= 0.27 in `priority`'s lane: ejection-aware pass-rate bound 1. */
const history = (priority: string) => [
  ...Array.from({ length: 3 }, (_, i) => settled(i, 'MERGED', priority)),
  ...Array.from({ length: 8 }, (_, i) => settled(3 + i, 'GATE_FAILED', priority)),
]
const queued = (i: number, priority: string) => ({
  branch: `agents/q-${String(i).padStart(2, '0')}`,
  sha: sha(i + 1),
  stream: `q-${i}`,
  priority,
  state: 'queued',
  attempts: 0,
  enqueuedAt: iso(30 * MIN - i * 1000),
  updatedAt: iso(30 * MIN - i * 1000),
  status: null,
  failure: null,
})

function stateDir(t: TestContext) {
  const dir = seedThisHostTrainRecord(mkdtempSync(join(tmpdir(), 'kovo-batch-band-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return { dir, file: join(dir, 'merge-train-queue.json') }
}

function cli(dir: string, args: string[]) {
  return spawnSync(process.execPath, [LIB, ...args], {
    encoding: 'utf8',
    env: { ...process.env, KOVO_STATE_DIR: dir, KOVO_GATE_STATE_DIR: '', NODE_TEST_CONTEXT: '' },
  })
}

describe('merge-train operator batch band', () => {
  test('band clamps the pass-rate bound up, adaptive down, and yields to the ceiling', () => {
    const band = { min: 4, max: 6 }
    const crit = sizeReadyBatch(
      { entries: history('critical'), batchBand: band },
      4,
      NOW,
      'critical',
    )
    assert.equal(crit.passRate, 1)
    assert.equal(crit.n, 4, 'pass-rate bound 1 raised to band.min')
    assert.match(
      formatBatchSizeLine(crit, 4, 9),
      / passRate=1 queued=9 ceiling=8 slots=4 band=4-6$/,
    )
    const big = sizeReadyBatch({ entries: [], batchSize: 10, batchBand: band }, 4, NOW, 'rest')
    assert.deepEqual(
      [big.adaptive, big.ceiling, big.n],
      [8, 8, 6],
      'adaptive 10 / ceiling 8 -> band.max',
    )
    const tiny = sizeReadyBatch({ entries: [], batchBand: band }, 1, NOW, 'rest')
    assert.deepEqual([tiny.ceiling, tiny.n], [2, 2], 'ceiling below band.min wins')
  })

  test('ceiling 3 caps the band; no band leaves sizing unchanged', () => {
    // Ceilings are SOLO_ROUNDS_BUDGET x slots (even): the odd ceiling is pinned on the clamp itself.
    assert.equal(applyBatchBand(2, { min: 4, max: 6 }, 3), 3)
    assert.equal(applyBatchBand(5, { min: 4, max: 6 }, 8), 5)
    assert.equal(applyBatchBand(2, null, 8), 2)
    const plain = sizeReadyBatch({ entries: history('critical') }, 4, NOW, 'critical')
    assert.equal(plain.band, null)
    assert.equal(plain.n, 1)
    assert.match(formatBatchSizeLine(plain, 1, 9), / band=none$/)
  })

  test('malformed band throws (no silent fallback)', () => {
    for (const batchBand of [
      { min: 0, max: 6 },
      { min: 7, max: 6 },
      { min: 4 },
      { min: 4.5, max: 6 },
      'x',
      5,
    ]) {
      assert.throws(
        () => sizeReadyBatch({ entries: [], batchBand }, 4, NOW, 'rest'),
        /illegal batchBand/,
      )
    }
    assert.deepEqual(parseBatchBand(4, 6), { min: 4, max: 6 })
  })

  test('real process: batch-band set / clear round-trips on a temp queue file and sizes the claim', t => {
    const { dir, file } = stateDir(t)
    const entries = [
      ...history('critical'),
      ...Array.from({ length: 9 }, (_, i) => queued(i, 'critical')),
    ]
    writeFileSync(file, `${JSON.stringify({ schema: q.QUEUE_SCHEMA, updatedAt: null, entries })}\n`)
    const set = cli(dir, ['batch-band', '--min', '4', '--max', '6'])
    assert.equal(set.status, 0, set.stderr)
    assert.equal(set.stdout, 'BATCH_BAND min=4 max=6\n')
    assert.deepEqual(JSON.parse(readFileSync(file, 'utf8')).batchBand, { min: 4, max: 6 })
    const claimed = q.dequeueReadyBatch({ file, now: () => NOW, soloSlots: 4 }) as unknown[]
    assert.equal(claimed.length, 4, 'critical lane at p = 0.73 claims band.min')
    const bad = cli(dir, ['batch-band', '--min', '7', '--max', '6'])
    assert.equal(bad.status, 1)
    assert.match(bad.stderr, /illegal batchBand/)
    assert.equal(cli(dir, ['batch-band', '--min', '4']).status, 2, 'usage')
    const clear = cli(dir, ['batch-band', '--clear'])
    assert.equal(clear.status, 0, clear.stderr)
    assert.equal(clear.stdout, 'BATCH_BAND cleared\n')
    assert.equal('batchBand' in JSON.parse(readFileSync(file, 'utf8')), false)
  })
})
