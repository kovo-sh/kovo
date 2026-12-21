/**
 * The clean-twin fuzzer's worker pool (`scripts/lib/clean-twin-worker-pool.mts`), structurally (no timing):
 * - world workers read the world tables they are shipped and never compute them: empty shipped baselines leave every
 *   world vacant although the corpus seeds confirm, and a one-mutator shipped applicable set stacks every world at
 *   depth 1 although the seeds admit deeper stacks;
 * - the fuzz lane on the pool is exactly one `fuzzCleanTwins` pass over the same fixtures;
 * - a job that throws rejects with `PoolJobThrew` (a deterministic fault, CLI exit 2) and its worker keeps serving;
 * - shard ranges tile `[0, count)` contiguously.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { after, test } from 'node:test'

import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject, runFuzzShards } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { fuzzCleanTwins } from '../scripts/lib/clean-twin-mutator.mts'
import { worldTables } from '../scripts/lib/clean-twin-property-fuzzer.mts'
import {
  createCleanTwinPool,
  PoolJobThrew,
  shardRanges,
} from '../scripts/lib/clean-twin-worker-pool.mts'

const REPO = resolve(import.meta.dirname, '..')
const pool = createCleanTwinPool(2)
after(() => pool.close())
const { causal } = loadAllCorpusSeeds(REPO)
const tables = worldTables(causal)
const job = { kind: 'worlds', fixtures: causal, seed: 7, from: 0, to: 200 } as const

test('the corpus admits worlds: seeds confirm and admit stacks deeper than one mutator', () => {
  assert.ok(tables.baselines.every(b => b.length > 0))
  assert.ok(tables.applicable.some(a => a.length > 1))
})

test('world workers read the shipped baselines and never compute them', async () => {
  const r = await pool.submit({
    ...job,
    tables: { ...tables, baselines: tables.baselines.map(() => []) },
  })
  assert.deepEqual({ applied: r.applied, vacant: r.vacant }, { applied: 0, vacant: 200 })
})

test('world workers read the shipped applicable sets and never compute them', async () => {
  const one = { ...tables, applicable: tables.applicable.map(a => a.slice(0, 1)) }
  const [full, single] = await Promise.all([
    pool.submit({ ...job, tables }),
    pool.submit({ ...job, tables: one }),
  ])
  assert.ok(full.depths[1]! + full.depths[2]! > 0, 'the real tables stack deeper worlds')
  assert.ok(single.applied > 0)
  assert.deepEqual(single.depths, [single.applied, 0, 0])
})

test('the fuzz lane on the pool is exactly one fuzzCleanTwins pass over the same fixtures', async () => {
  const fixtures = causal.slice(0, 5)
  assert.deepEqual(
    await runFuzzShards(pool, fixtures),
    fuzzCleanTwins(fixtures, evaluateFuzzSubject),
  )
})

test('a job that throws rejects PoolJobThrew and its worker keeps serving', async () => {
  const bad = {
    fixture: 'bad',
    subject: { kind: 'oracle_input', oracle: 'nope', input: {} },
  } as const
  await assert.rejects(pool.submit({ kind: 'fuzz', fixtures: [bad] }), (err: unknown) => {
    assert.ok(err instanceof PoolJobThrew)
    assert.match(err.message, /unsupported oracle-input oracle "nope"/)
    return true
  })
  const r = await pool.submit({ ...job, to: 10, tables })
  assert.equal(r.applied + r.vacant, 10)
})

test('shard ranges tile [0, count) contiguously', () => {
  assert.deepEqual(shardRanges(0, 2), [])
  for (const [count, workers] of [
    [67, 8],
    [10_000, 8],
    [3, 2],
  ] as const) {
    const ranges = shardRanges(count, workers)
    assert.equal(ranges[0]?.from, 0)
    assert.equal(ranges.at(-1)?.to, count)
    for (const [i, r] of ranges.entries()) {
      assert.ok(r.to > r.from)
      if (i > 0) assert.equal(r.from, ranges[i - 1]!.to)
    }
  }
})

test('a job that cannot be cloned to a worker rejects PoolJobThrew and leaves the pool serving', async () => {
  const unclonable = { fixture: 'fn', subject: { kind: 'kis', snapshot: () => null } } as const
  await assert.rejects(pool.submit({ kind: 'fuzz', fixtures: [unclonable] }), PoolJobThrew)
  const r = await pool.submit({ ...job, to: 10, tables })
  assert.equal(r.applied + r.vacant, 10)
})
