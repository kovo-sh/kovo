/**
 * DJ-PROVE S4: cross-oracle 0 / N false-positive parity pin of the universal `kovo-run --prove`: the variant index and
 * the shard partition. The replay itself (every FP corpus fixture x every variant through the REAL `CodingProveHost`)
 * runs in the auto-discovered `tests/dj-prove-cross-oracle-parity-shard-<k>.test.ts` files
 * (`tests/helpers/dj-prove-cross-oracle-parity.ts`); this file pins that together they replay every FP fixture exactly
 * once under every variant.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { GENERATED_ROUTE_CAN_SETTLE } from '../src/server/verify/coding-prove/oracles/generated-oracle-specs.ts'
import {
  admittedCandidates,
  type CorpusFixture,
  discoverShardIndices,
  loadFpFixtures,
  shardOf,
  VARIANTS,
} from './helpers/dj-prove-cross-oracle-parity.ts'

test('every universal variant admits only route rows of the generated candidate index', () => {
  assert.equal(VARIANTS[0]!.kind, 'none')
  assert.ok(VARIANTS.length > 1, 'no witness kind admits a candidate on a replayed round')
  for (const v of VARIANTS)
    for (const oracle of admittedCandidates(v))
      assert.ok(Object.hasOwn(GENERATED_ROUTE_CAN_SETTLE, oracle), oracle)
})

test('the shard files are contiguous and partition every FP corpus fixture into non-empty shards', () => {
  const indices = discoverShardIndices()
  assert.ok(indices.length > 0, 'no tests/dj-prove-cross-oracle-parity-shard-<k>.test.ts file')
  assert.deepEqual(
    indices,
    indices.map((_, i) => i),
    'shard indices must be exactly 0..N-1 (a gap would drop the fixtures hashing to it)',
  )
  const owned = new Map<string, number>()
  const perShard = indices.map(() => 0)
  for (const shard of indices) {
    const mine: readonly CorpusFixture[] = loadFpFixtures(f => shardOf(f, indices.length) === shard)
    perShard[shard] = mine.length
    for (const fx of mine) {
      assert.equal(owned.get(fx.id), undefined, `${fx.id} owned by two shards`)
      owned.set(fx.id, shard)
    }
  }
  const all = loadFpFixtures(() => true)
  assert.ok(all.length > 0, 'no FP corpus fixture')
  assert.deepEqual(new Set(owned.keys()), new Set(all.map(fx => fx.id)))
  assert.deepEqual(
    perShard.flatMap((n, shard) => (n === 0 ? [shard] : [])),
    [],
    'empty shards (fewer FP fixtures than shard files)',
  )
})
