/**
 * The shard partition of the real-kernel clean-twin sweep (`tests/helpers/clean-twin-family-shards.ts`): the
 * `kernel-clean-twin-fuzzer-families-shard-<k>.test.ts` files present sweep every mutator point of the auto-discovered
 * registry exactly once, and their reach pins add up to the whole one.
 */
import assert from 'node:assert/strict'
import { readdirSync } from 'node:fs'
import { test } from 'node:test'

import { CLEAN_TWIN_MUTATORS, mutatorLabel } from '../scripts/lib/clean-twin-mutator.mts'
import {
  FAMILY_SHARD_COUNT,
  FAMILY_SHARD_FILE,
  shapeMutatorNames,
  shardPoints,
  UNREACHED_SHAPE_MUTATORS,
} from './helpers/clean-twin-family-shards.ts'

test('the shard files present own every registered mutator point exactly once, none of them empty', () => {
  const shards = readdirSync(import.meta.dirname)
    .flatMap(f => FAMILY_SHARD_FILE.exec(f)?.[1] ?? [])
    .map(Number)
    .sort((a, b) => a - b)
  assert.deepEqual(
    shards,
    Array.from({ length: FAMILY_SHARD_COUNT }, (_, k) => k),
    'shard files must be exactly 0..FAMILY_SHARD_COUNT-1: a gap drops the families it owns ' +
      '(tests/helpers/clean-twin-family-shards.ts)',
  )
  const owned = shards.map(k =>
    shardPoints(k).map(p => mutatorLabel({ name: p.mutator, variant: p.variant })),
  )
  for (const [k, labels] of owned.entries()) assert.ok(labels.length > 0, `shard ${k} is empty`)
  assert.deepEqual(owned.flat().sort(), CLEAN_TWIN_MUTATORS.map(mutatorLabel).sort())
})

test('every mutator the reach pin exempts is a registered Family A–L mutator', () => {
  const names = shapeMutatorNames()
  assert.deepEqual(
    names.filter(n => UNREACHED_SHAPE_MUTATORS.includes(n)),
    UNREACHED_SHAPE_MUTATORS,
  )
})
