/**
 * The real-kernel clean-twin sweep (`tests/helpers/clean-twin-family-shards.ts`), and the pin of its partition: the shards
 * sweep every mutator point of the auto-discovered registry exactly once, and their reach pins add up to the whole one.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { CLEAN_TWIN_MUTATORS, mutatorLabel } from '../scripts/lib/clean-twin-mutator.mts'
import {
  defineCleanTwinFamilyShards,
  shapeMutatorNames,
  UNREACHED_SHAPE_MUTATORS,
} from './helpers/clean-twin-family-shards.ts'

const registered = defineCleanTwinFamilyShards()

test('the shards own every registered mutator point exactly once, none of them empty', () => {
  const owned = registered.map(points =>
    points.map(p => mutatorLabel({ name: p.mutator, variant: p.variant })),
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
