/**
 * The real-kernel clean-twin monotonicity sweep, one shard: the mutator families whose registry position falls on this
 * file's index, over every corpus TP and DB bracket seed (tests/helpers/clean-twin-family-shards.ts).
 */
import { defineCleanTwinFamilyShard } from './helpers/clean-twin-family-shards.ts'

defineCleanTwinFamilyShard(import.meta.url)
