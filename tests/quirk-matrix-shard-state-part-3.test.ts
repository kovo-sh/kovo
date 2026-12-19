/**
 * Quirk-matrix v2 shard `state`, part 3 of its auto-discovered parts: this file runs its round-robin slice of the
 * shard's one certified pairwise plan (`tests/helpers/quirk-kit/shard-state.ts`), every twin through the REAL seam
 * (`runCell` -> `CodingProveHost` -> untouched kernel). Zero LLM; 0 FP on every clean twin; FN ratcheted. Split
 * across part files only so each stays well inside the fast-gate per-file budget.
 */
import { defineShardSliceSuite } from './helpers/quirk-kit/matrix-runner.ts'
import { discoverShardSlice } from './helpers/quirk-kit/shard-partition.ts'
import { STATE_SHARD } from './helpers/quirk-kit/shard-state.ts'

defineShardSliceSuite(STATE_SHARD, discoverShardSlice(STATE_SHARD.name, import.meta.url))
