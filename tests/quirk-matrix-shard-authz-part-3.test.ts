// @isolated: real-seam quirk shard (one seam pool + matrix env per process)
/**
 * Quirk-matrix v2 shard `authz`, part 3 of its auto-discovered parts: this file runs its round-robin slice of the
 * shard's one certified pairwise plan (`tests/helpers/quirk-kit/shard-authz.ts`), every twin through the REAL seam
 * (`runCell` -> `CodingProveHost` -> untouched kernel). Zero LLM; 0 FP on every clean twin; FN ratcheted. Split
 * across part files only so each stays well inside the fast-gate per-file budget.
 */
import { defineShardSliceSuite } from './helpers/quirk-kit/matrix-runner.ts'
import { discoverShardSlice } from './helpers/quirk-kit/shard-partition.ts'
import { AUTHZ_SHARD } from './helpers/quirk-kit/shard-authz.ts'

defineShardSliceSuite(AUTHZ_SHARD, discoverShardSlice(AUTHZ_SHARD.name, import.meta.url))
