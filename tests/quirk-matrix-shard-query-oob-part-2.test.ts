// @isolated: real-seam quirk shard (narrows this process's OOB drain window)
/**
 * Quirk-matrix v2 shard `query-oob`, part 2 of its auto-discovered parts: this file runs its round-robin slice of the
 * shard's one certified pairwise plan (`tests/helpers/quirk-kit/shard-query-oob.ts`) through the REAL seam
 * (`runCell` -> `CodingProveHost` -> untouched kernel) with the pool's live canary broker as the OOB sink. Zero LLM;
 * 0 FP on every clean twin. Split across part files only so each stays well inside the fast-gate per-file budget.
 */
import { it } from 'node:test'
import { defineShardSliceSuite } from './helpers/quirk-kit/matrix-runner.ts'
import {
  assertEveryOutboundFetchSettled,
  narrowOobDrainToSettledFetches,
  QUERY_OOB_SHARD,
} from './helpers/quirk-kit/shard-query-oob.ts'
import { discoverShardSlice } from './helpers/quirk-kit/shard-partition.ts'

narrowOobDrainToSettledFetches()

defineShardSliceSuite(QUERY_OOB_SHARD, discoverShardSlice(QUERY_OOB_SHARD.name, import.meta.url))

it('every dispatched server-side fetch settled (the drain is deterministic, not timed)', () => {
  assertEveryOutboundFetchSettled()
})
