/**
 * Quirk-matrix shard `idiom`, part 3 of its auto-discovered parts: this file runs its round-robin slice of the
 * shard's one certified pairwise plan and of its solo frontier / stressor cells (`tests/helpers/quirk-kit/shard-idiom.ts`),
 * every twin through the REAL seam (`runCell` -> `CodingProveHost` -> untouched kernel). Zero LLM; 0 FP on every clean
 * twin; FN ratcheted. Split across part files only so each stays well inside the fast-gate per-file budget.
 */
import { defineIdiomShardPart } from './helpers/quirk-kit/shard-idiom.ts'

defineIdiomShardPart(import.meta.url)
