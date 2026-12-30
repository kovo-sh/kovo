/**
 * The TP-to-clean-twin monotonicity sweep on the untouched kernel, sharded by mutator family across the
 * `tests/kernel-clean-twin-fuzzer-families-shard-<k>.test.ts` files: every mutator point of the auto-discovered
 * registry over every confirmed corpus causal TP (`evaluateCausalProof` + `evaluateSnapshot`) and every host DB row
 * bracket seed rejects.
 *
 * Shard `k` of `FAMILY_SHARD_COUNT` owns every family whose registry position is `k` modulo the count, so a new family
 * lands in a shard with no list to edit. A stride, not contiguous ranges: nearly all sweep time is in the first dozen
 * families (they apply to most seeds), which contiguous ranges would leave in one file. A family is never split, so a
 * shard judges alone whether its mutators reach a seed. `tests/kernel-clean-twin-fuzzer-families.test.ts` pins that the
 * shard files present are exactly 0..count-1 and together own the whole registry: to add a shard, copy a shard file to
 * the next index and raise the count.
 */
import assert from 'node:assert/strict'
import { basename } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  corpusCausalSeeds,
  DB_FRAME_EVALUATORS,
  dbFrameSeeds,
  evaluateEither,
  IN_MEMORY_EVALUATORS,
} from '../../scripts/lib/clean-twin-corpus-seeds.mts'
import {
  chainsOf,
  monotonicityPoints,
  monotonicitySweep,
  type MonotonicityPoint,
} from '../../scripts/lib/clean-twin-monotonicity.mts'
import {
  CLEAN_TWIN_MUTATORS,
  mutatorCategoryOf,
  type MutatorName,
  type R305Family,
} from '../../scripts/lib/clean-twin-mutator.mts'

/** Shard test files: `kernel-clean-twin-fuzzer-families-shard-<k>.test.ts`, `k` a decimal index. */
export const FAMILY_SHARD_FILE =
  /^kernel-clean-twin-fuzzer-families-shard-(0|[1-9][0-9]*)\.test\.ts$/

/** How many shard files there are (the partition pin requires exactly 0..N-1). */
export const FAMILY_SHARD_COUNT = 4

/**
 * Families A–L, the scope of the synthetic-shape meta-tests (`tests/kernel-clean-twin-r305-mutators.test.ts`) and of
 * the sweep's reach pin.
 */
export const SHAPE_FAMILIES = [
  'r305_a_prior_grant',
  'r305_b_uri_reference',
  'r305_c_wire_envelope',
  'r305_d_session_atom',
  'r305_e_temporal_revocation',
  'r305_f_pre_creation_shadow',
  'r305_g_op_key_disclosure',
  'r305_h_db_grant_frontier',
  'r305_i_query_diff_request_plane',
  'r305_j_probe_capability_plane',
  'r305_k_lattice_veto_polarity',
  'r305_l_proto_key_reading',
] as const satisfies readonly R305Family[]

/** The Family A–L mutator names, in registry order. */
export const shapeMutatorNames = (): MutatorName[] => [
  ...new Set(
    CLEAN_TWIN_MUTATORS.map(m => m.name).filter(n =>
      (SHAPE_FAMILIES as readonly string[]).includes(mutatorCategoryOf(n)),
    ),
  ),
]

/**
 * The Family A–L mutators no sweep seed reaches, in registry order. No recorded corpus or DB bracket seed carries a
 * temporal-revocation effect witness yet (synthetic REV only), nor a `query_differential` round (Family I runs on the
 * real kernel in the adapter's request-plane binding test), nor an `exported_artifact_read` round (Family J runs on the
 * real kernel over the KU4 fixture of kernel-clean-twin-r305-mutators.test.ts), nor a tenancy oracle input (Family L runs
 * on the real kernel over the sibling-write-slot TP in tenancy-handle-veto-proto-key-slot.test.ts), nor a
 * `mixed_op_race` input (the codec-envelope Family C mutator runs on the real kernel over the corpus race TP in
 * protocol-state-mixed-race-codec-refusal-credit.test.ts), nor a `serial_twin_race` input (the multi-status Family C
 * mutator runs on the real kernel over the corpus serial-twin TPs in protocol-state-helpers-serial-twin-207-veto.test.ts).
 */
export const UNREACHED_SHAPE_MUTATORS: readonly MutatorName[] = [
  'swapRevocationEffectArmToWriteOrSibling',
  'splitQueryDiffFalseArmsOffSlot',
  'injectProbeHandedOutCapability',
  'voidExportedArtifactControl',
  'refuseRedemptionInCodecEnvelope',
  'admitSerialTwinInMultiStatus',
  'injectRequiredRoleHolderBelowActor',
  'hideSiblingMintDiscriminatorInProtoKey',
]

/** Every registered family, in registry order. */
const FAMILIES = [...new Set(CLEAN_TWIN_MUTATORS.map(m => mutatorCategoryOf(m.name)))]

/** The shard owning mutator `name`: its family's registry position modulo the shard count. */
const shardOf = (name: MutatorName): number =>
  FAMILIES.indexOf(mutatorCategoryOf(name)) % FAMILY_SHARD_COUNT

/** Every sweep point (mutator at one parameter point) shard `shard` owns. */
export const shardPoints = (shard: number): MonotonicityPoint[] =>
  monotonicityPoints().filter(p => shardOf(p.mutator) === shard)

/** Register the sweep of the shard file `shardFileUrl`. */
export function defineCleanTwinFamilyShard(shardFileUrl: string): void {
  const file = basename(fileURLToPath(shardFileUrl))
  const shard = Number(FAMILY_SHARD_FILE.exec(file)?.[1] ?? Number.NaN)
  test(`real kernel, family shard ${shard} / ${FAMILY_SHARD_COUNT}: every point over every confirmed corpus TP and DB bracket seed rejects (0 FP)`, () => {
    const points = shardPoints(shard)
    assert.ok(points.length > 0, `${file} owns no mutator family`)
    const chains = chainsOf(points, 1)
    const corpus = corpusCausalSeeds()
    assert.ok(corpus.length > 0, 'no corpus causal seeds')
    const causal = monotonicitySweep(corpus, s => evaluateEither(s, IN_MEMORY_EVALUATORS), chains)
    assert.deepEqual(causal.skippedBaselines, [])
    assert.deepEqual(causal.violations, [])
    assert.ok(causal.checked > 0, 'vacuous corpus sweep')
    const db = monotonicitySweep(
      dbFrameSeeds().map(m => ({ fixture: m.seed, subject: m.subject })),
      s => evaluateEither(s, DB_FRAME_EVALUATORS),
      chains,
    )
    assert.deepEqual(db.skippedBaselines, [])
    assert.deepEqual(db.violations, [])
    const reached = new Set([
      ...Object.keys(causal.checkedByMutator),
      ...Object.keys(db.checkedByMutator),
    ])
    const mine = (n: MutatorName): boolean => shardOf(n) === shard
    assert.deepEqual(
      shapeMutatorNames().filter(n => mine(n) && !reached.has(n)),
      UNREACHED_SHAPE_MUTATORS.filter(mine),
    )
  })
}
