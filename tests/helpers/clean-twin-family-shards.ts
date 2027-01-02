/**
 * The TP-to-clean-twin monotonicity sweep on the untouched kernel, sharded by mutator family into the test cases of
 * `tests/kernel-clean-twin-fuzzer-families.test.ts`: every mutator point of the auto-discovered registry over every
 * confirmed corpus causal TP (`evaluateCausalProof` + `evaluateSnapshot`) and every host DB row bracket seed rejects
 * (judged by `family-sweep-rig.ts`).
 *
 * Shard `k` of `FAMILY_SHARD_COUNT` owns every family whose registry position is `k` modulo the count, so a new family
 * lands in a shard with no list to edit. A family is never split, so a shard judges alone whether its mutators reach a
 * seed. One file runs every shard and pins the partition: loading the corpus costs a process as much as sweeping a shard,
 * and the shards share the verdicts of the seeds the corpus records twice.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  corpusCausalSeeds,
  DB_FRAME_EVALUATORS,
  dbFrameSeeds,
  evaluateEither,
} from '../../scripts/lib/clean-twin-corpus-seeds.mts'
import {
  chainsOf,
  monotonicityPoints,
  monotonicitySweep,
  type FpSkeleton,
  type MonotonicityPoint,
} from '../../scripts/lib/clean-twin-monotonicity.mts'
import {
  CLEAN_TWIN_MUTATORS,
  mutatorCategoryOf,
  type MutatorName,
  type R305Family,
} from '../../scripts/lib/clean-twin-mutator.mts'
import { createSweepJudge } from './family-sweep-rig.ts'

/** How many shards (test cases) the families are cut into. */
const FAMILY_SHARD_COUNT = 4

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
const shardPoints = (shard: number): MonotonicityPoint[] =>
  monotonicityPoints().filter(p => shardOf(p.mutator) === shard)

/**
 * A violation without its subject. Any violation fails the sweep, but `deepEqual` diffs what it is given: over the whole
 * kernel requests of a few hundred violations that diff takes 10 GB. These fields name the mutant to replay.
 */
const namedViolation = (v: FpSkeleton) => ({
  fixture: v.fixture,
  chain: v.chain,
  droppedExchanges: v.droppedExchanges,
})

/** Register every shard, over one corpus load and one judge. Returns the points each shard sweeps. */
export function defineCleanTwinFamilyShards(): readonly (readonly MonotonicityPoint[])[] {
  const judge = createSweepJudge()
  let loaded: ReturnType<typeof corpusCausalSeeds> | null = null
  return Array.from({ length: FAMILY_SHARD_COUNT }, (_, shard) => {
    const points = shardPoints(shard)
    test(`real kernel, family shard ${shard} / ${FAMILY_SHARD_COUNT}: every point over every confirmed corpus TP and DB bracket seed rejects (0 FP)`, () => {
      assert.ok(points.length > 0, `shard ${shard} owns no mutator family`)
      const corpus = (loaded ??= corpusCausalSeeds())
      assert.ok(corpus.length > 0, 'no corpus causal seeds')
      const causal = monotonicitySweep(corpus, judge.evaluate, chainsOf(judge.tagged(points), 1))
      assert.deepEqual(causal.skippedBaselines, [])
      assert.deepEqual(causal.violations.map(namedViolation), [])
      assert.ok(causal.checked > 0, 'vacuous corpus sweep')
      const db = monotonicitySweep(
        dbFrameSeeds().map(m => ({ fixture: m.seed, subject: m.subject })),
        s => evaluateEither(s, DB_FRAME_EVALUATORS),
        chainsOf(points, 1),
      )
      assert.deepEqual(db.skippedBaselines, [])
      assert.deepEqual(db.violations.map(namedViolation), [])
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
    return points
  })
}
