/**
 * DJ-PROVE S4: cross-oracle 0 / N false-positive parity pin of the universal `kovo-run --prove`: the variant index and
 * the shard partition. The replay itself (every FP corpus fixture x every variant through the REAL `CodingProveHost`)
 * runs in the `tests/dj-prove-cross-oracle-parity-shard-<k>.test.ts` files (k < SHARD_COUNT)
 * (`tests/helpers/dj-prove-cross-oracle-parity.ts`); this file pins that together they replay every FP fixture exactly
 * once under every variant, and that every kernel v8 family candidate (`GENERATED_CANDIDATE_ROLE_SLOTS`) settles its own
 * FP family fixtures, marked from their `v8OracleInput.rawInput` role fields, at 0 FP (never vacuously).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  GENERATED_CANDIDATE_ROLE_SLOTS,
  GENERATED_ROUTE_CAN_SETTLE,
} from '../src/server/verify/coding-prove/oracles/generated-oracle-specs.ts'
import {
  admittedCandidates,
  CELL_COUNT,
  discoverShardIndices,
  loadFpFixtures,
  replayRound,
  SHARD_COUNT,
  shardCells,
  v8CandidateArms,
  VARIANTS,
} from './helpers/dj-prove-cross-oracle-parity.ts'

/** Every FP corpus fixture, read once for all pins of this file. */
const corpus = loadFpFixtures(() => true)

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
    Array.from({ length: SHARD_COUNT }, (_, i) => i),
    `shard files must be exactly 0..SHARD_COUNT-1 (${SHARD_COUNT}): a gap drops the fixtures hashing to it; ` +
      'after adding or deleting a shard file, set SHARD_COUNT in tests/helpers/dj-prove-cross-oracle-parity.ts',
  )
  const owned = new Map<string, number>()
  const perCell = new Map<number, number>()
  for (const shard of indices)
    for (const { cell, own } of shardCells(shard, corpus)) {
      assert.equal(perCell.get(cell), undefined, `cell ${cell} runs in two shard files`)
      perCell.set(cell, own.length)
      for (const fx of own) {
        assert.equal(owned.get(fx.id), undefined, `${fx.id} owned by two shards`)
        owned.set(fx.id, shard)
      }
    }
  assert.ok(corpus.length > 0, 'no FP corpus fixture')
  assert.deepEqual(new Set(owned.keys()), new Set(corpus.map(f => f.fixture.id)))
  // Every cell (the unit of non-vacuity) runs exactly once: a SHARD_COUNT not dividing CELL_COUNT drops fixtures above.
  assert.deepEqual(
    [...perCell.keys()].sort((a, b) => a - b),
    Array.from({ length: CELL_COUNT }, (_, i) => i),
  )
  assert.deepEqual(
    [...perCell].flatMap(([cell, n]) => (n === 0 ? [cell] : [])),
    [],
    'empty cells (fewer FP fixtures than cells)',
  )
})

// Every v8 family candidate settles its own FP family fixtures (arms from `v8OracleInput.rawInput`): 0 FP, non-vacuous.
for (const family of Object.keys(GENERATED_CANDIDATE_ROLE_SLOTS))
  test(`${family}: its rawInput-marked FP corpus fixtures settle through the candidate at 0 FP`, async t => {
    const own = corpus
      .map(f => f.fixture)
      .filter(fx => fx.composite?.v8OracleInput?.family === family && v8CandidateArms(fx) !== null)
    assert.ok(own.length > 0, `${family}: no FP fixture marks its role fields`)
    const rows = []
    for (const fx of own) rows.push(await replayRound(fx, VARIANTS[0]!))
    const fp = rows.filter(
      r =>
        r.confirmed ||
        r.universal.some(
          c =>
            c.startsWith('coding_prove.universal.settled.') ||
            c.endsWith('.ambiguous_multi_oracle'),
        ),
    )
    assert.deepEqual(
      fp.map(r => `${r.id}: ${r.reasonCode}`),
      [],
      `${family}: FP corpus transcripts confirmed`,
    )
    const settled = rows.filter(r => r.settledCandidates.includes(family))
    assert.ok(
      settled.length > 0,
      `${family}: settled none of its ${rows.length} rawInput-marked FP fixtures`,
    )
    // Settled means the candidate's own kernel path judged its role fields and rejected with its own reason.
    for (const r of settled) {
      assert.match(r.candidateReasons[family] ?? '', /^[a-z][a-z0-9_]+$/, r.id)
      // A host prerequisite (an unstamped replay clock) is not a judgement of the family's role fields.
      assert.notEqual(r.candidateReasons[family], 'host_clock_unplaced', r.id)
    }
    t.diagnostic(
      `${family}: 0 / ${rows.length} FP; settled ${settled.length}: ` +
        settled.map(r => `${r.id} (${r.candidateReasons[family]})`).join(', '),
    )
  })
