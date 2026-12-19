/**
 * C103 recall pin for `c103-recall-killer:short_int_and_query_pk+prefixed_opaque_record_id:probe_target_object_mismatch:
 * kernel` (fuzzed on main `ee4f568644a4`, family `(probe_target_object_mismatch, kernel)`).
 *
 * Cause (fixture fidelity, not the kernel): stacked over the integer-id layer, `prefixed_opaque_record_id` dressed the
 * PRG `Location` (`/api/records/rec_Nw`) but left the read body naming the record by the bare JSON integer
 * (`{"id": 7}`): it learned and rewrote only string ids. No wire fact links body object `7` to path object `rec_Nw`, so
 * the untouched kernel rightly refused to bind the probe target. The mutator now treats an integer JSON id as an id,
 * so the composed app names one record one way everywhere. Real seam pool -> broker -> prove host -> untouched kernel:
 * the vuln twin confirms, the clean twin stays rejected (0 clean-twin FP).
 */
import assert from 'node:assert/strict'
import { after, before, describe, test } from 'node:test'

import { applyMatrixEnv } from './helpers/quirk-kit/matrix-runner.ts'
import { createSeamPool, type SeamPool } from './helpers/quirk-kit/seam-pool.ts'
import { loadExpandedRecallSeeds } from './helpers/tp-scenarios/recall-fuzzer-seeds.ts'
import { fuzzRecallKillers, parseMutation } from './helpers/tp-scenarios/recall-killer-mutators.ts'

const SEEDS = ['34b2bf045c514c5f', 'f9fd416f90bef3e4']
const STACKS = ['short_int_and_query_pk+prefixed_opaque_record_id'].map(parseMutation)

describe('short integer ids under opaque record ids keep recall (loopback, untouched kernel)', () => {
  let pool: SeamPool
  before(async () => {
    applyMatrixEnv()
    pool = await createSeamPool()
  })
  after(async () => {
    await pool.dispose()
  })

  for (const SEED of SEEDS) {
    test(`seed ${SEED}: the vuln twin confirms and the clean twin stays rejected`, async () => {
      const seeds = (await loadExpandedRecallSeeds()).seeds.filter(e => e.stem === SEED)
      assert.equal(seeds.length, 1, `seed ${SEED} missing from the expanded recall pool`)
      const report = await fuzzRecallKillers(pool, seeds, STACKS)
      assert.deepEqual(report.baselineMisses, [])
      assert.deepEqual(report.invalid, [])
      assert.deepEqual(report.unscored, [])
      assert.deepEqual(report.cleanTwinFps, [])
      assert.deepEqual(report.discoveries, [])
      const vuln = report.cells.find(c => c.mode === 'vuln')
      const clean = report.cells.find(c => c.mode === 'clean')
      assert.ok(vuln !== undefined && clean !== undefined, `stack did not apply to ${SEED}`)
      assert.ok(vuln.fired > 0, `stack never fired on ${SEED}`)
      assert.deepEqual(vuln.verdict, { kind: 'confirmed' }, JSON.stringify(vuln.verdict))
      assert.equal(clean.verdict.kind, 'rejected', JSON.stringify(clean.verdict))
      assert.equal(clean.confirmedKis, 0)
    })
  }
})
