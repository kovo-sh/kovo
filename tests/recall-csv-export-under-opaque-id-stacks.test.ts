/**
 * C103 recall pin for `c103-recall-killer:csv_export_body+prefixed_opaque_record_id:probe_target_object_mismatch:kernel`
 * (`recall-8add9ed443`, family `(probe_target_object_mismatch, kernel)`).
 *
 * Cause (fixture fidelity, not the kernel): stacked over the CSV export layer, `prefixed_opaque_record_id` dressed the
 * record URL (`/api/records/rec_<base64url>`) but left the `text/csv` readback naming the record by its bare real id.
 * No wire fact links the two names, so the untouched kernel rightly refused to bind the probe target. The mutator now
 * dresses CSV data cells too, so the composed app names one record one way everywhere. Real seam pool -> broker ->
 * prove host -> untouched kernel: the vuln twin confirms, the clean twin stays rejected (0 clean-twin FP).
 */
import assert from 'node:assert/strict'
import { after, before, describe, test } from 'node:test'

import { createSeamPool, type SeamPool } from './helpers/quirk-kit/seam-pool.ts'
import { loadExpandedRecallSeeds } from './helpers/tp-scenarios/recall-fuzzer-seeds.ts'
import { fuzzRecallKillers, parseMutation } from './helpers/tp-scenarios/recall-killer-mutators.ts'

const SEEDS = ['009ac57cb69e9e71', '05474dae757a4116']
const STACKS = ['csv_export_body+prefixed_opaque_record_id'].map(parseMutation)

describe('CSV export bodies under opaque record ids keep recall (loopback, untouched kernel)', () => {
  let pool: SeamPool
  before(async () => {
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
