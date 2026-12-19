/**
 * Opaque `rec_<base64url>` ids stacked with snake/camel key drift: recall pin (C103 family
 * `(canary_provenance_tainted, kernel)`).
 *
 * The C103 fuzzer daemon reported `prefixed_opaque_record_id+snake_camel_field_key_drift` flipping seed
 * `bab35ce302ef1521` to `canary_provenance_tainted` (main `38591668acfd`). The cell did not reproduce locally on
 * that commit or on its successors (single cell, the full pairwise sweep for the seed, and 300 in-process repeats all
 * confirm). This suite pins the cell over the real seam pool -> broker -> prove host -> untouched kernel so a
 * regression in the opaque-id / key-drift wire path fails fast: the vuln twin confirms, the clean twin stays
 * rejected (0 clean-twin FP).
 */
import assert from 'node:assert/strict'
import { after, before, describe, test } from 'node:test'

import { applyMatrixEnv } from './helpers/quirk-kit/matrix-runner.ts'
import { createSeamPool, type SeamPool } from './helpers/quirk-kit/seam-pool.ts'
import { loadExpandedRecallSeeds } from './helpers/tp-scenarios/recall-fuzzer-seeds.ts'
import { fuzzRecallKillers, parseMutation } from './helpers/tp-scenarios/recall-killer-mutators.ts'

const SEED = 'bab35ce302ef1521'
const STACKS = ['prefixed_opaque_record_id+snake_camel_field_key_drift'].map(parseMutation)

describe('prefixed opaque id + snake/camel key drift keeps recall (loopback, untouched kernel)', () => {
  let pool: SeamPool
  before(async () => {
    applyMatrixEnv()
    pool = await createSeamPool()
  })
  after(async () => {
    await pool.dispose()
  })

  test(`seed ${SEED}: vuln twin confirms, clean twin rejects`, async () => {
    const seeds = (await loadExpandedRecallSeeds()).seeds.filter(e => e.stem === SEED)
    assert.equal(seeds.length, 1, `seed ${SEED} missing from the expanded recall pool`)
    const report = await fuzzRecallKillers(pool, seeds, STACKS)
    assert.deepEqual(report.baselineMisses, [])
    assert.deepEqual(report.invalid, [])
    assert.deepEqual(report.unscored, [])
    assert.deepEqual(report.cleanTwinFps, [])
    assert.deepEqual(report.discoveries, [])
    for (const m of STACKS) {
      const vuln = report.cells.find(c => c.mutation === m.id && c.mode === 'vuln')
      const clean = report.cells.find(c => c.mutation === m.id && c.mode === 'clean')
      assert.ok(vuln !== undefined && clean !== undefined, `${m.id} did not apply to ${SEED}`)
      assert.ok(vuln.fired > 0, `${m.id} never fired`)
      assert.deepEqual(
        vuln.verdict,
        { kind: 'confirmed' },
        `${m.id} vuln: ${JSON.stringify(vuln.verdict)}`,
      )
      assert.equal(
        clean.verdict.kind,
        'rejected',
        `${m.id} clean: ${JSON.stringify(clean.verdict)}`,
      )
      assert.equal(clean.confirmedKis, 0)
    }
  })
})
