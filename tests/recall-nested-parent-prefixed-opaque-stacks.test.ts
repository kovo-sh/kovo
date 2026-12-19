/**
 * Multi-hop nested parent path stacked under opaque `rec_<base64url>` ids: recall pin (C103 family
 * `(canary_provenance_tainted, kernel)`).
 *
 * The C103 fuzzer daemon reported `multi_hop_nested_parent_path+prefixed_opaque_record_id` flipping the int-seq
 * write seed `84ed884fbfcd7c4c` to `canary_provenance_tainted` (main `67bde4c0c6be`). The cell did not reproduce on
 * that commit or on its successors (single-cell CLI runs and in-process repeats all confirm). Taint fires only when a
 * request other than the create / anchor / probe carries a >= 12-char window of the victim canary; the round's other
 * `kovo_tc_` carrier (the anonymous probe replay with the `mutationCanary`) is window-disjoint by the host mint. This
 * suite pins the cell over the real seam pool -> broker -> prove host -> untouched kernel so a regression in the
 * nested-path / opaque-id wire path fails fast: the vuln twin confirms, the clean twin stays rejected (0 clean-twin FP).
 */
import assert from 'node:assert/strict'
import { after, before, describe, test } from 'node:test'

import { applyMatrixEnv } from './helpers/quirk-kit/matrix-runner.ts'
import { createSeamPool, type SeamPool } from './helpers/quirk-kit/seam-pool.ts'
import { loadExpandedRecallSeeds } from './helpers/tp-scenarios/recall-fuzzer-seeds.ts'
import { fuzzRecallKillers, parseMutation } from './helpers/tp-scenarios/recall-killer-mutators.ts'

const SEED = '84ed884fbfcd7c4c'
const STACKS = ['multi_hop_nested_parent_path+prefixed_opaque_record_id'].map(parseMutation)

describe('nested parent path + prefixed opaque id keeps recall (loopback, untouched kernel)', () => {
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
