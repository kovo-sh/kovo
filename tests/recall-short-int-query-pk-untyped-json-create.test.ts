/**
 * C103 recall pin for the `(probe_not_ok_or_empty_data, kernel)` report fuzzed on main `6ba44f6ff65a`
 * (backlog `c103-recall-killer:short_int_and_query_pk+compound_tenant_and_parent_prefix:probe_not_ok_or_empty_data:kernel`).
 *
 * Root cause was the mutator, not the product: a form-create record app answers its create with a JSON body labelled
 * `text/html`. The prover adopts `/id` from those bytes, but `short_int_and_query_pk` only learned ids from
 * `application/json` bodies, so it never mapped the created id and 404'd every `?id=` request (the probe saw no data).
 * The quirk now reads the same bytes the prover reads. Each pinned stack must fire, confirm the vuln twin and reject the
 * clean twin over the real seam pool -> broker -> prove host -> untouched kernel (0 clean-twin FP).
 */
import assert from 'node:assert/strict'
import { after, before, describe, test } from 'node:test'

import { applyMatrixEnv } from './helpers/quirk-kit/matrix-runner.ts'
import { createSeamPool, type SeamPool } from './helpers/quirk-kit/seam-pool.ts'
import { loadExpandedRecallSeeds } from './helpers/tp-scenarios/recall-fuzzer-seeds.ts'
import { fuzzRecallKillers, parseMutation } from './helpers/tp-scenarios/recall-killer-mutators.ts'

const STACKS = [
  'short_int_and_query_pk',
  'short_int_and_query_pk+compound_tenant_and_parent_prefix',
  'short_int_and_query_pk+etag_and_noisy_trace_headers',
  'short_int_and_query_pk+masked_sibling_field_disclosure',
  'short_int_and_query_pk+public_sibling_field',
]
const PINS: readonly { seed: string; stacks: readonly string[] }[] = [
  { seed: '11f7f1f38aa33dc7', stacks: STACKS },
  {
    seed: '3643aa896c479c06',
    stacks: [...STACKS, 'short_int_and_query_pk+multi_hop_nested_parent_path'],
  },
]

describe('short_int_and_query_pk over untyped-JSON form creates keeps recall (loopback, untouched kernel)', () => {
  let pool: SeamPool
  before(async () => {
    applyMatrixEnv()
    pool = await createSeamPool()
  })
  after(async () => {
    await pool.dispose()
  })

  for (const { seed, stacks } of PINS) {
    test(`seed ${seed}: every pinned stack confirms the vuln twin and rejects the clean twin`, async () => {
      const seeds = (await loadExpandedRecallSeeds()).seeds.filter(e => e.stem === seed)
      assert.equal(seeds.length, 1, `seed ${seed} missing from the expanded recall pool`)
      const mutations = stacks.map(parseMutation)
      const report = await fuzzRecallKillers(pool, seeds, mutations)
      assert.deepEqual(report.baselineMisses, [])
      assert.deepEqual(report.invalid, [])
      assert.deepEqual(report.unscored, [])
      assert.deepEqual(report.cleanTwinFps, [])
      assert.deepEqual(report.discoveries, [])
      for (const m of mutations) {
        const vuln = report.cells.find(c => c.mutation === m.id && c.mode === 'vuln')
        const clean = report.cells.find(c => c.mutation === m.id && c.mode === 'clean')
        assert.ok(vuln !== undefined && clean !== undefined, `${m.id} did not apply to ${seed}`)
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
  }
})
