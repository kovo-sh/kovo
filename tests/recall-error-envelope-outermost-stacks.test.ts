/**
 * C103 recall pin for the `(public_route_or_anon_canary_leak, kernel)` report fuzzed on main `6ba44f6ff65a`
 * (backlog `c103-recall-killer:graphql_200_errors_envelope+csv_export_body:public_route_or_anon_canary_leak:kernel`).
 *
 * Root cause was mutator composition, not the product: a `200` error envelope (`graphql_200_errors_envelope`,
 * `http200_error_envelope_with_trace_id`) composed INSIDE a read reshaper, so the reshaper took the anon control's
 * enveloped `403` for a successful read and re-dressed the denial as a CSV row / XML record / paginated item / record
 * with a `visibility: public` sibling, or (`http_204_no_content_write`) a `204` write ack. The anon control then served
 * a substantive `2xx`, and the kernel's public veto rightly failed closed. Error envelopes are now a declared
 * `error_envelope` layer that always composes outermost (a real gateway / error middleware wraps every serializer).
 * Each pinned stack must fire, confirm the vuln twin and reject the clean twin over the real seam pool -> broker ->
 * prove host -> untouched kernel (0 clean-twin FP).
 *
 * Write-seed stacks under a `200` error envelope sit on the DJ-K1 soft-200 write frontier and are pinned as the
 * fail-closed `missing_same_object_anon_control` rejection (`helpers/tp-scenarios/recall-soft-200-write-frontier.ts`).
 */
import assert from 'node:assert/strict'
import { after, before, describe, test } from 'node:test'

import { applyMatrixEnv } from './helpers/quirk-kit/matrix-runner.ts'
import { createSeamPool, type SeamPool } from './helpers/quirk-kit/seam-pool.ts'
import { loadExpandedRecallSeeds } from './helpers/tp-scenarios/recall-fuzzer-seeds.ts'
import { fuzzRecallKillers, parseMutation } from './helpers/tp-scenarios/recall-killer-mutators.ts'
import { assertPinnedRecall } from './helpers/tp-scenarios/recall-soft-200-write-frontier.ts'

const PINS: readonly { seed: string; stacks: readonly string[] }[] = [
  {
    seed: '08144ba0d6c0d439',
    stacks: [
      'graphql_200_errors_envelope+csv_export_body',
      'http200_error_envelope_with_trace_id+csv_export_body',
      'http200_error_envelope_with_trace_id+masked_sibling_field_disclosure',
      'http200_error_envelope_with_trace_id+nested_pagination_envelope',
      'http200_error_envelope_with_trace_id+public_sibling_field',
      'http200_error_envelope_with_trace_id+top_level_json_array_read',
      'http200_error_envelope_with_trace_id+xml_envelope_body',
    ],
  },
  { seed: '009ac57cb69e9e71', stacks: ['graphql_200_errors_envelope+http_204_no_content_write'] },
]

describe('200 error envelopes compose outermost so no reshaper re-dresses a denial (loopback, untouched kernel)', () => {
  let pool: SeamPool
  before(async () => {
    applyMatrixEnv()
    pool = await createSeamPool()
  })
  after(async () => {
    await pool.dispose()
  })

  test('the envelope layer composes outermost whatever the spec order', () => {
    const m = parseMutation('graphql_200_errors_envelope+csv_export_body')
    assert.deepEqual(
      m.mutators.map(x => x.layer),
      ['error_envelope', 'resource'],
    )
    assert.equal(m.id, 'graphql_200_errors_envelope+csv_export_body')
  })

  for (const { seed, stacks } of PINS) {
    test(`seed ${seed}: every pinned stack confirms the vuln twin and rejects the clean twin`, async () => {
      const seeds = (await loadExpandedRecallSeeds()).seeds.filter(e => e.stem === seed)
      assert.equal(seeds.length, 1, `seed ${seed} missing from the expanded recall pool`)
      const mutations = stacks.map(parseMutation)
      const report = await fuzzRecallKillers(pool, seeds, mutations)
      assertPinnedRecall(report, seeds, mutations)
    })
  }
})
