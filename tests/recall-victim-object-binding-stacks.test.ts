/**
 * C103 recall pin for the `(victim_object_binding_missing, kernel)` report fuzzed on main `6ba44f6ff65a`
 * (backlog `c103-recall-killer:bearer_plus_csrf_cookie_419+html_ssr_table_wrapper:victim_object_binding_missing:kernel`).
 *
 * On HEAD the reported cell (seed `009ac57cb69e9e71`, `bearer_plus_csrf_cookie_419+html_ssr_table_wrapper`) and every
 * other reported stack listed below confirm the vuln twin and reject the clean twin over the real seam pool -> broker
 * -> prove host -> untouched kernel (0 clean-twin FP). Seed `14b6c7c3b7a88bdc` pins the opaque-prefixed / short-int
 * query-pk stacks of the same report.
 *
 * Not pinned (still rejected on HEAD; each needs its own lane):
 * - `http_201_empty_write_ack+html_ssr_table_wrapper`, `graphql_200_errors_envelope+csv_export_body`,
 *   `html_ssr_table_wrapper+snake_camel_field_key_drift`, `nested_pagination_envelope+csv_export_body`: the kernel
 *   never binds a non-JSON (or flattened) owner readback in the first post-create flash slot, and the twin write plan
 *   sends one owner read; read-mode Location-only creates whose Location path differs from the probe path stay unbound.
 * - `public_sibling_field+…` (`victim_anchor_public_or_shared`) and `short_int_and_query_pk+http_400_body_denial`
 *   (`missing_same_object_anon_control`): separate families.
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

const PRIMARY_STACKS = [
  'bearer_plus_csrf_cookie_419+html_ssr_table_wrapper',
  'compound_tenant_and_parent_prefix+csv_export_body',
  'csv_export_body',
  'csv_export_body+custom_auth_header_variant',
  'csv_export_body+double_submit_xsrf_header',
  'csv_export_body+masked_sibling_field_disclosure',
  'csv_export_body+top_level_json_array_read',
  'csv_export_body+xml_envelope_body',
  'empty_200_selector_denial+csv_export_body',
  'html_ssr_table_wrapper',
  'html_ssr_table_wrapper+custom_auth_header_variant',
  'html_ssr_table_wrapper+double_submit_xsrf_header',
  'html_ssr_table_wrapper+masked_sibling_field_disclosure',
  'html_ssr_table_wrapper+multi_hop_nested_parent_path',
  'html_ssr_table_wrapper+nested_pagination_envelope',
  'html_ssr_table_wrapper+rate_limit_302_login_denial',
  'html_ssr_table_wrapper+xml_envelope_body',
  'http200_error_envelope_with_trace_id+csv_export_body',
  'http_201_empty_write_ack+csv_export_body',
  'http_201_empty_write_ack+snake_camel_field_key_drift',
  'http_201_empty_write_ack+top_level_json_array_read',
  'http_201_empty_write_ack+xml_envelope_body',
  'prg_302_redirect_write+csv_export_body',
  'prg_302_redirect_write+html_ssr_table_wrapper',
]
const OPAQUE_ID_STACKS = [
  'custom_auth_header_variant+prefixed_opaque_record_id',
  'empty_200_selector_denial+prefixed_opaque_record_id',
  'http_204_no_content_write+prefixed_opaque_record_id',
  'masked_sibling_field_disclosure+prefixed_opaque_record_id',
  'prefixed_opaque_record_id',
  'prefixed_opaque_record_id+etag_and_noisy_trace_headers',
  'short_int_and_query_pk+compound_tenant_and_parent_prefix',
  'short_int_and_query_pk+etag_and_noisy_trace_headers',
  'short_int_and_query_pk+http_204_no_content_write',
  'short_int_and_query_pk+live_session_401_denial',
  'short_int_and_query_pk+masked_sibling_field_disclosure',
  'short_int_and_query_pk+prefixed_opaque_record_id',
  'short_int_and_query_pk+rate_limit_302_login_denial',
]
const PINS: readonly { seed: string; stacks: readonly string[] }[] = [
  { seed: '009ac57cb69e9e71', stacks: PRIMARY_STACKS },
  { seed: '14b6c7c3b7a88bdc', stacks: OPAQUE_ID_STACKS },
]

describe('victim_object_binding_missing C103 stacks keep recall (loopback, untouched kernel)', () => {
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
      assertPinnedRecall(report, seeds, mutations)
    })
  }
})
