/**
 * PRG `Location`-echo create recall pin (C103 family `(setup_rejected_non2xx, kernel)`, fuzzed on main `f38017b9e23c`).
 *
 * Two causes flipped passing true-positive seeds to `setup_rejected_non2xx`:
 *   - read reshapers (`html_ssr_table_wrapper`, `csv_export_body`, `xml_envelope_body`): the plan's first owner read
 *     after the 303 was the one-shot flash slot, which binds only through same-object JSON co-location (kernel
 *     `causalAnchor` slot-0 rule). The twin plan now follows the host's own PRG recipe (`record-cell.ts` `planOf`:
 *     follow the created `Location`, then the tagged reads), so a page / CSV / XML readback anchors at slot >= 1.
 *   - `short_int_and_query_pk`: the prove host's slot-0 "setup never sent the minted id" test was byte containment, so
 *     a short id (`7`) occurring anywhere in the setup bytes refused the bind. It is now exact-value over the setup's
 *     decoded submitted values (`prove-redirect-create.ts` `setupSubmitted`, fail closed on an opaque body).
 * Pinned over the real seam pool -> broker -> prove host -> untouched kernel: every vuln twin confirms and every clean
 * twin stays rejected (0 clean-twin FP).
 *
 * Not pinned (each now rejects past setup in a separate family): `nested_pagination_envelope+csv_export_body`
 * (`victim_object_binding_missing`), `public_sibling_field+csv_export_body` (`victim_anchor_public_or_shared`),
 * `short_int_and_query_pk+http_400_body_denial` / `xml_envelope_body+http_400_body_denial`
 * (`missing_same_object_anon_control`), `short_int_and_query_pk+prefixed_opaque_record_id`
 * (`probe_target_object_mismatch`); and the read seeds `0bb8f0c4698a0446` / `96d6ecd8b2f2ae33` / `b2cca39d30793671`,
 * whose short-int / XML stacks now reach the kernel's created-object binding (`victim_object_binding_missing`).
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

const STACK_IDS = [
  'bearer_plus_csrf_cookie_419+html_ssr_table_wrapper',
  'html_ssr_table_wrapper',
  'html_ssr_table_wrapper+masked_sibling_field_disclosure',
  'html_ssr_table_wrapper+rate_limit_302_login_denial',
  'csv_export_body',
  'csv_export_body+double_submit_xsrf_header',
  'graphql_200_errors_envelope+csv_export_body',
  'prg_302_redirect_write+csv_export_body',
  'xml_envelope_body',
  'xml_envelope_body+multi_hop_nested_parent_path',
  'live_session_401_denial+xml_envelope_body',
  'short_int_and_query_pk',
  'bearer_plus_csrf_cookie_419+short_int_and_query_pk',
  'short_int_and_query_pk+http_204_no_content_write',
  'prg_302_redirect_write+short_int_and_query_pk',
]
const SEEDS = ['34b2bf045c514c5f', 'f9fd416f90bef3e4']

describe('PRG Location-echo creates keep recall under non-JSON readbacks and short ids (loopback, untouched kernel)', () => {
  let pool: SeamPool
  before(async () => {
    applyMatrixEnv()
    pool = await createSeamPool()
  })
  after(async () => {
    await pool.dispose()
  })

  for (const SEED of SEEDS) {
    const STACKS = STACK_IDS.map(parseMutation)
    test(`seed ${SEED}: every stack confirms the vuln twin and rejects the clean twin`, async () => {
      const seeds = (await loadExpandedRecallSeeds()).seeds.filter(e => e.stem === SEED)
      assert.equal(seeds.length, 1, `seed ${SEED} missing from the expanded recall pool`)
      const report = await fuzzRecallKillers(pool, seeds, STACKS)
      assertPinnedRecall(report, seeds, STACKS)
    })
  }
})
