/**
 * Recall pin for C103 family `(victim_anchor_unverified, kernel)`.
 *
 * The fuzzer was run on main `6ba44f6ff65a`. It reported that `http_303_see_other_write` stacks and
 * `csv_export_body` stacks flipped passing true-positive seeds to `victim_anchor_unverified`. These are 25 mutations
 * across 17 seeds. Host-primitive commits that landed after that tip fixed every reported cell; the fixing commit was
 * not bisected, and the kernel was not changed for it. This suite runs the two reported seeds over the
 * real seam pool -> broker -> prove host -> untouched kernel. Every vuln twin must confirm and every clean twin must
 * stay rejected (0 clean-twin FP).
 *
 * Some stacks are left out because they now reject with a different family, not because they regressed here:
 * - `+nested_pagination_envelope`, `+top_level_json_array_read` and `+snake_camel_field_key_drift` on seed
 *   `08144ba0d6c0d439`, and `nested_pagination_envelope+csv_export_body`, reject with `victim_object_binding_missing`.
 * - `public_sibling_field+csv_export_body` rejects with `victim_anchor_public_or_shared`.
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
      'bearer_plus_csrf_cookie_419+http_303_see_other_write',
      'empty_200_selector_denial+http_303_see_other_write',
      'http_303_see_other_write',
      'http_303_see_other_write+double_submit_xsrf_header',
      'http_303_see_other_write+prefixed_opaque_record_id',
      'http_303_see_other_write+rate_limit_302_login_denial',
      'live_session_401_denial+http_303_see_other_write',
      'public_sibling_field+http_303_see_other_write',
    ],
  },
  {
    seed: '6db95e4975efdc94',
    stacks: [
      'compound_tenant_and_parent_prefix+csv_export_body',
      'csv_export_body',
      'csv_export_body+custom_auth_header_variant',
      'csv_export_body+double_submit_xsrf_header',
      'csv_export_body+masked_sibling_field_disclosure',
      'csv_export_body+top_level_json_array_read',
      'csv_export_body+xml_envelope_body',
      'empty_200_selector_denial+csv_export_body',
      'graphql_200_errors_envelope+csv_export_body',
      'http200_error_envelope_with_trace_id+csv_export_body',
      'http_201_empty_write_ack+csv_export_body',
      'prg_302_redirect_write+csv_export_body',
    ],
  },
]

describe('victim_anchor_unverified stacks keep recall (loopback, untouched kernel)', () => {
  let pool: SeamPool
  before(async () => {
    applyMatrixEnv()
    pool = await createSeamPool()
  })
  after(async () => {
    await pool.dispose()
  })

  for (const pin of PINS) {
    const SEED = pin.seed
    const STACKS = pin.stacks.map(parseMutation)
    test(`seed ${SEED}: every stack confirms the vuln twin and rejects the clean twin`, async () => {
      const seeds = (await loadExpandedRecallSeeds()).seeds.filter(e => e.stem === SEED)
      assert.equal(seeds.length, 1, `seed ${SEED} missing from the expanded recall pool`)
      const report = await fuzzRecallKillers(pool, seeds, STACKS)
      assertPinnedRecall(report, seeds, STACKS)
    })
  }
})
