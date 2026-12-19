/**
 * PRG `303 See Other` create-ack recall pin (C103 family `(setup_rejected_non2xx, kernel)`).
 *
 * The C103 fuzzer found that a 303 create-ack (`http_303_see_other_write`), alone or stacked with eleven other wire
 * mutators, flipped passing true-positive seeds to `setup_rejected_non2xx`: host settlement never let the first
 * same-credential read after the redirect bind the victim seed. The universal fix lives in the prove host
 * (`src/server/verify/coding-prove/prove-redirect-create.ts`, slot-0 Location-minted id co-location). This suite pins
 * the reported cell (seed `009ac57cb69e9e71`) over the real seam pool -> broker -> prove host -> untouched kernel:
 * every vuln twin confirms and every clean twin stays rejected (0 clean-twin FP).
 *
 * Seed `0bae22b9d2eca453` pins the follow-up C103 report of the same 303 stacks as `(missing_attacker_baseline_control,
 * kernel)` (fuzzed on main `6ba44f6ff65a`, before the prove-host fix landed). Its `nested_pagination_envelope` and
 * `top_level_json_array_read` stacks are excluded: they reject with `victim_object_binding_missing`, a separate family.
 * `prg_302_redirect_write+http_303_see_other_write` does not apply to this seed.
 *
 * `public_sibling_field+http_303_see_other_write` is excluded: `public_sibling_field` alone already rejects this seed
 * with `victim_anchor_public_or_shared`, a separate family that has nothing to do with the 303 ack.
 */
import assert from 'node:assert/strict'
import { after, before, describe, test } from 'node:test'

import { applyMatrixEnv } from './helpers/quirk-kit/matrix-runner.ts'
import { createSeamPool, type SeamPool } from './helpers/quirk-kit/seam-pool.ts'
import { loadExpandedRecallSeeds } from './helpers/tp-scenarios/recall-fuzzer-seeds.ts'
import { fuzzRecallKillers, parseMutation } from './helpers/tp-scenarios/recall-killer-mutators.ts'

const STACK_IDS = [
  'http_303_see_other_write',
  'bearer_plus_csrf_cookie_419+http_303_see_other_write',
  'empty_200_selector_denial+http_303_see_other_write',
  'http_303_see_other_write+double_submit_xsrf_header',
  'http_303_see_other_write+nested_pagination_envelope',
  'http_303_see_other_write+prefixed_opaque_record_id',
  'http_303_see_other_write+rate_limit_302_login_denial',
  'http_303_see_other_write+snake_camel_field_key_drift',
  'http_303_see_other_write+top_level_json_array_read',
  'live_session_401_denial+http_303_see_other_write',
  'prg_302_redirect_write+http_303_see_other_write',
]
const NOT_PINNED_ON_0BAE = new Set([
  'http_303_see_other_write+nested_pagination_envelope',
  'http_303_see_other_write+top_level_json_array_read',
  'prg_302_redirect_write+http_303_see_other_write',
])
const PINS: readonly { seed: string; stacks: readonly string[] }[] = [
  { seed: '009ac57cb69e9e71', stacks: STACK_IDS },
  { seed: '0bae22b9d2eca453', stacks: STACK_IDS.filter(id => !NOT_PINNED_ON_0BAE.has(id)) },
]

describe('PRG 303 see-other create-ack stacks keep recall (loopback, untouched kernel)', () => {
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
    test(`seed ${SEED}: every 303 stack confirms the vuln twin and rejects the clean twin`, async () => {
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
  }
})
