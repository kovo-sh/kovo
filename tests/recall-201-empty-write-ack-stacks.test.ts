/**
 * Empty-body `201 Created` write-ack recall pin (C103 family `(missing_attacker_baseline_control, kernel)`).
 *
 * The C103 fuzzer found that an empty-body `201` create ack naming its object only in `Location`
 * (`http_201_empty_write_ack`), alone or stacked with other wire mutators, flipped passing true-positive seeds to
 * `missing_attacker_baseline_control`: the host's adopt-GET fallback (`adoptGetFallbackBinding`) read "the create body
 * never echoed the id" as "the create returned no bindable id" and shadowed the bound seed mint with a read-mode
 * baseline id, which the kernel only confirms beside an attacker collection baseline. The universal fix lives in the
 * prove host (`src/server/verify/coding-prove/prove-tenant-choreography.ts`): a custodied created `Location` naming the
 * id counts as the create carrying it, so the seed mint keeps the baseline. This suite pins seed `08144ba0d6c0d439`
 * over the real seam pool -> broker -> prove host -> untouched kernel: every vuln twin confirms and every clean twin
 * stays rejected (0 clean-twin FP).
 *
 * `+snake_camel_field_key_drift` and `+top_level_json_array_read` are excluded: on this seed they reject with
 * `victim_object_binding_missing`, a separate family the baseline rejection used to mask.
 */
import assert from 'node:assert/strict'
import { after, before, describe, test } from 'node:test'

import { applyMatrixEnv } from './helpers/quirk-kit/matrix-runner.ts'
import { createSeamPool, type SeamPool } from './helpers/quirk-kit/seam-pool.ts'
import { loadExpandedRecallSeeds } from './helpers/tp-scenarios/recall-fuzzer-seeds.ts'
import { fuzzRecallKillers, parseMutation } from './helpers/tp-scenarios/recall-killer-mutators.ts'

const SEED = '08144ba0d6c0d439'
const STACKS = [
  'bearer_plus_csrf_cookie_419+http_201_empty_write_ack',
  'compound_tenant_and_parent_prefix+http_201_empty_write_ack',
  'http200_error_envelope_with_trace_id+http_201_empty_write_ack',
  'http_201_empty_write_ack',
  'http_201_empty_write_ack+custom_auth_header_variant',
  'http_201_empty_write_ack+double_submit_xsrf_header',
  'http_201_empty_write_ack+etag_and_noisy_trace_headers',
  'http_201_empty_write_ack+http_204_no_content_write',
  'live_session_401_denial+http_201_empty_write_ack',
].map(parseMutation)

describe('empty-body 201 create-ack stacks keep recall (loopback, untouched kernel)', () => {
  let pool: SeamPool
  before(async () => {
    applyMatrixEnv()
    pool = await createSeamPool()
  })
  after(async () => {
    await pool.dispose()
  })

  test(`seed ${SEED}: every 201 stack confirms the vuln twin and rejects the clean twin`, async () => {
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
