/**
 * C103 recall pin for `c103-recall-killer:bearer_plus_csrf_cookie_419:victim_object_binding_missing:kernel` (fuzzed on
 * main `69524bbda53a`, family `(victim_object_binding_missing, kernel)`).
 *
 * On HEAD every reported CSRF-carrier stack (`bearer_plus_csrf_cookie_419` / `double_submit_xsrf_header`, alone or
 * stacked with a read reshaper, write ack, denial shape or id drift) confirms the vuln twin and rejects the clean twin
 * on all three reported CSRF seeds, over the real seam pool -> broker -> prove host -> untouched kernel (0 clean-twin
 * FP). The host-side cause was fixed upstream (`recordBrokerProveHop` stamps the broker's pre-redaction capture, see
 * `recall-csrf-scrub-declared-length-stacks.test.ts`); this pins the whole reported cross-product, not one stack.
 *
 * Not pinned (still `victim_object_binding_missing` on HEAD, kernel-owned; needs an `--allow-kernel` lane): the
 * `Location`-only create seeds (`0bb8f0c4698a0446`, `96d6ecd8b2f2ae33`, `b2cca39d30793671`, `5c3333c290104441`,
 * `bab35ce302ef1521`, `f73d63e17ceb3533`, `009ac57cb69e9e71`) and the `http_201_empty_write_ack` /
 * `http_303_see_other_write` write seeds whose readback / probe is not a root plain JSON record (top-level array,
 * pagination or GraphQL envelope, HTML / CSV / XML, drifted id keys). `tenancy-created-id.ts` binds a `Location`-named
 * id only through `createdRecordHolds` + `objectBoundCanary` on a root JSON object, so no plan or host change can bind
 * them without widening that kernel rule.
 */
import assert from 'node:assert/strict'
import { after, before, describe, test } from 'node:test'

import { applyMatrixEnv } from '../quirk-kit/matrix-runner.ts'
import { createSeamPool, type SeamPool } from '../quirk-kit/seam-pool.ts'
import { discoverFilePart, partItems, partLabel } from '../test-file-parts.ts'
import { loadExpandedRecallSeeds } from './recall-fuzzer-seeds.ts'
import { fuzzRecallKillers, mutationApplies, parseMutation } from './recall-killer-mutators.ts'
import { recipeOf } from './record-cell.ts'

const STACK_IDS = [
  'bearer_plus_csrf_cookie_419',
  'bearer_plus_csrf_cookie_419+custom_auth_header_variant',
  'bearer_plus_csrf_cookie_419+empty_200_selector_denial',
  'bearer_plus_csrf_cookie_419+etag_and_noisy_trace_headers',
  'bearer_plus_csrf_cookie_419+graphql_200_errors_envelope',
  'bearer_plus_csrf_cookie_419+html_ssr_table_wrapper',
  'bearer_plus_csrf_cookie_419+http_204_no_content_write',
  'bearer_plus_csrf_cookie_419+live_session_401_denial',
  'bearer_plus_csrf_cookie_419+masked_sibling_field_disclosure',
  'bearer_plus_csrf_cookie_419+nested_pagination_envelope',
  'bearer_plus_csrf_cookie_419+prefixed_opaque_record_id',
  'bearer_plus_csrf_cookie_419+rate_limit_302_login_denial',
  'bearer_plus_csrf_cookie_419+short_int_and_query_pk',
  'bearer_plus_csrf_cookie_419+snake_camel_field_key_drift',
  'bearer_plus_csrf_cookie_419+top_level_json_array_read',
  'csv_export_body+double_submit_xsrf_header',
  'double_submit_xsrf_header',
  'double_submit_xsrf_header+custom_auth_header_variant',
  'double_submit_xsrf_header+masked_sibling_field_disclosure',
  'double_submit_xsrf_header+multi_hop_nested_parent_path',
  'double_submit_xsrf_header+prefixed_opaque_record_id',
  'double_submit_xsrf_header+snake_camel_field_key_drift',
  'double_submit_xsrf_header+top_level_json_array_read',
  'empty_200_selector_denial+double_submit_xsrf_header',
  'graphql_200_errors_envelope+double_submit_xsrf_header',
  'html_ssr_table_wrapper+double_submit_xsrf_header',
  'http200_error_envelope_with_trace_id+bearer_plus_csrf_cookie_419',
  'http200_error_envelope_with_trace_id+double_submit_xsrf_header',
  'http_204_no_content_write+double_submit_xsrf_header',
  'live_session_401_denial+double_submit_xsrf_header',
  'nested_pagination_envelope+double_submit_xsrf_header',
  'public_sibling_field+double_submit_xsrf_header',
  'short_int_and_query_pk+double_submit_xsrf_header',
  'xml_envelope_body+double_submit_xsrf_header',
]
const SEEDS = ['8fe892267efa9311', 'd84ca95224423413', 'fe0d6a1cf329be6d']

/**
 * Register the calling part file's seeds (`tests/recall-csrf-victim-object-binding-stacks[-part-<n>].test.ts`, the
 * round-robin slice of SEEDS, `test-file-parts.ts`): every seed runs in exactly one part, each part over its own pool.
 */
export function defineCsrfVictimBindingPart(fileUrl: string): void {
  const part = discoverFilePart('recall-csrf-victim-object-binding-stacks', fileUrl)
  const title = 'CSRF-carrier stacks keep the created-object binding (loopback, untouched kernel)'
  const seeds = partItems(SEEDS, part)
  if (seeds.length === 0)
    throw new Error(`${partLabel(part)} owns no seed: more part files than SEEDS`)
  describe(`${title}${partLabel(part)}`, () => defineSeeds(seeds))
}

function defineSeeds(seedIds: readonly string[]): void {
  let pool: SeamPool
  before(async () => {
    applyMatrixEnv()
    pool = await createSeamPool()
  })
  after(async () => {
    await pool.dispose()
  })

  for (const SEED of seedIds) {
    test(`seed ${SEED}: every reported stack confirms the vuln twin and rejects the clean twin`, async () => {
      const seeds = (await loadExpandedRecallSeeds()).seeds.filter(e => e.stem === SEED)
      assert.equal(seeds.length, 1, `seed ${SEED} missing from the expanded recall pool`)
      const recipe = recipeOf(seeds[0]!)
      assert.equal(recipe.kind, 'runnable')
      if (recipe.kind !== 'runnable') return
      // The report lists each stack only on the seeds its mutators apply to (e.g. no nested parent path on every seed).
      const stacks = STACK_IDS.map(parseMutation).filter(m => mutationApplies(m, recipe.recipe))
      assert.ok(
        stacks.length >= STACK_IDS.length - 1,
        `${SEED}: only ${stacks.length} stacks apply`,
      )
      const report = await fuzzRecallKillers(pool, seeds, stacks)
      assert.deepEqual(report.baselineMisses, [])
      assert.deepEqual(report.invalid, [])
      assert.deepEqual(report.unscored, [])
      assert.deepEqual(report.cleanTwinFps, [])
      assert.deepEqual(report.discoveries, [])
      for (const m of stacks) {
        const vuln = report.cells.find(c => c.mutation === m.id && c.mode === 'vuln')
        const clean = report.cells.find(c => c.mutation === m.id && c.mode === 'clean')
        assert.ok(vuln !== undefined && clean !== undefined, `${m.id} did not apply to ${SEED}`)
        assert.ok(vuln.fired > 0, `${m.id} never fired on ${SEED}`)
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
}
