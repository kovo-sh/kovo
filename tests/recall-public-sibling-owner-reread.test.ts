/**
 * C103 recall pin for `(victim_anchor_public_or_shared, kernel)`: a private record rendered beside an unrelated public
 * notice whose id rotates per response. The kernel drops such a record only when two owner reads with no write between
 * them witness the rotation, and a script reads its anchor once, so the pre-probe spine replays that read
 * (`choreography/public-relation-reread.ts`). Real seam pool -> broker -> prove host -> untouched kernel.
 *
 * FP guard: a sibling that keeps its id across the owner's reads is a relation of the record and must keep refusing.
 */
import assert from 'node:assert/strict'
import { after, before, describe, test } from 'node:test'

import { createSeamPool, type SeamPool } from './helpers/quirk-kit/seam-pool.ts'
import { loadExpandedRecallSeeds } from './helpers/tp-scenarios/recall-fuzzer-seeds.ts'
import {
  fuzzRecallKillers,
  parseMutation,
  type RecallKillerMutator,
  recallMutatorById,
  singleMutation,
} from './helpers/tp-scenarios/recall-killer-mutators.ts'
import { assertPinnedRecall } from './helpers/tp-scenarios/recall-soft-200-write-frontier.ts'
import type { ScenarioEntry } from './helpers/tp-scenarios/record-cell.ts'

const seedOf = async (stem: string): Promise<ScenarioEntry> => {
  const entry = (await loadExpandedRecallSeeds()).seeds.find(e => e.stem === stem)
  assert.ok(entry !== undefined, `seed ${stem} missing from the expanded recall pool`)
  return entry
}

/** `public_sibling_field` with one fixed notice id: a stable public relation of the record. */
const stablePublicSibling: RecallKillerMutator = {
  ...recallMutatorById('public_sibling_field'),
  id: 'stable_public_sibling',
  serve: (inner, ctx) => async req => {
    const res = await inner(req)
    if (req.method !== 'GET' || res.status !== 200) return res
    ctx.fire()
    const sibling = { id: 'a1b2c3d4e5f6', visibility: 'public', body: 'notice' }
    const record = JSON.parse(res.body.toString('utf8')) as Record<string, unknown>
    return { ...res, body: Buffer.from(JSON.stringify({ ...record, sibling })) }
  },
}

/** Write seeds anchor on the owner's `beforeRead`; the read seed anchors on it only behind an empty `303` create. */
const PINS: readonly { readonly seed: string; readonly stacks: readonly string[] }[] = [
  {
    seed: '009ac57cb69e9e71',
    stacks: [
      'public_sibling_field',
      // Its soft-200 anonymous denial is the write frontier: the vuln twin holds that verdict, never the anchor veto.
      'http200_error_envelope_with_trace_id+public_sibling_field',
      'public_sibling_field+compound_tenant_and_parent_prefix',
      'public_sibling_field+custom_auth_header_variant',
      'public_sibling_field+double_submit_xsrf_header',
      'public_sibling_field+empty_200_selector_denial',
      'public_sibling_field+etag_and_noisy_trace_headers',
      'public_sibling_field+graphql_200_errors_envelope',
      'public_sibling_field+http_400_body_denial',
      'public_sibling_field+masked_sibling_field_disclosure',
      'public_sibling_field+prefixed_opaque_record_id',
      'public_sibling_field+rate_limit_302_login_denial',
      'short_int_and_query_pk+public_sibling_field',
    ],
  },
  // The row's scope rides a request header the replay must keep.
  { seed: '2a18aa3520193086', stacks: ['public_sibling_field'] },
  { seed: '0bae22b9d2eca453', stacks: ['public_sibling_field+http_303_see_other_write'] },
]

describe('a rotating public sibling beside the owner record keeps recall', () => {
  let pool: SeamPool
  before(async () => {
    pool = await createSeamPool()
  })
  after(async () => {
    await pool.dispose()
  })

  for (const { seed, stacks } of PINS)
    test(`seed ${seed}: the vuln twins pass the anchor veto and the clean twins stay rejected`, async () => {
      const seeds = [await seedOf(seed)]
      const mutations = stacks.map(parseMutation)
      assertPinnedRecall(await fuzzRecallKillers(pool, seeds, mutations), seeds, mutations)
    })

  test('kernel residual: a record served inside a root array keeps the anchor veto on both reads', async () => {
    // `tenancy-anchor-volatile-records.ts` never drops a record inside an array (a position is no identity).
    const seeds = [await seedOf('009ac57cb69e9e71')]
    const stack = parseMutation('public_sibling_field+top_level_json_array_read')
    const report = await fuzzRecallKillers(pool, seeds, [stack])
    assert.deepEqual(report.invalid, [])
    assert.deepEqual(report.cleanTwinFps, [])
    assert.deepEqual(
      report.discoveries.map(d => d.rejectCode),
      ['victim_anchor_public_or_shared'],
    )
  })

  test('a public sibling that keeps its id across the owner reads still refuses the anchor', async () => {
    const seeds = [await seedOf('009ac57cb69e9e71')]
    const report = await fuzzRecallKillers(pool, seeds, [singleMutation(stablePublicSibling)])
    assert.deepEqual(report.invalid, [])
    assert.equal(report.cells.length, 2)
    for (const c of report.cells) assert.equal(c.verdict.kind, 'rejected', c.mode)
    const vuln = report.cells.find(c => c.mode === 'vuln')!.verdict
    assert.ok(vuln.kind === 'rejected')
    assert.equal(vuln.rejectCode, 'victim_anchor_public_or_shared')
  })
})
