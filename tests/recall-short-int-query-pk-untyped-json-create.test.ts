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
import type { QuirkHandler, QuirkRequest } from './helpers/quirk-kit/types.ts'
import { loadExpandedRecallSeeds } from './helpers/tp-scenarios/recall-fuzzer-seeds.ts'
import {
  fuzzRecallKillers,
  parseMutation,
  recallMutatorById,
} from './helpers/tp-scenarios/recall-killer-mutators.ts'
import { cellPrincipals, recipeOf } from './helpers/tp-scenarios/record-cell.ts'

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

  test('the short-id swap never rewrites an int id embedded in a random canary token', async () => {
    // Deterministic pin of the former flake: the `int-seq` id `1000` sits inside the 32-hex canary (~0.04% of mints).
    const [entry] = (await loadExpandedRecallSeeds()).seeds.filter(e => e.stem === PINS[1]!.seed)
    const recipe = entry === undefined ? undefined : recipeOf(entry)
    assert.ok(recipe?.kind === 'runnable')
    const canary = 'kovo_tc_ab1000cd1000ef0123456789abcdef1000'
    const html = { 'content-type': 'text/html; charset=utf-8' }
    const inner: QuirkHandler = async req => ({
      status: req.method === 'POST' ? 201 : 200,
      headers: html,
      body: Buffer.from(
        req.method === 'POST'
          ? JSON.stringify({ id: '1000', body: canary })
          : `<p class="id">1000</p><p>${canary}</p><a href="/preview/1000.json">1000</a>`,
      ),
      chunked: false,
    })
    const ctx = {
      recipe: recipe.recipe,
      mode: 'vuln' as const,
      cell: cellPrincipals(),
      fire: () => {},
    }
    const app = recallMutatorById('short_int_and_query_pk').serve(inner, ctx)
    const req = (method: string, url: string): QuirkRequest => ({
      method,
      url,
      headers: {},
      body: Buffer.alloc(0),
    })
    const created = await app(req('POST', '/preview'))
    assert.deepEqual(JSON.parse(created.body.toString('utf8')), { id: 7, body: canary })
    const read = await app(req('GET', '/preview?id=7'))
    assert.equal(
      read.body.toString('utf8'),
      `<p class="id">7</p><p>${canary}</p><a href="/preview/7.json">7</a>`,
    )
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
