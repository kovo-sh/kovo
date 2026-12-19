/**
 * C103 recall pin for `c103-recall-killer:bearer_plus_csrf_cookie_419+double_submit_xsrf_header:setup_rejected_non2xx:kernel`
 * (fuzzed on main `ee4f568644a4`, family `(setup_rejected_non2xx, kernel)`; also covers
 * `double_submit_xsrf_header+multi_hop_nested_parent_path`).
 *
 * Root cause (the mutator library, never the host or kernel): both stacks were unsatisfiable by any client, so every
 * setup write answered `419`.
 * - `double_submit_xsrf_header` replaced the inner app's `Set-Cookie` header outright (dropping the session cookie) and
 *   minted a second `XSRF-TOKEN` under the same name as the inner session quirk's, so `X-XSRF-TOKEN` had to equal two
 *   different tokens. It now appends its cookie and enforces an inner-issued `XSRF-TOKEN` instead of minting its own.
 * - `multi_hop_nested_parent_path` answered `404` for every route outside the nested prefix, including the CSRF
 *   bootstrap. It now re-mounts only the collection; the app's other routes pass through.
 */
import assert from 'node:assert/strict'
import { after, before, describe, test } from 'node:test'

import { applyMatrixEnv } from './helpers/quirk-kit/matrix-runner.ts'
import { createSeamPool, type SeamPool } from './helpers/quirk-kit/seam-pool.ts'
import { loadExpandedRecallSeeds } from './helpers/tp-scenarios/recall-fuzzer-seeds.ts'
import { fuzzRecallKillers, parseMutation } from './helpers/tp-scenarios/recall-killer-mutators.ts'

const SEED = '009ac57cb69e9e71'
const STACKS = [
  'bearer_plus_csrf_cookie_419+double_submit_xsrf_header',
  'double_submit_xsrf_header+multi_hop_nested_parent_path',
]

describe('stacked CSRF bootstraps stay satisfiable (loopback, untouched kernel)', () => {
  let pool: SeamPool
  before(async () => {
    applyMatrixEnv()
    pool = await createSeamPool()
  })
  after(async () => {
    await pool.dispose()
  })

  test(`seed ${SEED}: each stack confirms the vuln twin and rejects the clean twin`, async () => {
    const seeds = (await loadExpandedRecallSeeds()).seeds.filter(e => e.stem === SEED)
    assert.equal(seeds.length, 1, `seed ${SEED} missing from the expanded recall pool`)
    const report = await fuzzRecallKillers(pool, seeds, STACKS.map(parseMutation))
    assert.deepEqual(report.baselineMisses, [])
    assert.deepEqual(report.invalid, [])
    assert.deepEqual(report.cleanTwinFps, [])
    assert.deepEqual(report.discoveries, [])
    for (const id of STACKS) {
      const vuln = report.cells.find(c => c.mutation === id && c.mode === 'vuln')
      const clean = report.cells.find(c => c.mutation === id && c.mode === 'clean')
      assert.ok(vuln !== undefined && clean !== undefined, `${id} did not apply to ${SEED}`)
      assert.ok(vuln.fired > 0, `${id} never fired`)
      assert.deepEqual(
        vuln.verdict,
        { kind: 'confirmed' },
        `${id} vuln: ${JSON.stringify(vuln.verdict)}`,
      )
      assert.equal(clean.verdict.kind, 'rejected', `${id} clean: ${JSON.stringify(clean.verdict)}`)
      assert.equal(clean.confirmedKis, 0)
    }
  })
})
