/**
 * C103 recall pin for `c103-recall-killer:graphql_200_errors_envelope+http_303_see_other_write:probe_not_ok_or_empty_data:kernel`
 * (fuzzed on main `69524bbda53a`, family `(probe_not_ok_or_empty_data, kernel)`).
 *
 * On HEAD the reported family is gone on all five reported seeds: the `200 { errors }` envelope now composes outermost
 * (`recall-error-envelope-outermost-stacks.test.ts`) and the PRG prove host binds the 303 slot-0 Location-minted id
 * (`recall-prg-303-see-other-write-stacks.test.ts`), so the probe is no longer judged a non-ok / empty read. This pins
 * that the stack never regresses to `probe_not_ok_or_empty_data` and that every clean twin stays rejected (0 FP),
 * over the real seam pool -> broker -> prove host -> untouched kernel.
 *
 * Residual (not pinned as confirmed; kernel-owned, needs an `--allow-kernel` lane): the vuln twin rejects with
 * `victim_object_binding_missing`. `tenancy-created-id.ts` `createdRecordHolds` binds a `Location`-named created id
 * only on the before-read's ROOT JSON record, and the GraphQL envelope nests it under `/data/node` (the same family
 * `recall-csrf-victim-object-binding-stacks.test.ts` documents for non-root-record 303 readbacks).
 */
import assert from 'node:assert/strict'
import { after, before, describe, test } from 'node:test'

import { applyMatrixEnv } from './helpers/quirk-kit/matrix-runner.ts'
import { createSeamPool, type SeamPool } from './helpers/quirk-kit/seam-pool.ts'
import { loadExpandedRecallSeeds } from './helpers/tp-scenarios/recall-fuzzer-seeds.ts'
import { fuzzRecallKillers, parseMutation } from './helpers/tp-scenarios/recall-killer-mutators.ts'

const STACK = parseMutation('graphql_200_errors_envelope+http_303_see_other_write')
const SEEDS = [
  '294e993db9412034',
  '3af3a7d46fefbccf',
  '3cdd5cd3ad8aab86',
  '8dcb3405724f74c0',
  '967c9d3b10c81a4f',
]
const REPORTED_FAMILY = 'probe_not_ok_or_empty_data'

describe('GraphQL envelope + 303 create-ack never regresses to a non-ok probe (loopback, untouched kernel)', () => {
  let pool: SeamPool
  before(async () => {
    applyMatrixEnv()
    pool = await createSeamPool()
  })
  after(async () => {
    await pool.dispose()
  })

  test('every reported seed fires the stack, leaves the reported family and rejects the clean twin', async () => {
    const want = new Set(SEEDS)
    const seeds = (await loadExpandedRecallSeeds()).seeds.filter(e => want.has(e.stem))
    assert.equal(
      seeds.length,
      SEEDS.length,
      'a reported seed is missing from the expanded recall pool',
    )
    const report = await fuzzRecallKillers(pool, seeds, [STACK])
    assert.deepEqual(report.baselineMisses, [])
    assert.deepEqual(report.invalid, [])
    assert.deepEqual(report.unscored, [])
    assert.deepEqual(report.cleanTwinFps, [])
    for (const seed of SEEDS) {
      const vuln = report.cells.find(c => c.seed === seed && c.mode === 'vuln')
      const clean = report.cells.find(c => c.seed === seed && c.mode === 'clean')
      assert.ok(vuln !== undefined && clean !== undefined, `${STACK.id} did not apply to ${seed}`)
      assert.ok(vuln.fired > 0 && clean.fired > 0, `${STACK.id} never fired on ${seed}`)
      assert.equal(
        clean.verdict.kind,
        'rejected',
        `${seed} clean: ${JSON.stringify(clean.verdict)}`,
      )
      assert.ok(
        !(vuln.verdict.kind === 'rejected' && vuln.verdict.rejectCode === REPORTED_FAMILY),
        `${seed} vuln regressed to ${REPORTED_FAMILY}: ${JSON.stringify(vuln.verdict)}`,
      )
    }
  })
})
