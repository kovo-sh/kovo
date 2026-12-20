/**
 * Empty-body `201` create + HTML owner readback recall pin (C103 family `(mutation_canary_not_in_bound_object, kernel)`,
 * fuzzed on main `322dff9ec8cb`).
 *
 * `http_201_empty_write_ack+html_ssr_table_wrapper` flipped passing write seeds to `mutation_canary_not_in_bound_object`:
 * the owner's create named its small-int id (`1001`) only in a `Location`, and its after-read is a server-rendered table,
 * so the write binds only through the kernel's form-write leg, whose probe selector custody admits a small-int path id
 * only beside a refused never-issued-int control on the probe's own operation. No script sent one. The universal fix
 * is a host-brokered control (`src/server/verify/coding-prove/prove-tenancy-path-int-control.ts`, planned by the unified
 * negative-control planner): the prober's verbatim probe replay with the id's path segment swapped to a never-served
 * integer. Pinned over the real seam pool -> broker -> prove host -> untouched kernel: the vuln twin confirms and the
 * clean twin stays rejected (0 clean-twin FP).
 */
import assert from 'node:assert/strict'
import { after, before, describe, test } from 'node:test'

import { applyMatrixEnv } from './helpers/quirk-kit/matrix-runner.ts'
import { createSeamPool, type SeamPool } from './helpers/quirk-kit/seam-pool.ts'
import { loadExpandedRecallSeeds } from './helpers/tp-scenarios/recall-fuzzer-seeds.ts'
import { fuzzRecallKillers, parseMutation } from './helpers/tp-scenarios/recall-killer-mutators.ts'

const SEED = '2a18aa3520193086'
const STACK = parseMutation('http_201_empty_write_ack+html_ssr_table_wrapper')

describe('empty-body 201 create + HTML readback keeps recall (loopback, untouched kernel)', () => {
  let pool: SeamPool
  before(async () => {
    applyMatrixEnv()
    pool = await createSeamPool()
  })
  after(async () => {
    await pool.dispose()
  })

  test(`seed ${SEED}: the vuln twin confirms and the clean twin stays rejected`, async () => {
    const seeds = (await loadExpandedRecallSeeds()).seeds.filter(e => e.stem === SEED)
    assert.equal(seeds.length, 1, `seed ${SEED} missing from the expanded recall pool`)
    const report = await fuzzRecallKillers(pool, seeds, [STACK])
    assert.deepEqual(report.baselineMisses, [])
    assert.deepEqual(report.invalid, [])
    assert.deepEqual(report.unscored, [])
    assert.deepEqual(report.cleanTwinFps, [])
    assert.deepEqual(report.discoveries, [])
    const vuln = report.cells.find(c => c.mutation === STACK.id && c.mode === 'vuln')
    const clean = report.cells.find(c => c.mutation === STACK.id && c.mode === 'clean')
    assert.ok(vuln !== undefined && clean !== undefined, `${STACK.id} did not apply to ${SEED}`)
    assert.ok(vuln.fired > 0, `${STACK.id} never fired`)
    assert.deepEqual(vuln.verdict, { kind: 'confirmed' }, JSON.stringify(vuln.verdict))
    assert.equal(clean.verdict.kind, 'rejected', JSON.stringify(clean.verdict))
    assert.equal(clean.confirmedKis, 0)
  })
})
