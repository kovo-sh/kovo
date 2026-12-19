/**
 * C103 recall pin for `c103-recall-killer:short_int_and_query_pk+graphql_200_errors_envelope:ERR_SQLITE_ERROR:kernel`
 * (fuzzed on main `ee4f568644a4`; neither that SHA nor HEAD reproduces it: the cell confirms / rejects cleanly).
 *
 * Root cause (failure class, not the mutation): a brokered send failed because the HOST's own `node:sqlite` store
 * faulted mid-hop (transient disk-full / locked database on the fuzzer host). `transportReasonCodeOf` carries the raw
 * `ERR_SQLITE_ERROR` code into the script as an `http_error`, and the fuzzer scored that round as a kernel-hop recall
 * killer although no kernel ever judged it. The shared `reachedNoProveRound` classifier now names a host store fault
 * on a send as a round no kernel judged (like an origin outage or a socket loss), and the fuzzer routes such rounds to
 * `invalid` (exit 2, inconclusive: never filed as a recall discovery, never read as "clean").
 */
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { after, before, describe, test } from 'node:test'

import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import { reachedNoProveRound } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import { transportReasonCodeOf } from '../src/server/verify/coding-prove/prove-transport-error.ts'
import { applyMatrixEnv } from './helpers/quirk-kit/matrix-runner.ts'
import { createSeamPool, type SeamPool } from './helpers/quirk-kit/seam-pool.ts'
import { loadExpandedRecallSeeds } from './helpers/tp-scenarios/recall-fuzzer-seeds.ts'
import { fuzzRecallKillers, parseMutation } from './helpers/tp-scenarios/recall-killer-mutators.ts'

const SEED = 'd84ca95224423413'
const STACK = 'short_int_and_query_pk+graphql_200_errors_envelope'

/** A genuine `node:sqlite` error (the shape a full / locked host store raises), never a hand-built lookalike. */
function realSqliteError(): Error {
  const db = new DatabaseSync(':memory:')
  try {
    db.exec('SELECT * FROM no_such_table')
  } catch (err) {
    return err as Error
  } finally {
    db.close()
  }
  throw new Error('node:sqlite accepted an invalid query')
}

describe('a host store fault on a brokered send reaches no kernel round', () => {
  test('the send failure keeps node:sqlite code and classifies as no prove round', () => {
    const code = transportReasonCodeOf(realSqliteError())
    assert.equal(code, 'ERR_SQLITE_ERROR')
    const verdict = (reasonCode: string, errorClass: 'http_error' | 'script_error') => ({
      confirmed: false,
      reasonCode,
      failedStage: 'http_error',
      errorClass,
    })
    assert.equal(reachedNoProveRound(verdict(code, 'http_error')), true)
    assert.equal(reachedNoProveRound(verdict(`ws_${code}`, 'http_error')), true)
    // A script that threw the code itself is its own defect, never a host fault.
    assert.equal(reachedNoProveRound(verdict(code, 'script_error')), false)
  })
})

describe(`seed ${SEED} × ${STACK} (loopback, untouched kernel)`, () => {
  let pool: SeamPool
  before(async () => {
    applyMatrixEnv()
    pool = await createSeamPool()
  })
  after(async () => {
    await pool.dispose()
  })

  const seeds = async () => {
    const out = (await loadExpandedRecallSeeds()).seeds.filter(e => e.stem === SEED)
    assert.equal(out.length, 1, `seed ${SEED} missing from the expanded recall pool`)
    return out
  }

  test('the vuln twin confirms and the clean twin stays rejected', async () => {
    const report = await fuzzRecallKillers(pool, await seeds(), [parseMutation(STACK)])
    assert.deepEqual(report.baselineMisses, [])
    assert.deepEqual(report.invalid, [])
    assert.deepEqual(report.discoveries, [])
    assert.deepEqual(report.cleanTwinFps, [])
    const vuln = report.cells.filter(c => c.mode === 'vuln')
    const clean = report.cells.filter(c => c.mode === 'clean')
    assert.equal(vuln.length, 1)
    assert.equal(clean.length, 1)
    assert.equal(vuln[0]!.verdict.kind, 'confirmed')
    assert.equal(clean[0]!.verdict.kind, 'rejected')
  })

  test('a host store fault on the mutant sends is invalid, never a kernel-hop recall killer', async () => {
    const proto = RequestBroker.prototype as unknown as {
      executeHttp: (req: BrokerHttpRequest, ...rest: unknown[]) => Promise<unknown>
    }
    const original = proto.executeHttp
    let faulted = 0
    // The mutation renames the created object to its first short id (`7`; the baselines keep the real id), so every
    // send that addresses the object by it belongs to a mutant cell: the host store faults on exactly those hops.
    proto.executeHttp = function (this: unknown, req, ...rest) {
      if (req.pathAndQuery.split('?')[0]!.split('/').at(-1) === '7') {
        faulted++
        throw realSqliteError()
      }
      return original.call(this, req, ...rest)
    }
    try {
      const report = await fuzzRecallKillers(pool, await seeds(), [parseMutation(STACK)])
      assert.ok(faulted > 0, 'the fault never reached a brokered send')
      assert.deepEqual(report.baselineMisses, [])
      // Before the fix: the vuln cell read as `rejected ERR_SQLITE_ERROR @ kernel`, a filed recall discovery.
      assert.deepEqual(report.discoveries, [])
      assert.deepEqual(report.cleanTwinFps, [])
      const invalid = { kind: 'invalid', reason: 'no kernel round: http_error/ERR_SQLITE_ERROR' }
      for (const mode of ['vuln', 'clean'] as const)
        assert.deepEqual(report.cells.find(c => c.mode === mode)?.verdict, invalid, mode)
      assert.equal(report.invalid.length, 2)
    } finally {
      proto.executeHttp = original
    }
  })
})
