/**
 * C47-MWPI W2-S1 (Rung-1, < 5s, hermetic): `withVerifyQuiesceCustody` (the transcript adjudicator's custody window
 * on the run's `OriginQuiesceBarrier`) holds origins by lane and releases every held lease when the window body
 * throws (each origin is immediately re-acquirable by another worker).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { withVerifyQuiesceCustody } from '../src/server/verify/adjudicator/verify-quiesce-custody.ts'
import { testVerifyQuiesceCustody } from './helpers/verify-quiesce-custody.ts'

const ORIGIN = 'https://verify-quiesce.example.test'

describe('verify custody on the origin quiesce barrier (C47-MWPI W2-S1)', () => {
  it('withVerifyQuiesceCustody releases every held origin when the window body throws', async () => {
    const q = testVerifyQuiesceCustody()
    const other = 'https://verify-quiesce-b.example.test'
    await assert.rejects(
      withVerifyQuiesceCustody(
        q.custody,
        [other, ORIGIN, `${ORIGIN}/x`],
        async window => {
          assert.ok(window.leaseTokenFor(`${ORIGIN}/api`), 'origins are held by lane (URL origin)')
          assert.equal(window.leaseTokenFor('https://unheld.example.test'), null)
          throw new Error('window body failed')
        },
        null,
      ),
      /window body failed/,
    )
    for (const origin of [ORIGIN, other]) {
      const token = await q.quiesce.acquireLease({
        runKey: q.runId,
        origin,
        workerId: 'hunter-3',
        signal: null,
      })
      q.quiesce.releaseLease(q.runId, token)
    }
  })
})
