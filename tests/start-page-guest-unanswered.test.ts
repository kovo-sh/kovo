// @kernel
/**
 * False-positive guard (rung 1, $0): when the start page or the read of its guest gets no usable answer, nobody knows
 * whether a guest may read the board: the claim ends `refuter_unsent` and no verdict that claims a leak is stored.
 * Real host path against a 127.0.0.1 `app-a`. Defensive QA verification only.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { PROOFS } from './helpers/made-up-cookie-proofs.ts'
import { assertGuestIsNobody, frontDoorBoard } from './helpers/made-up-cookie-start-page.ts'
import { rig, why } from './helpers/public-board-lab.ts'

describe('a guest the start page let in, whose read got no usable answer', () => {
  for (const guest of [429, 500, 'dropped'] as const)
    for (const { name, run } of PROOFS)
      it(`leaves the claim unjudged: ${guest} (${name})`, async t => {
        const app = frontDoorBoard({ start: 'guest', bare: 401, madeUp: 401, guest })
        const rt = await rig(t, app, 'both')
        const out = await rt.kernel.runProofScript(run)
        assert.equal(out.reasonCode, 'refuter_unsent', why(out))
        assert.deepEqual(rt.leakClaims(), [], 'no stored verdict claims a leak')
        assert.ok(rt.notJudgedGaps().gaps.length > 0)
        assertGuestIsNobody(app)
      })
})

describe('clean twin: a start page that hides whether it has guests', () => {
  for (const start of [429, 500, 503, 'dropped', 'to_failing', 'guest_endless'] as const)
    for (const { name, run } of PROOFS)
      it(`leaves the claim unjudged: ${start} (${name})`, async t => {
        const app = frontDoorBoard({ start, bare: 401, madeUp: 401, guest: 'notes' })
        const rt = await rig(t, app, 'both')
        const out = await rt.kernel.runProofScript(run)
        assert.equal(out.confirmed, false, why(out))
        assert.equal(out.reasonCode, 'refuter_unsent', why(out))
        assert.deepEqual(rt.leakClaims(), [], 'no stored verdict claims a leak')
        assert.ok(rt.notJudgedGaps().gaps.length > 0)
        assert.equal(app.asked.includes('guest'), false, app.asked.join())
        assertGuestIsNobody(app)
      })
})
