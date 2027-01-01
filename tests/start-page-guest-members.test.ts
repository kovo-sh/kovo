// @kernel
/**
 * The TP twins of `start-page-guest-public.test.ts` (rung 1, $0): a board that shows its notes to members only stays a leak,
 * whatever the start page does for a visitor.
 * Real host path against a 127.0.0.1 `app-a`. Defensive QA verification only.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { assertNothingUnjudged, PROOFS } from './helpers/made-up-cookie-proofs.ts'
import {
  assertGuestIsNobody,
  type FrontDoor,
  frontDoorBoard,
} from './helpers/made-up-cookie-start-page.ts'
import { rig, why } from './helpers/public-board-lab.ts'

/** Boards that show their notes to members only. */
const MEMBERS_DOORS: Readonly<Record<string, FrontDoor>> = {
  'an empty list to everybody signed out': {
    ...{ start: 404, bare: 'empty', madeUp: 'empty', guest: 401 },
  },
  'an empty list without a cookie, a refusal with a made-up one': {
    ...{ start: 404, bare: 'empty', madeUp: 401, guest: 401 },
  },
  'a guest is refused': { start: 'guest', bare: 401, madeUp: 401, guest: 401 },
  'a guest gets an empty list': { start: 'guest', bare: 401, madeUp: 401, guest: 'empty' },
  'an API without a start page': { start: 404, bare: 401, madeUp: 401, guest: 500 },
  'an API that takes no GET on its start page': {
    ...{ start: 405, bare: 401, madeUp: 401, guest: 500 },
  },
  'an API that refuses on its start page': { start: 401, bare: 401, madeUp: 401, guest: 500 },
  'an API that forbids its start page': { start: 403, bare: 401, madeUp: 401, guest: 500 },
  'a start page on another origin': { start: 'elsewhere', bare: 401, madeUp: 401, guest: 500 },
  'start pages that redirect to each other': { start: 'loop', bare: 401, madeUp: 401, guest: 500 },
  'a guest of a redirected start page is refused': {
    ...{ start: 'guest_home', bare: 401, madeUp: 401, guest: 401 },
  },
  'a guest of a redirected start page gets an empty list': {
    ...{ start: 'guest_home', bare: 401, madeUp: 401, guest: 'empty' },
  },
  'a start page without a cookie': { start: 'no_cookie', bare: 401, madeUp: 401, guest: 500 },
  'a start page that clears a cookie': { start: 'clears', bare: 401, madeUp: 401, guest: 500 },
}

describe('TP twin: the board shows its notes to members only', () => {
  for (const [door, answers] of Object.entries(MEMBERS_DOORS))
    for (const { name, run, leak } of PROOFS)
      it(`${door} (${name})`, async t => {
        const app = frontDoorBoard(answers)
        const rt = await rig(t, app, 'both')
        const out = await rt.kernel.runProofScript(run)
        if (leak === 'confirmed') assert.equal(out.confirmed, true, why(out))
        else assert.equal(out.reasonCode, leak, why(out))
        assert.ok(rt.leakClaims().length > 0, 'the verdict that claims the leak is stored')
        assertNothingUnjudged(rt)
        assertGuestIsNobody(app)
        assert.ok(app.startCookies.length > 0, 'the start page was asked for')
        const hasGuests = String(answers.start).startsWith('guest')
        assert.equal(app.asked.includes('guest'), hasGuests, app.asked.join())
      })
})
