/**
 * "Verify Fix" on a finding about password guessing that an earlier version saved. Kovo no longer confirms such findings,
 * because the web answers do not show whether an app limits the guesses, so a retest shows neither a fix nor the bug.
 * The app is the only stand-in (`helpers/verify-fix-scan.ts`).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { passwordGuessing, scanOf } from './helpers/verify-fix-scan.ts'

test('an old finding about password guessing: "Verify Fix" says inconclusive, whatever the sign-in answers', async t => {
  const { app, saveOld, verifyFix } = await scanOf(t)
  const finding = saveOld(passwordGuessing(app.origin))
  for (const [now, change] of Object.entries({
    'still open': {},
    'locks the account': { isRepaired: true },
    'answers 429': { isRepaired: false, isSignInLimited: true },
  })) {
    app.resetLimits()
    app.hits.length = 0
    Object.assign(app.state, change)
    const { verdict, why } = await verifyFix(finding)
    assert.equal(verdict, 'inconclusive', `${now}: ${why}`)
    // The app judged the guesses: a retest that stopped before them would say nothing about the finding.
    assert.ok(why.split('POST /login').length > 10, why)
    assert.equal(why.includes('POST /login 429'), now === 'answers 429', why)
  }
})
