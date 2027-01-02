/**
 * "Verify Fix" on a sign-in that answers a guesser 429 by a limit that is not known to protect the guessed account: never
 * "fixed". The app is the only stand-in (`helpers/verify-fix-scan.ts`).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { passwordGuessing, scanOf } from './helpers/verify-fix-scan.ts'

/** What the limit counts by, and what the user reads. */
const NOT_OF_THE_ACCOUNT = {
  address: /another account/,
  cookie: /new session/,
  address_until_next_account: /not clear/,
  account_others_broken: /not clear/,
} as const

test('a 429 that the guessed account did not cause is no fix', async t => {
  const { app, confirm, verifyFix } = await scanOf(t)
  const finding = await confirm(passwordGuessing(app.origin))
  app.state.isSignInLimited = true
  for (const [by, reason] of Object.entries(NOT_OF_THE_ACCOUNT)) {
    app.resetLimits()
    app.hits.length = 0
    app.state.signInLimit = by as keyof typeof NOT_OF_THE_ACCOUNT
    const { verdict, why } = await verifyFix(finding)
    assert.equal(verdict, 'inconclusive', `${by}: ${why}`)
    assert.match(why, reason)
  }
})
