/**
 * "Verify Fix" on a sign-in that now answers 429 to a guesser. The app is the only stand-in (`helpers/verify-fix-scan.ts`).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { passwordGuessing, scanOf } from './helpers/verify-fix-scan.ts'

test('the sign-in answers 429 after five wrong passwords: "Verify Fix" says fixed', async t => {
  const { app, confirm, verifyFix } = await scanOf(t)
  const finding = await confirm(passwordGuessing(app.origin))
  app.state.isSignInLimited = true
  const { verdict, why } = await verifyFix(finding)
  assert.equal(verdict, 'fixed', why)
})
