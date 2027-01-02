/**
 * "Verify Fix" on a limited sign-in, where the project holds one account of it: nothing shows whose limit answered.
 * The app is the only stand-in (`helpers/verify-fix-scan.ts`).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { passwordGuessing, scanOf } from './helpers/verify-fix-scan.ts'

test('no second account to compare with: "Verify Fix" does not say fixed, and says why', async t => {
  const { app, confirm, verifyFix } = await scanOf(t, { hasOneSignIn: true })
  const finding = await confirm(passwordGuessing(app.origin))
  app.state.isSignInLimited = true
  const { verdict, why } = await verifyFix(finding)
  assert.equal(verdict, 'inconclusive', why)
  assert.match(why, /second account/)
})
