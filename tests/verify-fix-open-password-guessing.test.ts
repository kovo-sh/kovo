/**
 * "Verify Fix" on a sign-in that still takes guesses without end. The app is the only stand-in (`helpers/verify-fix-scan.ts`).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { passwordGuessing, scanOf } from './helpers/verify-fix-scan.ts'

test('passwords can still be guessed without end: "Verify Fix" says so', async t => {
  const { app, confirm, verifyFix } = await scanOf(t)
  const { verdict, why } = await verifyFix(await confirm(passwordGuessing(app.origin)))
  assert.equal(verdict, 'reproduced', why)
})
