/**
 * "Verify Fix" on an uploaded file, with a script that waits until two reads of the page are the same: a page that still
 * waits for its worker stands still too, so this is never "fixed". The app is the only stand-in
 * (`helpers/verify-fix-scan.ts`).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { scanOf, storedUpload } from './helpers/verify-fix-scan.ts'

test('the page stood still before a slow worker ran the file: not fixed', async t => {
  const { app, confirm, verifyFix } = await scanOf(t)
  const render = 'async () => (await kovo.settle(show)).reads.at(-1).value'
  const finding = await confirm(storedUpload(render))
  app.state.isWorkerSlow = true
  const { verdict, why } = await verifyFix(finding)
  assert.equal(verdict, 'inconclusive', why)
  assert.match(why, /do not show that the code no longer runs/)
})
