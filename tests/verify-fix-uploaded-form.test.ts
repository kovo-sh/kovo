/**
 * "Verify Fix" on code that went out in a form: only a part with a file name is an uploaded file. The app is the only
 * stand-in (`helpers/verify-fix-scan.ts`).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { formUpload, keepFile, scanOf } from './helpers/verify-fix-scan.ts'

test('a file of a form that the app no longer runs: "Verify Fix" says fixed', async t => {
  const { app, confirm, verifyFix } = await scanOf(t)
  const finding = await confirm(formUpload('name="doc"; filename="a.php"'))
  app.state.upload = keepFile
  const { verdict, why } = await verifyFix(finding)
  assert.equal(verdict, 'fixed', why)
})

test('code in a text field of a form, beside a harmless file, is no uploaded file', async t => {
  const { app, confirm, verifyFix } = await scanOf(t)
  const finding = await confirm(formUpload('name="bio"'))
  app.state.upload = keepFile
  const { verdict, why } = await verifyFix(finding)
  assert.equal(verdict, 'inconclusive', why)
})
