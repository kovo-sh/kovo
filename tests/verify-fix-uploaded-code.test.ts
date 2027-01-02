/**
 * "Verify Fix" on an upload that ran code. "fixed" needs all of it: the app took the files, the harmless one came back, and
 * none ran in either round. The app is the only stand-in (`helpers/verify-fix-scan.ts`).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { keepFile, scanOf, UPLOAD } from './helpers/verify-fix-scan.ts'

test('the app no longer runs an uploaded file: "Verify Fix" says fixed', async t => {
  const { app, confirm, verifyFix } = await scanOf(t)
  const finding = await confirm(UPLOAD)
  app.state.upload = keepFile
  const { verdict, why } = await verifyFix(finding)
  assert.equal(verdict, 'fixed', why)
})

test('works: the app still runs an uploaded file, and "Verify Fix" sends the file again and says so', async t => {
  const { confirm, verifyFix } = await scanOf(t)
  const { verdict, why } = await verifyFix(await confirm(UPLOAD))
  assert.equal(verdict, 'reproduced', why)
})

test('a stored file that a later page no longer runs: "Verify Fix" says fixed', async t => {
  const { app, confirm, verifyFix } = await scanOf(t)
  const script = `
  const m = kovo.mint('mathChallenge', { openDelim: '<?php echo ', closeDelim: '; ?>' })
  const store = file => kovo.user('mia').fetch('/files', {
    method: 'POST', headers: { 'content-type': 'text/plain' }, bodyBase64: btoa(file) })
  const render = () => kovo.user('mia').fetch('/files/1')
  await kovo.setup(render)
  await kovo.control(() => store(m.benign))
  await kovo.control('afterRead', render)
  await kovo.probe(() => store(m.expr), { after: render })`
  const finding = await confirm({ ...UPLOAD, script })
  app.state.upload = keepFile
  const { verdict, why } = await verifyFix(finding)
  assert.equal(verdict, 'fixed', why)
})
