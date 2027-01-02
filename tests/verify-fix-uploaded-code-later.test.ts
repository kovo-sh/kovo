/**
 * "Verify Fix" on an uploaded file that the app may still run later: never "fixed". The scan saw it run at once. At the
 * retest the worker is slow, and the page still shows the file as it was sent. The app is the only stand-in
 * (`helpers/verify-fix-scan.ts`).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { scanOf, storedUpload } from './helpers/verify-fix-scan.ts'

const IS_DONE = `{ windowMs: 300, until: r => r.headers.get('x-state') === 'done' }`

const SLOW_WORKER = {
  'the script waited for the run, and the wait ran out': [
    `async () => (await kovo.settle(show, ${IS_DONE})).reads.at(-1).value`,
    201,
  ],
  'the app only queued the file': ['show', 202],
} as const

for (const [name, [render, storeStatus]] of Object.entries(SLOW_WORKER))
  test(`a slow worker has not run the file yet, ${name}: not fixed`, async t => {
    const { app, confirm, verifyFix } = await scanOf(t)
    app.state.storeStatus = storeStatus
    const finding = await confirm(storedUpload(render))
    app.state.isWorkerSlow = true
    const { verdict, why } = await verifyFix(finding)
    assert.equal(verdict, 'inconclusive', why)
    assert.match(why, /do not show that the code no longer runs/)
  })
