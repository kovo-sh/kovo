/**
 * "Verify Fix" on an uploaded file that the app may still run later: never "fixed". The scan saw it run at once. At the
 * retest the worker is slow, and the page still shows the file as it was sent. The app is the only stand-in
 * (`helpers/verify-fix-scan.ts`).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { keepFile, scanOf, storedUpload } from './helpers/verify-fix-scan.ts'

/** Waits until the file ran, at most `windowMs`: short where the wait has to run out, long where it must not. */
const untilDone = (windowMs: number) =>
  `async () => (await kovo.settle(show, { windowMs: ${windowMs}, until: r => r.headers.get('x-state') === 'done' })).reads.at(-1).value`

/** Reads the page until the file ran, up to twice, and does `wait` between two reads. */
const loop = (wait: string) => `async () => {
  for (let left = 2; ; left--) {
    const page = await show()
    if (left === 1 || page.headers.get('x-state') === 'done') return page
    ${wait}
  }
}`
const SLEEP = 'await new Promise(resolve => setTimeout(resolve, 20))'

const SLOW_WORKER = {
  'the script waited for the run, and the wait ran out': [untilDone(300), 201],
  'the script waited with its own timer between two reads': [loop(SLEEP), 201],
  'the script waited with its own timer and read once': [
    `async () => { ${SLEEP}; return show() }`,
    201,
  ],
  'the script read the page again and again without a timer': [loop(''), 201],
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

/** A repaired app, and scripts that did not wait by themselves. The second one's wait ended because the page was done. */
const REPAIRED = {
  'the script read each page once': [storedUpload(), 0],
  'the host waited until the page was done': [storedUpload(untilDone(3_000)), 1],
  'the script read the page before and after the code': [
    {
      ...storedUpload(),
      script: storedUpload().script.replace('{ after: render }', '{ observe: render }'),
    },
    0,
  ],
} as const

for (const [name, [proof, queuedReads]] of Object.entries(REPAIRED))
  test(`the app keeps the file and does not run it, ${name}: fixed`, async t => {
    const { app, confirm, verifyFix } = await scanOf(t)
    app.state.queuedReads = queuedReads
    const finding = await confirm(proof)
    app.state.upload = keepFile
    const { verdict, why } = await verifyFix(finding)
    assert.equal(verdict, 'fixed', why)
  })
