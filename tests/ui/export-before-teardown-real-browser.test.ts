/**
 * UI tier (real Chromium): a finished scan whose Chromium is frozen (`SIGSTOP`) in `browser.close()` keeps its files, and
 * the frozen browser is killed at the teardown deadline. `tests/export-before-teardown-browser-hang.test.ts` runs the
 * same case in the backend tier with a stub browser.
 */
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { test } from 'node:test'
import { chromium } from 'playwright-core'
import { listenDisposable } from '../helpers/disposable.ts'
import { assertHungCloseCostsNoFile, visit } from '../helpers/hung-browser-scan.ts'

test('a frozen Chromium costs no file: exported first, killed at the deadline, named', async t => {
  const executable = chromium.executablePath()
  assert.ok(existsSync(executable), `Playwright chromium not installed at ${executable}`)
  const page = await listenDisposable(
    t,
    (_req, res) => void res.writeHead(200, { 'content-type': 'text/html' }).end('<p>ok</p>'),
    { host: '127.0.0.1' },
  )
  await assertHungCloseCostsNoFile(
    t,
    (engine, signal) => visit(engine, page.origin, signal),
    pid => process.kill(-pid, 'SIGSTOP'),
  )
})
