/**
 * UI tier (real Chromium): the host's sandboxed headless Chromium, launched through the production
 * `buildPlaywrightChromiumLaunchOptions` + `launchPlaywrightChromium` builder (sandbox on), boots and loads a
 * 127.0.0.1 page in < 3s. Split out of `tests/docker-boundary-fidelity.test.ts` (backend fast gate, real
 * kovo-worker:v4 container checks + static Chromium seccomp parity) because the backend gate never launches Chromium.
 *
 * Defensive QA verification only: loopback-only benign canary page.
 */
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../../src/server/boundary/browser/launch.ts'
import { assertLayoutGates } from './_gates.ts'
import { checkPerfBudget } from '../helpers/perf-budget.ts'

describe('host headless Chromium loopback boot', () => {
  test('sandboxed headless Chromium loads a 127.0.0.1 page (< 3s) when the Playwright browser is installed', async t => {
    const executable = (await import('playwright-core')).chromium.executablePath()
    if (!existsSync(executable)) return t.skip(`Playwright chromium not installed at ${executable}`)
    const server = createServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/html' })
      res.end('<!doctype html><title>fidelity</title><p id="c">loopback-canary</p>')
    })
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
    const started = Date.now()
    type B = import('playwright-core').Browser
    let browser: B | undefined
    try {
      browser = await launchPlaywrightChromium<B>(buildPlaywrightChromiumLaunchOptions({ env: {} }))
      const page = await browser.newPage()
      await page.goto(`http://127.0.0.1:${(server.address() as AddressInfo).port}/`, {
        timeout: 3_000,
      })
      assert.equal(await page.textContent('#c'), 'loopback-canary')
      checkPerfBudget({
        file: import.meta.filename,
        name: 'sandboxed-headless-chromium-loads-a-127',
        ms: Date.now() - started,
        budgetMs: 3_000,
      })
      await assertLayoutGates(page, { label: 'host chromium loopback canary' })
    } finally {
      await browser?.close()
      await new Promise(r => server.close(r))
    }
  })
})
