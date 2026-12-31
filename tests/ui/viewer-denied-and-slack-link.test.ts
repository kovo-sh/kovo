/**
 * Two things a teammate does with a run, in a real browser on a real server: open it from a link on another site, and
 * press Verify Fix as a Viewer. `KOVO_UI_SHOTS_DIR=<dir>` keeps pictures of the refusal.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdirSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { accessDenial } from '../../src/server/app/rbac.ts'
import { spawnKovoServer } from '../helpers/kovo-server.ts'
import { FINDING_TITLE, seedPatchRun } from '../helpers/patch-budget-run.ts'
import { storeScratchDir } from '../helpers/store-scratch-root.ts'
import { openPrimedStore } from '../helpers/store-template.ts'
import { assertLayoutGates, settleUi } from './_gates.ts'
import { ensureUiBuilt, resolveSharedChromium } from './shared-browser-fixture.ts'

const SHOTS_DIR = process.env.KOVO_UI_SHOTS_DIR ?? ''
const MEMBER = { userId: 'u1', githubLogin: 'acme-audit', createdAt: 0 }

test('a run opens from a link on another site, and a refused Verify Fix is explained once', async t => {
  const chromium = await resolveSharedChromium()
  if (!chromium) return t.skip('Chromium is not available')
  ensureUiBuilt()
  const dataDir = storeScratchDir('kovo-viewer-ui-')
  const storage = openPrimedStore(dataDir)
  const { runId, findingId } = await seedPatchRun(storage, 4)
  storage.close()
  const server = await spawnKovoServer({
    dataDir,
    cwd: resolve(import.meta.dirname, '../..'),
    env: { KOVO_ALLOW_LOCAL_LAB: '1', KOVO_PUBLIC_ORIGIN: '' },
  })
  t.after(async () => {
    await server.stop()
    rmSync(dataDir, { recursive: true, force: true })
  })
  const browser = await chromium.launch()
  t.after(() => browser.close())
  const page = await browser.newPage({ viewport: { width: 1280, height: 720 } })
  await page.goto(`${server.origin}/?bootstrap=${await server.readBootstrapSecret()}`)
  await page.getByRole('heading', { name: 'Projects', level: 1 }).waitFor()

  // `localhost` and `127.0.0.1` are different sites, as Slack and Kovo are.
  const runUrl = `${server.origin}/runs/${runId}?view=findings&sel=finding:${findingId}`
  const chat = createServer((_req, res) =>
    res
      .writeHead(200, { 'content-type': 'text/html' })
      .end(`<a href="${runUrl.replace('&', '&amp;')}">Open run</a>`),
  )
  chat.listen(0, 'localhost')
  await once(chat, 'listening')
  t.after(() => {
    chat.closeAllConnections()
    chat.close()
  })
  await page.goto(`http://localhost:${(chat.address() as AddressInfo).port}/`)
  const [opened] = await Promise.all([
    page.waitForResponse(r => r.url() === runUrl),
    page.getByRole('link', { name: 'Open run' }).click(),
  ])
  assert.equal((await opened.request().allHeaders())['sec-fetch-site'], 'cross-site')
  assert.equal(opened.status(), 200)
  await page.getByText(FINDING_TITLE).first().waitFor()

  // The answer the server gives a Viewer (tests/pro-license-team-rbac.test.ts drives the server side of it).
  const denial = accessDenial({ kind: 'member', member: { ...MEMBER, role: 'viewer' } }, 'operate')!
  await page.route('**/_serverFn/**', route =>
    route.request().method() === 'POST'
      ? route.fulfill({ status: 403, contentType: 'text/plain; charset=utf-8', body: denial })
      : route.continue(),
  )
  await settleUi(page)
  await page.getByTestId('verify-fix').click()
  const notice = page.getByTestId('verify-fix-error')
  await notice.waitFor()
  assert.ok((await notice.textContent())?.includes(denial))
  assert.equal(await page.getByText(denial).count(), 1, 'the reason is said once')
  assert.equal(await page.getByTestId('run-error-banner').count(), 0)
  if (SHOTS_DIR) mkdirSync(SHOTS_DIR, { recursive: true })
  for (const [width, height] of [
    [1280, 720],
    [1440, 900],
  ] as const)
    for (const theme of ['dark', 'light'] as const) {
      await page.setViewportSize({ width, height })
      await page.evaluate(name => {
        Object.assign(document.documentElement.dataset, { appearance: name, theme: name })
      }, theme)
      await settleUi(page)
      const label = `viewer-denied-${width}-${theme}`
      await assertLayoutGates(page, { label, cta: '[data-testid="verify-fix"]' })
      if (SHOTS_DIR) await page.screenshot({ path: join(SHOTS_DIR, `${label}.png`) })
    }

  // The report has no notice of its own, so there the toast says it, still without the run-error banner.
  await page.locator('#run-rail button', { hasText: 'Report' }).first().click()
  await page.locator('[data-slot="report-row-toggle"]').first().click()
  await page.getByRole('button', { name: 'Verify Fix', exact: true }).first().click()
  await page.getByTestId('toast-region').getByText(denial).waitFor()
  assert.equal(await page.getByTestId('run-error-banner').count(), 0)

  // Any other failure keeps the banner.
  await page.unroute('**/_serverFn/**')
  await page.route('**/_serverFn/**', route =>
    route.request().method() === 'POST'
      ? route.fulfill({ status: 500, contentType: 'text/plain', body: 'The disk is full.' })
      : route.continue(),
  )
  await page.getByRole('button', { name: 'Verify Fix', exact: true }).first().click()
  await page.getByTestId('run-error-banner').getByText('The disk is full.').waitFor()
})
