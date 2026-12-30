/**
 * "Generate verified patch" when the scan's budget does not pay for one, in a real browser on a real server: both places
 * show the server's one reason, the fix prompt is right there, and nothing else about the button changes.
 * `KOVO_UI_SHOTS_DIR=<dir>` keeps a picture of each place.
 */
import assert from 'node:assert/strict'
import { mkdirSync } from 'node:fs'
import { join, resolve } from 'node:path'
import test from 'node:test'
import type { Page } from '@playwright/test'
import { spawnKovoServer } from '../helpers/kovo-server.ts'
import {
  FINDING_TITLE,
  loopbackModel,
  seedPatchRun,
  seedPricedModel,
} from '../helpers/patch-budget-run.ts'
import { storeScratchDir } from '../helpers/store-scratch-root.ts'
import { openPrimedStore } from '../helpers/store-template.ts'
import { assertLayoutGates, settleUi } from './_gates.ts'
import { ensureUiBuilt, resolveSharedChromium } from './shared-browser-fixture.ts'

const SHOTS_DIR = process.env.KOVO_UI_SHOTS_DIR ?? ''
const NOTICE = '[data-slot="patch-over-budget"]'
const LABEL = 'Generate verified patch'
const USED_UP_LABEL = `${LABEL} (budget used up)`

type Seeded = Awaited<ReturnType<typeof seedPatchRun>>
type View = 'findings' | 'report'

test('a patch the budget does not pay for: one reason in both places, and the fix prompt beside it', async t => {
  const chromium = await resolveSharedChromium()
  if (!chromium) return t.skip('Chromium is not available')
  ensureUiBuilt()
  const model = await loopbackModel('patch')
  t.after(model.close)
  const dataDir = storeScratchDir('kovo-patch-ui-')
  const storage = openPrimedStore(dataDir)
  await seedPricedModel(storage, model.endpoint)
  const usedUp = await seedPatchRun(storage, 0)
  const littleLeft = await seedPatchRun(storage, 0.02)
  const enough = await seedPatchRun(storage, 4)
  storage.close()
  const server = await spawnKovoServer({
    dataDir,
    cwd: resolve(import.meta.dirname, '../..'),
    env: { KOVO_ALLOW_LOCAL_MODEL: '1', KOVO_ALLOW_LOCAL_LAB: '1', KOVO_PUBLIC_ORIGIN: '' },
  })
  t.after(() => server.stop())
  const browser = await chromium.launch()
  t.after(() => browser.close())
  const context = await browser.newContext({
    viewport: { width: 1280, height: 720 },
    permissions: ['clipboard-read', 'clipboard-write'],
  })
  const page = await context.newPage()
  const secret = encodeURIComponent(await server.readBootstrapSecret())
  await page.goto(`${server.origin}/?bootstrap=${secret}`)
  await page.getByRole('heading', { name: 'Projects', level: 1 }).waitFor()

  const open = async ({ runId, findingId }: Seeded, view: View) => {
    const sel = view === 'findings' ? `&sel=finding:${findingId}` : ''
    await page.goto(`${server.origin}/runs/${runId}?view=${view}${sel}`)
    if (view === 'report') await page.locator('[data-slot="report-row-toggle"]').first().click()
  }
  const press = (name: string) => page.getByRole('button', { name, exact: true }).click()
  const toast = page.getByTestId('toast-region')

  for (const [run, reason] of [
    [usedUp, 'This scan’s budget is used up: nothing is left of its $5.00.'],
    [
      littleLeft,
      'This scan’s budget is used up: $0.02 of its $5.00 is left, too little for a patch.',
    ],
  ] as const)
    for (const view of ['findings', 'report'] as const) {
      await open(run, view)
      assert.equal(await page.locator(NOTICE).count(), 0, 'the page knows nothing yet')
      await press(LABEL)
      const notice = page.locator(NOTICE)
      await notice.waitFor()
      const next = 'Copy the fix prompt for your own coding agent, then run Verify Fix.'
      assert.equal(await notice.locator('p').textContent(), `${reason} ${next}`)
      await page.getByRole('button', { name: USED_UP_LABEL, exact: true }).waitFor()
      assert.equal(await toast.textContent(), '', 'the reason is said once')
      await notice.getByRole('button', { name: 'Copy fix prompt' }).click()
      await notice.getByText('Copied!').waitFor()
      const copied = await page.evaluate(() => navigator.clipboard.readText())
      assert.ok(copied.startsWith(`# Fix: ${FINDING_TITLE}`), copied.slice(0, 80))
      await notice.getByRole('button', { name: 'Copy fix prompt' }).waitFor()
      if (run === littleLeft) await checkLayout(page, view)
    }
  assert.equal(model.state.calls, 0, 'no model call left')

  // Known from the finding: the report says so before its button is pressed.
  await open(littleLeft, 'findings')
  await press(LABEL)
  await page.locator(NOTICE).waitFor()
  await page.locator('#run-rail button', { hasText: 'Report' }).first().click()
  await page.locator('[data-slot="report-row-toggle"]').first().click()
  await page.getByRole('button', { name: USED_UP_LABEL, exact: true }).waitFor()
  await page.locator(NOTICE).waitFor()

  // Enough left: a patch is generated as before, and another failure keeps its own words.
  await open(enough, 'report')
  await press(LABEL)
  await toast.getByText('Verified patch generated').waitFor()
  assert.equal(await page.locator(NOTICE).count(), 0)
  model.state.answer = 'refuses_the_key'
  await press(LABEL)
  await toast.getByText('The provider rejected the API key.', { exact: true }).waitFor()
  assert.equal(await page.locator(NOTICE).count(), 0)
  await page.getByRole('button', { name: LABEL, exact: true }).waitFor()
})

/** Both sizes and themes, with a picture of each when asked for. */
async function checkLayout(page: Page, view: View): Promise<void> {
  if (SHOTS_DIR) mkdirSync(SHOTS_DIR, { recursive: true })
  for (const [width, height] of [
    [1440, 900],
    [1280, 720],
  ] as const)
    for (const theme of ['dark', 'light'] as const) {
      await page.setViewportSize({ width, height })
      await page.evaluate(name => {
        Object.assign(document.documentElement.dataset, { appearance: name, theme: name })
      }, theme)
      await page.locator(NOTICE).scrollIntoViewIfNeeded()
      await settleUi(page)
      const label = `patch-over-budget-${view}-${width}-${theme}`
      await assertLayoutGates(page, { label })
      if (SHOTS_DIR) await page.screenshot({ path: join(SHOTS_DIR, `${label}.png`) })
    }
}
