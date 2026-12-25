/**
 * The unlink confirmation and its success notice must state what the unlink RPC does to specs: the ones imported from
 * the repo are deleted (edits included), manually added ones stay. Real server, real store, real Chromium.
 *
 * Set `KOVO_UNLINK_SCREENSHOT_DIR=<dir>` to capture the dialog at 1280x720 and 1440x900, light and dark.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import type { Locator } from '@playwright/test'
import { newProject } from '../../src/domain.ts'
import { projectReposDir } from '../../src/server/remediation/github-repo-sync.ts'
import { spawnKovoServer } from '../helpers/kovo-server.ts'
import { openPrimedStore, STORE_DB_FILE } from '../helpers/store-template.ts'
import { ensureUiBuilt, launchBesideBoot, resolveSharedChromium } from './shared-browser-fixture.ts'

const content = 'openapi: 3.1.0\ninfo:\n  title: Demo\n  version: 1.0.0\npaths: {}\n'

function fitsWithoutClipping(dialog: Locator): Promise<boolean> {
  return dialog.evaluate(el => {
    const box = el.getBoundingClientRect()
    return (
      el.scrollWidth <= el.clientWidth &&
      el.scrollHeight <= el.clientHeight + 2 &&
      box.bottom <= innerHeight
    )
  })
}

test('unlink dialog says repo specs are deleted, and unlinking deletes exactly those', async t => {
  const chromium = await resolveSharedChromium()
  if (!chromium) return t.skip('Playwright/Chromium unavailable')
  ensureUiBuilt()
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-unlink-ui-'))
  t.after(() => rmSync(dataDir, { recursive: true, force: true }))
  const store = openPrimedStore(dataDir)
  const project = store.createProject(
    newProject.parse({
      requestId: randomUUID(),
      name: 'Unlink copy',
      seeds: ['https://app.example.test'],
    }),
  )
  for (const name of ['acme/app-a:openapi.yaml', 'manual.yaml']) {
    store.upsertProjectSpecRaw(project.id, { name, kind: 'openapi', content })
  }
  store.close() // the server takes the data directory's exclusive lock
  const checkout = join(projectReposDir(dataDir, project.id), 'acme', 'app-a')
  mkdirSync(checkout, { recursive: true })
  writeFileSync(join(checkout, 'openapi.yaml'), content)

  const { browser, booted: server } = await launchBesideBoot(
    chromium,
    () => spawnKovoServer({ dataDir, env: { KOVO_OFFLINE: '1', KOVO_PUBLIC_ORIGIN: '' } }),
    s => s.stop(),
  )
  t.after(() => server.stop())
  t.after(() => browser.close())
  const page = await browser.newPage({ viewport: { width: 1280, height: 720 } })
  const secret = await server.readBootstrapSecret()
  await page.goto(`${server.origin}/?bootstrap=${encodeURIComponent(secret)}`, {
    waitUntil: 'domcontentloaded',
  })
  await page.goto(`${server.origin}/projects/${project.id}?tab=sources`, {
    waitUntil: 'networkidle',
  })
  await page.getByRole('button', { name: 'Unlink', exact: true }).click()

  const dialog = page.getByRole('alertdialog')
  await dialog.waitFor({ state: 'visible' })
  const copy = (await dialog.innerText()).replace(/\s+/g, ' ')
  assert.doesNotMatch(copy, /specs remain/)
  assert.match(
    copy,
    /Specs imported from this repository are deleted too, including any edits you made to them/,
  )
  assert.match(copy, /Specs you added manually stay/)

  const shots = process.env.KOVO_UNLINK_SCREENSHOT_DIR
  if (shots) mkdirSync(shots, { recursive: true })
  for (const theme of ['light', 'dark']) {
    await page.evaluate(value => localStorage.setItem('kovo-appearance', value), theme)
    await page.reload({ waitUntil: 'networkidle' })
    assert.equal(await page.locator('html').getAttribute('data-theme'), theme)
    await page.getByRole('button', { name: 'Unlink', exact: true }).click()
    await dialog.waitFor({ state: 'visible' })
    for (const [width, height] of [
      [1280, 720],
      [1440, 900],
    ] as const) {
      await page.setViewportSize({ width, height })
      const fits = await fitsWithoutClipping(dialog)
      assert.ok(fits, `${theme} dialog must fit without clipping at ${width}x${height}`)
      if (shots)
        await page.screenshot({
          path: join(shots, `unlink-${width}-${theme}.png`),
          animations: 'disabled',
        })
    }
  }

  await dialog.getByRole('button', { name: 'Unlink repository' }).click()
  await page
    .getByText('Unlinked repository "acme/app-a" and deleted the specs imported from it.')
    .waitFor()
  const db = new DatabaseSync(join(dataDir, STORE_DB_FILE), { readOnly: true })
  t.after(() => db.close())
  const left = db.prepare('SELECT name FROM project_specs WHERE project_id = ?').all(project.id)
  assert.deepEqual(
    left.map(row => row.name),
    ['manual.yaml'],
  )
})
