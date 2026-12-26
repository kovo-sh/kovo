/** The runs list of the built viewer in a real browser: a whole row opens its run, and coming back finds the list as it was. */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test, { type TestContext } from 'node:test'
import type { Page } from '@playwright/test'
import { Store } from '../../src/server/store.ts'
import { recordRun } from '../../tools/run-viewer/collect/manifest.ts'
import { RunViewer } from '../../tools/run-viewer/server/app.ts'
import { assertLayoutGates, settleUi } from './_gates.ts'
import { resolveSharedChromium } from './shared-browser-fixture.ts'

const REPO_ROOT = resolve(import.meta.dirname, '../..')
const SHOTS_DIR = process.env.KOVO_UI_SHOTS_DIR ?? ''
const HOST = '127.0.0.1'
const TOKEN = 'test-token-0123456789-0123456789-abcdef'
const LIST = '[aria-label="Breadcrumb"] a[href^="/"]:has-text("All runs")'

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-ui-run-viewer-rows-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Runs of two apps, enough to scroll, and two listed runs that cannot be opened. */
function makeRuns(dataDir: string): readonly string[] {
  const store = new Store(dataDir)
  const add = (name: string, count: number) => {
    const { id: projectId } = store.createProject({
      ...{ requestId: randomUUID(), name, seeds: [`https://${name}.example`] },
      environment: 'public',
    })
    return Array.from({ length: count }, () => {
      const goal = `Check every page of ${name} with both accounts, and then check them all once more`
      return store.createRun({
        ...{ requestId: randomUUID(), projectId, goal, sourceMode: 'public' },
        ...{ capabilityTier: 2, approvedPersonaIds: [], budgetUsd: 1, budgetRequests: 0 },
        ...{ maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5 },
      }).id
    })
  }
  const runIds = add('app-a', 60)
  add('app-b', 3)
  store.close()
  const labels = {
    ...{ from: 'worker-1', benchmark: 'bench', app: 'app-c', kovoVersion: null, result: null },
    ...{ costUsd: null, startedAt: 1 },
  }
  const at = '2026-01-01T00:00:00.000Z'
  const reason = 'it was still running'
  recordRun(dataDir, {
    ...{ ...labels, runId: randomUUID(), status: 'not_copied', reason, recordedAt: at },
  })
  recordRun(dataDir, {
    ...{ ...labels, runId: randomUUID(), status: 'collected', collectedAt: at, omittedFiles: [] },
  })
  return runIds
}

const pathOf = (page: Page) => new URL(page.url()).pathname
const scroller = (page: Page) => page.locator('div:has(> table)')
const scrollTop = (page: Page) => scroller(page).evaluate(element => element.scrollTop)
/** Lets a navigation that should not happen, happen. */
const settle = (page: Page) =>
  page.evaluate(() => new Promise(done => requestAnimationFrame(() => setTimeout(done, 50))))

test('a whole row opens its run, and coming back finds the list as it was', async t => {
  const chromium = await resolveSharedChromium()
  if (!chromium) return t.skip('Chromium is not available')
  const pagesDir = tempDir(t)
  const vite = join(REPO_ROOT, 'node_modules/vite/bin/vite.js')
  const build = ['build', 'tools/run-viewer', '--outDir', pagesDir, '--emptyOutDir']
  execFileSync(process.execPath, [vite, ...build], { cwd: REPO_ROOT, stdio: 'pipe' })
  const dataDir = tempDir(t)
  const runIds = makeRuns(dataDir)
  const viewer = new RunViewer({
    roots: [dataDir],
    auth: { kind: 'token', token: TOKEN },
    pagesDir,
    workRoot: tempDir(t),
  })
  const server = await viewer.listen(0, HOST)
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const base = `http://${HOST}:${(server.address() as AddressInfo).port}`
  const browser = await chromium.launch()
  t.after(() => browser.close())

  const signIn = await browser.newPage()
  await signIn.goto(base)
  await signIn.getByLabel('Access token').fill(TOKEN)
  await signIn.getByRole('button', { name: 'Sign in' }).click()
  await signIn.locator('tbody tr').first().waitFor()
  const storageState = await signIn.context().storageState()
  await signIn.close()

  const openPage = async (path: string) => {
    const context = await browser.newContext({
      storageState,
      viewport: { width: 1280, height: 720 },
    })
    const page = await context.newPage()
    await page.goto(`${base}${path}`)
    return page
  }
  const openList = async (path = '/') => {
    const page = await openPage(path)
    await page.locator('tbody tr').first().waitFor()
    return page
  }
  const rowOf = (page: Page, runId: string) =>
    page.locator('tbody tr', { has: page.locator(`a[href="/runs/${runId}"]`) })
  const runId = runIds[0]!
  const runPath = `/runs/${runId}`

  await t.test('every cell opens the run, and the row holds one plain link', async () => {
    const page = await openList()
    const row = rowOf(page, runId)
    assert.equal(await row.getByRole('link').count(), 1)
    assert.equal(await page.locator('tbody').getByRole('link').count(), 63)
    const colorOf = (selector: string) =>
      page
        .locator(selector)
        .first()
        .evaluate(element => getComputedStyle(element).color)
    assert.equal(await colorOf('tbody a'), await colorOf('main'), 'the date is plain text')
    const look = () =>
      row.evaluate(element => {
        const { cursor, backgroundColor } = getComputedStyle(element)
        return { cursor, backgroundColor }
      })
    await page.mouse.move(0, 0)
    const atRest = await look()
    await row.hover()
    assert.equal(atRest.cursor, 'pointer')
    assert.notEqual((await look()).backgroundColor, atRest.backgroundColor)

    const cells = await row.locator('td').count()
    for (let i = 0; i < cells; i += 1) {
      await row.locator('td').nth(i).click()
      await page.waitForURL(`${base}${runPath}`)
      await page.goBack()
      await row.waitFor()
    }
    await row.getByRole('link').focus()
    await page.keyboard.press('Enter')
    await page.waitForURL(`${base}${runPath}`)
    await page.context().close()
  })

  await t.test('Ctrl (Cmd on a Mac) and middle clicks open a new tab', async () => {
    const page = await openList()
    const row = rowOf(page, runId)
    for (const target of [row.locator('td').nth(4), row.getByRole('link')])
      for (const options of [
        { modifiers: ['ControlOrMeta' as const] },
        { button: 'middle' as const },
      ]) {
        const opened = page.context().waitForEvent('page')
        await target.click(options)
        const tab = await opened
        await tab.waitForURL(`${base}${runPath}`)
        await tab.close()
        assert.equal(pathOf(page), '/')
        assert.equal(page.context().pages().length, 1)
      }
    await page.context().close()
  })

  await t.test('dragging over text selects it and stays on the list', async () => {
    const page = await openList()
    const box = await rowOf(page, runId).locator('td').nth(4).boundingBox()
    assert.ok(box)
    const y = box.y + box.height / 2
    await page.mouse.move(box.x + 11, y)
    await page.mouse.down()
    await page.mouse.move(box.x + 50, y, { steps: 5 })
    await page.mouse.up()
    await settle(page)
    assert.notEqual(await page.evaluate(() => String(window.getSelection()).trim()), '')
    assert.equal(pathOf(page), '/')
    // The next plain click drops the selection and opens the run.
    await rowOf(page, runId).locator('td').nth(6).click()
    await page.waitForURL(`${base}${runPath}`)
    await page.context().close()
  })

  await t.test('a run that cannot be opened is muted and does nothing', async () => {
    const page = await openList('/?app=app-c')
    for (const state of ['not copied', 'damaged']) {
      const row = page.locator('tbody tr', { hasText: state })
      assert.equal(await row.getByRole('link').count(), 0)
      const look = () =>
        row.evaluate(element => {
          const { cursor, color, backgroundColor } = getComputedStyle(element)
          return { cursor, color, backgroundColor }
        })
      await page.mouse.move(0, 0)
      const atRest = await look()
      assert.notEqual(atRest.cursor, 'pointer')
      const plain = await page.locator('main').evaluate(element => getComputedStyle(element).color)
      assert.notEqual(atRest.color, plain)
      await row.locator('td').nth(1).click()
      await settle(page)
      assert.deepEqual(await look(), atRest)
      assert.equal(pathOf(page), '/')
    }
    await page.context().close()
  })

  await t.test('All runs and Back both return to the same filters and place', async () => {
    const page = await openList()
    await page.locator('label', { hasText: /^App/ }).locator('select').selectOption('app-a')
    await page.waitForURL(`${base}/?app=app-a`)
    const openScrolled = async (top: number) => {
      await scroller(page).evaluate((element, to) => element.scrollTo(0, to), top)
      await settle(page)
      assert.equal(await scrollTop(page), top)
      // The row in the middle of the list, so that the click itself scrolls nothing.
      const box = await scroller(page).boundingBox()
      assert.ok(box)
      await page.mouse.click(box.x + box.width / 2, box.y + box.height / 2)
      await page.waitForURL(`${base}/runs/*`)
    }
    const checkList = async (top: number, how: string) => {
      await page.locator('tbody tr').first().waitFor()
      assert.equal(new URL(page.url()).search, '?app=app-a', how)
      assert.equal(await page.locator('tbody tr').count(), 60, how)
      assert.equal(await scrollTop(page), top, how)
    }
    await openScrolled(400)
    await page.locator(LIST).click()
    await checkList(400, 'All runs')
    await openScrolled(500)
    await page.goBack()
    await checkList(500, 'Back')
    await openScrolled(300)
    await page.getByRole('link', { name: 'Working files' }).click()
    await page.waitForURL(/view=files/)
    await page.locator(LIST).click()
    await checkList(300, 'All runs from another tab of the run')

    // Another list's place is not this one's.
    await page.getByRole('button', { name: 'Clear filters' }).click()
    await page.waitForURL(`${base}/`)
    await page.goBack()
    await page.waitForURL(/view=files/)
    await page.goBack()
    await page.waitForURL(`${base}/runs/*`)
    await page.goBack()
    await page.waitForURL(`${base}/?app=app-a`)
    await checkList(0, 'Back to a list with other filters than the last one')
    await page.context().close()
  })

  await t.test('All runs from a shared link opens the whole list at its top', async () => {
    const page = await openPage(runPath)
    await page.locator(LIST).click()
    await page.locator('tbody tr').first().waitFor()
    assert.equal(page.url(), `${base}/`)
    assert.equal(await page.locator('tbody tr').count(), 65)
    assert.equal(await scrollTop(page), 0)
    await page.context().close()
  })

  await t.test('the way back is first in a header that stays on one line', async () => {
    for (const [name, path] of [
      ['rows-list', '/'],
      ['rows-run', runPath],
    ] as const) {
      const page = await openPage(path)
      await page
        .locator(path === '/' ? 'tbody tr' : LIST)
        .first()
        .waitFor()
      for (const width of [1100, 1280, 1440])
        for (const colorScheme of ['light', 'dark'] as const) {
          const label = `${name} ${width} ${colorScheme}`
          await page.setViewportSize({ width, height: width === 1440 ? 900 : 720 })
          await page.emulateMedia({ colorScheme })
          await settleUi(page)
          await assertLayoutGates(page, { label })
          if (path !== '/') {
            const header = page.getByRole('navigation', { name: 'Breadcrumb' })
            assert.equal(await header.getByRole('link').first().innerText(), '← All runs', label)
            assert.equal(await header.getByRole('link', { name: 'All runs' }).count(), 1, label)
            const boxes = await header.evaluate(element =>
              [...element.children]
                .filter(child => child.textContent)
                .map(child => {
                  const { left, right, height } = child.getBoundingClientRect()
                  return { left, right, height }
                }),
            )
            for (const [i, { left, right, height }] of boxes.entries()) {
              assert.ok(height < 30, `${label}: item ${i} wraps`)
              assert.ok(right <= width, `${label}: item ${i} leaves the page`)
              assert.ok(i === 0 || left >= boxes[i - 1]!.right, `${label}: item ${i} overlaps`)
            }
          }
          if (!SHOTS_DIR) continue
          mkdirSync(SHOTS_DIR, { recursive: true })
          await page.screenshot({ path: join(SHOTS_DIR, `${name}-${width}-${colorScheme}.png`) })
        }
      await page.context().close()
    }
  })
})
