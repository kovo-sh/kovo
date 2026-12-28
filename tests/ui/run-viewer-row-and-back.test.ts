/** The runs list of the built viewer in a real browser: a whole row opens its run, and coming back finds the list as it was. */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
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

function setStarts(dataDir: string, starts: readonly (readonly [string, number])[]): void {
  using db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
  const update = db.prepare('UPDATE runs SET created_at = ? WHERE id = ?')
  for (const [id, at] of starts) update.run(at, id)
}

/** Another run of app-a, started `at`. */
function addRun(dataDir: string, at: number): string {
  const store = new Store(dataDir)
  const { id: projectId } = store.createProject({
    ...{ requestId: randomUUID(), name: 'app-a', seeds: ['https://app-a.example'] },
    environment: 'public',
  })
  const { id } = store.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'Check app-a', sourceMode: 'public' },
    ...{ capabilityTier: 2, approvedPersonaIds: [], budgetUsd: 1, budgetRequests: 0 },
    ...{ maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5 },
  })
  store.close()
  setStarts(dataDir, [[id, at]])
  return id
}

/** Runs of two apps, more than one page, and two listed runs that cannot be opened. */
function makeRuns(dataDir: string): readonly string[] {
  const store = new Store(dataDir)
  const add = (name: string, count: number, startedAt: number) => {
    const { id: projectId } = store.createProject({
      ...{ requestId: randomUUID(), name, seeds: [`https://${name}.example`] },
      environment: 'public',
    })
    const ids = Array.from({ length: count }, () => {
      const goal = `Check every page of ${name} with both accounts, and then check them all once more`
      return store.createRun({
        ...{ requestId: randomUUID(), projectId, goal, sourceMode: 'public' },
        ...{ capabilityTier: 2, approvedPersonaIds: [], budgetUsd: 1, budgetRequests: 0 },
        ...{ maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5 },
      }).id
    })
    // Each a second after the one before, so that their order is known.
    ids.forEach((id, i) => started.push([id, startedAt + i * 1_000]))
    return ids
  }
  const started: [string, number][] = []
  const at0 = Date.parse('2026-01-01T00:00:00.000Z')
  const runIds = add('app-a', 60, at0)
  add('app-b', 3, at0 + 3_600_000)
  store.close()
  setStarts(dataDir, started)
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
  const runId = runIds.at(-1)!
  const runPath = `/runs/${runId}`

  await t.test('every cell opens the run, and the row holds one plain link', async () => {
    const page = await openList()
    const row = rowOf(page, runId)
    assert.equal(await row.getByRole('link').count(), 1)
    // 63 runs that open and two that do not, over two pages.
    assert.equal(await page.locator('tbody').getByRole('link').count(), 50)
    const second = await openList('/?page=2')
    assert.equal(await second.locator('tbody').getByRole('link').count(), 13)
    assert.equal(await second.locator('tbody tr').count(), 15)
    await second.context().close()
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
    await page.getByText('Runs 1–50 of 60', { exact: true }).waitFor()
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
      assert.equal(await page.locator('tbody tr').count(), 50, how)
      await page.getByText('Runs 1–50 of 60', { exact: true }).waitFor()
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

    // Nor when the address leaves the other list before it was ever drawn.
    await openScrolled(300)
    await page.locator(LIST).click()
    await checkList(300, 'All runs once more')
    const drawn = await page.evaluate(async () => {
      const clear = [...document.querySelectorAll('button')].find(
        button => button.textContent === 'Clear filters',
      )!
      const run = document.querySelector<HTMLAnchorElement>('tbody a')!
      clear.click()
      // Only microtasks: the address changes in one, and React draws in a later task.
      for (let i = 0; i < 100 && location.search !== ''; i += 1) await Promise.resolve()
      const { search } = location
      const isCleared = !clear.isConnected
      run.click()
      return { search, isCleared }
    })
    assert.deepEqual(drawn, { search: '', isCleared: false })
    await page.waitForURL(`${base}/runs/*`)
    await page.locator(LIST).click()
    await page.getByText('Runs 1–50 of 65', { exact: true }).waitFor()
    assert.equal(page.url(), `${base}/`)
    assert.equal(await scrollTop(page), 0)
    await page.context().close()
  })

  await t.test('All runs from a shared link opens the whole list at its top', async () => {
    const page = await openPage(runPath)
    await page.locator(LIST).click()
    await page.locator('tbody tr').first().waitFor()
    assert.equal(page.url(), `${base}/`)
    assert.equal(await page.locator('tbody tr').count(), 50)
    await page.getByText('Runs 1–50 of 65', { exact: true }).waitFor()
    assert.equal(await scrollTop(page), 0)
    await page.context().close()
  })

  await t.test('pages are in the address, and coming back finds the page and place', async () => {
    const page = await openList('/?app=app-a')
    const range = (text: string) => page.getByText(text, { exact: true }).waitFor()
    await page.getByRole('button', { name: 'Next' }).click()
    await range('Runs 51–60 of 60')
    assert.equal(page.url(), `${base}/?app=app-a&page=2`)
    assert.equal(await page.getByRole('button', { name: 'Next' }).isDisabled(), true)
    await page.setViewportSize({ width: 1280, height: 320 })
    for (const back of ['Back', 'All runs']) {
      await scroller(page).evaluate(element => element.scrollTo(0, 60))
      await settle(page)
      await rowOf(page, runIds[5]!).locator('td').nth(1).click()
      await page.waitForURL(`${base}/runs/*`)
      await (back === 'Back' ? page.goBack() : page.locator(LIST).click())
      await range('Runs 51–60 of 60')
      assert.equal(new URL(page.url()).search, '?app=app-a&page=2', back)
      assert.equal(await scrollTop(page), 60, back)
    }
    await page.locator('label', { hasText: /^App/ }).locator('select').selectOption('app-b')
    await range('Runs 1–3 of 3')
    assert.equal(page.url(), `${base}/?app=app-b`)

    await page.goto(`${base}/?page=999`)
    await range('Runs 51–65 of 65')
    await page.waitForURL(`${base}/?page=2`)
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

  // Last, as it adds runs.
  await t.test('new runs move no row that is being read', async () => {
    const context = await browser.newContext({
      storageState,
      viewport: { width: 1280, height: 720 },
    })
    const page = await context.newPage()
    await page.clock.install()
    const firstLink = () => page.locator('tbody tr').first().getByRole('link').getAttribute('href')
    const poll = async () => {
      const answer = page.waitForResponse(response => response.url().includes('/api/runs'))
      await page.clock.runFor(10_000)
      const status = (await answer).status()
      await settle(page)
      return status
    }
    const banner = page.getByRole('button', { name: /new runs?$/ })
    await page.goto(base)
    await page.locator('tbody tr').first().waitFor()
    assert.equal(await poll(), 304)

    const later = Date.parse('2026-01-02T00:00:00.000Z')
    const atTop = addRun(dataDir, later)
    assert.equal(await poll(), 200)
    assert.equal(await firstLink(), `/runs/${atTop}`)
    assert.equal(await banner.count(), 0)

    await scroller(page).evaluate(element => element.scrollTo(0, 300))
    await settle(page)
    const rows = await page.locator('tbody').innerHTML()
    addRun(dataDir, later + 1_000)
    // Started earlier than the rows in view, as a run copied late is.
    addRun(dataDir, Date.parse('2026-01-01T00:00:40.500Z'))
    const newest = addRun(dataDir, later + 2_000)
    await poll()
    assert.equal(await banner.innerText(), '3 new runs')
    assert.equal(await page.locator('tbody').innerHTML(), rows)
    assert.equal(await scrollTop(page), 300)
    assert.equal(await poll(), 304)
    await banner.click()
    await page.locator(`tbody tr:first-child a[href="/runs/${newest}"]`).waitFor()
    assert.equal(await scrollTop(page), 0)
    assert.equal(await banner.count(), 0)

    await page.getByRole('button', { name: 'Page 2' }).click()
    await page.getByText('Runs 51–69 of 69', { exact: true }).waitFor()
    const older = await page.locator('tbody').innerHTML()
    const last = addRun(dataDir, later + 3_000)
    await poll()
    assert.equal(await banner.innerText(), '1 new run')
    assert.equal(await page.locator('tbody').innerHTML(), older)
    if (SHOTS_DIR) await page.screenshot({ path: join(SHOTS_DIR, 'rows-new-runs.png') })
    await banner.click()
    await page.locator(`tbody tr:first-child a[href="/runs/${last}"]`).waitFor()
    assert.equal(page.url(), `${base}/`)
    await context.close()
  })
})
