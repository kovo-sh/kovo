/**
 * The column widths of the run viewer's two tables in a real browser: dragged, fitted, moved by keyboard, reset, and kept.
 * The run has several hundred open rows. Set `KOVO_UI_SHOTS_DIR=<dir>` to also capture screenshots.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { Page } from '@playwright/test'
import { openRunTimelineViewer } from '../helpers/run-timeline-viewer.ts'
import { recordSyntheticLoop } from '../helpers/synthetic-loop-run.ts'
import { settleUi } from './_gates.ts'
import { resolveSharedChromium } from './shared-browser-fixture.ts'

const FAILED_TURNS = 300
const TIMELINE_KEY = 'kovo-run-viewer.timeline-column-widths'
const BESIDE_PANEL_KEY = 'kovo-run-viewer.timeline-column-widths-beside-panel'
const RUNS_KEY = 'kovo-run-viewer.runs-column-widths'
const TIMELINE_COLUMNS = ['Name', 'Status', 'Result', 'Started', 'Time', 'Waterfall']
const RUNS_COLUMNS = ['Started', 'Benchmark', 'App', 'Version', 'Result', 'Cost', 'From']

/** One table of the page, by what a reader sees of it. */
function tableOn(page: Page, names: readonly string[]) {
  // Waterfall's header also says how long the run took.
  const header = (name: string) => page.getByRole('columnheader', { name: new RegExp(`^${name}`) })
  const line = (name: string) =>
    page.getByRole('separator', { name: `Resize ${name} column`, exact: true })
  const widths = async () => {
    await settleUi(page)
    const boxes = await Promise.all(names.map(name => header(name).boundingBox()))
    return Object.fromEntries(names.map((name, i) => [name, boxes[i]!.width]))
  }
  const middle = async (name: string) => {
    const box = (await line(name).boundingBox())!
    return { x: box.x + box.width / 2, y: box.y + box.height / 2 }
  }
  const drag = async (name: string, by: number) => {
    const { x, y } = await middle(name)
    await page.mouse.move(x, y)
    await page.mouse.down()
    // Down over the rows, where the button is let go.
    await page.mouse.move(x + by, y + 40, { steps: 8 })
    await page.mouse.up()
  }
  const reset = async (name: string) => {
    await header(name).click({ button: 'right' })
    await page.getByRole('menuitem', { name: 'Reset column widths' }).click()
    await page.getByRole('menu').waitFor({ state: 'detached' })
  }
  return { header, line, widths, middle, drag, reset }
}
type Table = ReturnType<typeof tableOn>
type Widths = Awaited<ReturnType<Table['widths']>>

const near = (actual: number, expected: number, what: string) =>
  assert.ok(Math.abs(actual - expected) <= 1.5, `${what}: ${actual}, expected ${expected}`)
/** Every column of `expected` but the last, which has the rest of the room. */
const sameWidths = (actual: Widths, expected: Widths, what: string) => {
  for (const name of Object.keys(expected).slice(0, -1))
    near(actual[name]!, expected[name]!, `${what}, ${name}`)
}
const saved = (page: Page, key: string) => page.evaluate(k => localStorage.getItem(k), key)

test('column widths', async t => {
  const chromium = await resolveSharedChromium()
  if (!chromium) return t.skip('Chromium is not available')
  const viewer = await openRunTimelineViewer(
    t,
    () => chromium.launch(),
    async ({ store, newRun }) => {
      const runId = newRun('Check app-a')
      const failed = new Set(Array.from({ length: FAILED_TURNS }, (_, i) => i + 1))
      await recordSyntheticLoop(store, runId, FAILED_TURNS, failed)
      return { runId }
    },
  )
  const { origin, page, pageErrors, row, chat, checkLayout } = viewer
  const { runId } = viewer.runs
  page.setDefaultTimeout(10_000)
  const runUrl = `${origin}/runs/${runId}?open=continuous_loop.root`
  const timeline = tableOn(page, TIMELINE_COLUMNS)
  const grid = page.getByRole('treegrid')
  const root = page.locator('[data-row="root"]')
  const failedRow = page.locator('[data-row="root.turn-1"]')
  const guide = page.locator('[data-column-guide]')
  const overflow = () => grid.evaluate(el => el.scrollWidth - el.clientWidth)
  const openRun = async () => {
    await page.goto(runUrl)
    await failedRow.waitFor()
  }
  /** Every row keeps to the headers, and a failed turn's words to the first three of them. */
  const assertRowsFollow = async () => {
    const [name, result, time] = await Promise.all(
      ['Name', 'Result', 'Time'].map(id => timeline.header(id).boundingBox()),
    )
    const cells = failedRow.getByRole('gridcell')
    const words = (await cells.first().boundingBox())!
    near(words.x, name!.x, 'the failed turn starts with Name')
    near(words.x + words.width, result!.x + result!.width, 'the failed turn ends with Result')
    for (const box of [
      await cells.nth(2).boundingBox(),
      await root.getByRole('gridcell').nth(4).boundingBox(),
    ]) {
      near(box!.x, time!.x, 'Time starts')
      near(box!.width, time!.width, 'Time is as wide')
    }
  }
  let initial: Widths = {}

  await t.test('a drag moves a guide, and its own column once it ends', async () => {
    await openRun()
    assert.ok((await page.locator('[data-row]').count()) > FAILED_TURNS)
    initial = await timeline.widths()
    assert.equal(await grid.getAttribute('style'), null, 'the default widths are the page’s own')
    await checkLayout('widths-before')

    const line = timeline.line('Result')
    const lineColor = () => line.evaluate(el => getComputedStyle(el, '::before').backgroundColor)
    const atRest = await lineColor()
    const { x, y } = await timeline.middle('Result')
    await page.mouse.move(x, y)
    assert.notEqual(await lineColor(), atRest, 'the line shows on hover')
    assert.equal(await line.evaluate(el => getComputedStyle(el).cursor), 'col-resize')

    await grid.evaluate(el => {
      const seen: string[] = []
      const observer = new MutationObserver(changes => {
        for (const { target } of changes)
          if (target !== el && (target as Element).closest('[data-row]')) seen.push('row')
      })
      observer.observe(el, { subtree: true, childList: true, attributes: true })
      Object.assign(window, { seen, observer })
    })
    assert.equal(await guide.count(), 0)
    await page.mouse.down()
    const start = (await guide.boundingBox())!
    near(start.x + start.width / 2, x, 'the guide starts on the line')
    await page.mouse.move(x + 60, y + 40, { steps: 30 })
    assert.deepEqual(await timeline.widths(), initial, 'no column moves during the drag')
    const moved = (await guide.boundingBox())!
    near(moved.x, start.x + 60, 'the guide follows the pointer')
    const table = (await grid.boundingBox())!
    near(moved.y, table.y, 'the guide starts at the top of the table')
    near(moved.height, table.height, 'the guide is as high as the table')
    const changedRows = await page.evaluate(() => {
      const { seen, observer } = window as unknown as {
        seen: string[]
        observer: MutationObserver
      }
      observer.disconnect()
      return seen.length
    })
    assert.equal(changedRows, 0)
    // Resizes the window, which rightly draws the bars' marks again: only after the rows were watched.
    await checkLayout('widths-dragging')
    assert.equal(await saved(page, TIMELINE_KEY), null, 'nothing is kept before the end')
    await page.mouse.up()

    const after = await timeline.widths()
    assert.equal(await guide.count(), 0, 'the guide is gone')
    sameWidths(after, { ...initial, Result: initial.Result! + 60 }, 'dragged')
    const kept = JSON.parse((await saved(page, TIMELINE_KEY))!) as Record<string, number>
    near(kept.result!, after.Result!, 'the width that is kept')
    const said = Number(await line.getAttribute('aria-valuenow'))
    near(said, after.Result!, 'the headers are measured again')
    assert.ok(after.Waterfall! < initial.Waterfall!, 'Waterfall gives the room')
    await assertRowsFollow()
  })

  await t.test('the table’s own element changes once per drag, when it ends', async () => {
    const before = await timeline.widths()
    const { x, y } = await timeline.middle('Name')
    await page.mouse.move(x, y)
    await grid.evaluate(el => {
      const styles: (string | null)[] = []
      new MutationObserver(() => styles.push(el.getAttribute('style'))).observe(el, {
        attributes: true,
      })
      Object.assign(window, { styles })
    })
    const styles = () =>
      page.evaluate(() => (window as unknown as { styles: (string | null)[] }).styles)
    await page.mouse.down()
    for (const by of [15, 30, -900, 45]) {
      await page.mouse.move(x + by, y + 40, { steps: 5 })
      await settleUi(page)
      assert.deepEqual(await styles(), [], `dragged by ${by}`)
      if (by !== -900) continue
      const min = Number(await timeline.line('Name').getAttribute('aria-valuemin'))
      const at = (await guide.boundingBox())!
      near(at.x + at.width / 2, x - before.Name! + min, 'the guide stops at the header')
    }
    await page.mouse.up()
    sameWidths(await timeline.widths(), { ...before, Name: before.Name! + 45 }, 'dragged')
    assert.equal((await styles()).length, 1)
    await timeline.drag('Name', -45)
  })

  await t.test('neither a click nor a drag on a line opens a row or a chat', async () => {
    const before = page.url()
    await timeline.line('Status').click()
    await timeline.drag('Name', 30)
    await timeline.drag('Name', -30)
    await timeline.line('Name').press('Enter')
    await settleUi(page)
    assert.equal(page.url(), before)
    assert.equal(await chat.count(), 0)
  })

  await t.test('the widths are there after a reload', async () => {
    const before = await timeline.widths()
    await page.reload()
    await failedRow.waitFor()
    sameWidths(await timeline.widths(), before, 'reloaded')
  })

  await t.test('without room left, the table scrolls sideways and squeezes no column', async () => {
    assert.equal(await overflow(), 0)
    const before = await timeline.widths()
    await timeline.drag('Name', 500)
    const after = await timeline.widths()
    sameWidths(after, { ...before, Name: before.Name! + 500 }, 'overflowing')
    near(after.Waterfall!, 150, 'Waterfall keeps its least width')
    assert.ok((await overflow()) > 0)
    await assertRowsFollow()
    await grid.evaluate(el => el.scrollTo(el.scrollWidth, 0))
    const right = (await grid.boundingBox())!.x + (await grid.boundingBox())!.width
    const last = (await timeline.header('Waterfall').boundingBox())!
    assert.ok(last.x + last.width <= right + 1, 'the last column can be scrolled to')
    await grid.evaluate(el => el.scrollTo(0, 0))
    await checkLayout('widths-scrolls-sideways')
  })

  await t.test('a column is never narrower than its header', async () => {
    await timeline.drag('Name', -900)
    await timeline.drag('Result', -900)
    for (const name of ['Name', 'Result']) {
      const header = timeline.header(name)
      const [slack, isWhole] = await header.evaluate(el => {
        const range = document.createRange()
        range.selectNodeContents(el.querySelector('[data-column-name]')!)
        const [text, box] = [range.getBoundingClientRect(), el.getBoundingClientRect()]
        return [box.width - text.width, text.right <= box.right && text.left >= box.left]
      })
      assert.ok(isWhole, `${name} shows whole`)
      assert.ok(slack < 24, `${name} can be made as narrow as its header, not ${slack} wider`)
    }
    await assertRowsFollow()
  })

  await t.test('a double-click fits the column to its longest text', async () => {
    const result = root.locator('[data-result] > span')
    const isCut = () => result.evaluate(el => el.scrollWidth > el.clientWidth)
    assert.equal(await isCut(), true)
    await timeline.line('Result').dblclick()
    await settleUi(page)
    assert.equal(await isCut(), false)
    const texts = await page
      .locator('[data-result] > span')
      .evaluateAll(all => all.map(el => el.getBoundingClientRect().width))
    const slack = (await timeline.widths()).Result! - Math.max(...texts)
    assert.ok(slack < 24, `${slack} px wider than the longest text`)
    // Also from a column that is too wide, and for a cell with an icon in it.
    await timeline.drag('Status', 200)
    await timeline.line('Status').dblclick()
    const label = root.getByRole('button').locator('span.truncate')
    assert.equal(await label.evaluate(el => el.scrollWidth > el.clientWidth), false)
    assert.ok((await timeline.widths()).Status! < initial.Status! + 50)
    assert.equal(await chat.count(), 0)
  })

  await t.test('a right-click on the header resets the widths', async () => {
    await timeline.reset('Status')
    assert.deepEqual(await timeline.widths(), initial)
    assert.equal(await saved(page, TIMELINE_KEY), null)
    await page.reload()
    await failedRow.waitFor()
    assert.deepEqual(await timeline.widths(), initial)
  })

  await t.test('the arrow keys move a focused line, and not the rows', async () => {
    const line = timeline.line('Status')
    await line.focus()
    const url = page.url()
    await page.keyboard.press('ArrowRight')
    await page.keyboard.press('ArrowRight')
    await page.keyboard.press('ArrowLeft')
    const after = await timeline.widths()
    sameWidths(after, { ...initial, Status: initial.Status! + 24 }, 'by keyboard')
    assert.equal(await line.evaluate(el => el === document.activeElement), true)
    assert.equal(page.url(), url)
    assert.equal(await line.getAttribute('aria-orientation'), 'vertical')
    const values = ['now', 'min', 'max'].map(name => line.getAttribute(`aria-value${name}`))
    const [now, min, max] = (await Promise.all(values)).map(Number)
    near(now!, after.Status!, 'the width a screen reader says')
    assert.ok(0 < min! && min! < now! && now! <= max!)
    for (let i = 0; i < 20; i += 1) await page.keyboard.press('ArrowLeft')
    near((await timeline.widths()).Status!, min!, 'the keyboard stops at the header')
    await timeline.reset('Name')
  })

  await t.test('beside the side panel the table has widths of its own', async () => {
    await timeline.drag('Result', 80)
    const alone = await timeline.widths()
    await root.locator('[data-result]').click()
    await chat.waitFor()
    assert.equal(await saved(page, BESIDE_PANEL_KEY), null)
    const beside = await timeline.widths()
    assert.ok(beside.Result! < alone.Result! - 50, 'the default widths beside the panel')
    await timeline.drag('Result', 120)
    const wide = { ...beside, Result: beside.Result! + 120 }
    sameWidths(await timeline.widths(), wide, 'beside the panel')
    await assertRowsFollow()
    await checkLayout('widths-beside-panel')

    // Escape closes the menu first, and the panel only after that.
    await timeline.header('Name').click({ button: 'right' })
    const menu = page.getByRole('menuitem', { name: 'Reset column widths' })
    await menu.waitFor()
    await page.keyboard.press('Escape')
    await menu.waitFor({ state: 'detached' })
    assert.equal(await chat.count(), 1)

    await page.keyboard.press('Escape')
    await chat.waitFor({ state: 'detached' })
    sameWidths(await timeline.widths(), alone, 'the panel closed')
    await root.locator('[data-result]').click()
    await chat.waitFor()
    sameWidths(await timeline.widths(), wide, 'the panel open again')
    await timeline.reset('Name')
    sameWidths(await timeline.widths(), beside, 'reset beside the panel')
    await page.keyboard.press('Escape')
    await chat.waitFor({ state: 'detached' })
    sameWidths(await timeline.widths(), alone, 'the other widths were not reset')
  })

  await t.test('a failed turn’s status and the rows still open what they did', async () => {
    await root.getByRole('button', { name: /failed turns$/ }).click()
    await failedRow.waitFor({ state: 'detached' })
    assert.equal(await chat.count(), 0)
    await root.getByRole('button', { name: /failed turns$/ }).click()
    await failedRow.click()
    await chat.waitFor()
    await page.keyboard.press('Escape')
    await chat.waitFor({ state: 'detached' })
    assert.equal(await row('Continuous loop').locator('svg').count(), 2, 'its arrow and its status')
  })

  await t.test('a damaged saved value is ignored', async () => {
    const good = { name: 300, status: 200, result: 200, started: 104, time: 92 }
    for (const value of [
      '{"name":',
      'null',
      '7',
      '[300,200,200,104,92]',
      '{"name":300}',
      JSON.stringify({ ...good, result: -5 }),
      JSON.stringify({ ...good, result: '200' }),
      '{"name":1e999,"status":200,"result":200,"started":104,"time":92}',
    ]) {
      await page.evaluate(([k, v]) => localStorage.setItem(k!, v!), [TIMELINE_KEY, value])
      await page.reload()
      await failedRow.waitFor()
      assert.deepEqual(await timeline.widths(), initial, value)
    }
    // One that is only too narrow is a width: the header still fits.
    const narrow = JSON.stringify({ ...good, result: 1 })
    await page.evaluate(([k, v]) => localStorage.setItem(k!, v!), [TIMELINE_KEY, narrow])
    await page.reload()
    await failedRow.waitFor()
    const { Name, Result } = await timeline.widths()
    near(Name!, 300, 'the saved Name')
    const min = Number(await timeline.line('Result').getAttribute('aria-valuemin'))
    near(Result!, min, 'Result is as wide as its header')
    await timeline.reset('Name')
  })

  await t.test('the runs list has the same, with its own widths', async () => {
    await page.goto(`${origin}/`)
    await page.locator('tbody tr').first().waitFor()
    const runs = tableOn(page, RUNS_COLUMNS)
    const scroller = page.locator('div:has(> table)')
    const sideways = () => scroller.evaluate(el => el.scrollWidth - el.clientWidth)
    const before = await runs.widths()
    await checkLayout('widths-runs-before')
    await runs.drag('App', 90)
    const wide = { ...before, App: before.App! + 90 }
    sameWidths(await runs.widths(), wide, 'dragged')
    assert.equal(page.url(), `${origin}/`, 'no run opened')
    assert.equal(await saved(page, TIMELINE_KEY), null)
    assert.notEqual(await saved(page, RUNS_KEY), null)
    await page.reload()
    await page.locator('tbody tr').first().waitFor()
    sameWidths(await runs.widths(), wide, 'reloaded')

    await runs.drag('Result', 900)
    sameWidths(await runs.widths(), { ...wide, Result: before.Result! + 900 }, 'overflowing')
    assert.ok((await sideways()) > 0)
    await checkLayout('widths-runs-scrolls-sideways')

    await runs.drag('Started', -900)
    const min = Number(await runs.line('Started').getAttribute('aria-valuemin'))
    near((await runs.widths()).Started!, min, 'as narrow as the header')
    const started = page.locator('tbody td').first()
    assert.equal(await started.evaluate(el => el.scrollWidth > el.clientWidth), true)
    await runs.line('Started').dblclick()
    await settleUi(page)
    assert.equal(await started.evaluate(el => el.scrollWidth > el.clientWidth), false)
    const text = await started
      .getByRole('link')
      .evaluate(el => el.firstElementChild!.getBoundingClientRect().width)
    assert.ok((await runs.widths()).Started! - text < 32, 'no wider than the date needs')

    await runs.line('Cost').focus()
    const { Cost } = await runs.widths()
    await page.keyboard.press('ArrowRight')
    near((await runs.widths()).Cost!, Cost! + 24, 'by keyboard')
    await runs.reset('Result')
    assert.deepEqual(await runs.widths(), before)
    assert.equal(await sideways(), 0)

    await page.evaluate(k => localStorage.setItem(k, '{"started":"wide"}'), RUNS_KEY)
    await page.reload()
    await page.locator('tbody tr').first().waitFor()
    assert.deepEqual(await runs.widths(), before, 'damaged')
    assert.equal(page.url(), `${origin}/`)
    await page.locator('tbody tr td').nth(4).click()
    await page.waitForURL(`${origin}/runs/${runId}`)
  })
  assert.deepEqual(pageErrors, [])
})
