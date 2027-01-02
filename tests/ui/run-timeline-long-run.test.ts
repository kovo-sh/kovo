/** A run of 1,000 turns on the run viewer's timeline page, in a real browser, with the time each step takes. */
import assert from 'node:assert/strict'
import test from 'node:test'
import { openRunTimelineViewer } from '../helpers/run-timeline-viewer.ts'
import { recordSyntheticLoop } from '../helpers/synthetic-loop-run.ts'
import { resolveSharedChromium } from './shared-browser-fixture.ts'

test('run timeline page: a long run', async t => {
  const chromium = await resolveSharedChromium()
  if (!chromium) return t.skip('Chromium is not available')
  const viewer = await openRunTimelineViewer(
    t,
    () => chromium.launch(),
    async ({ store, newRun }) => {
      const syntheticRunId = newRun('A synthetic run of 1,000 turns')
      await recordSyntheticLoop(store, syntheticRunId, 1_000)
      const failingRunId = newRun('A synthetic run with a failed turn far from its end')
      await recordSyntheticLoop(store, failingRunId, 400, new Set([12]))
      return { syntheticRunId, failingRunId }
    },
  )
  const { syntheticRunId, failingRunId } = viewer.runs
  const { origin, page, pageErrors, row, turns, turn, untilTurnInUrl } = viewer

  await t.test(
    'SYNTHETIC run of 1,000 turns: open the page and scroll its longest chat',
    async () => {
      const timed = async (what: string, run: () => Promise<void>) => {
        const from = performance.now()
        await run()
        t.diagnostic(`SYNTHETIC, in Chromium, ${what}: ${Math.round(performance.now() - from)} ms`)
      }
      await timed('page load', async () => {
        await page.goto(`${origin}/runs/${syntheticRunId}?open=continuous_loop`)
        await row('Root (1000 turns)').waitFor()
      })
      await timed('open the longest chat', async () => {
        await row('Root (1000 turns)').click()
        await turn(1_000).waitFor()
      })
      const earlier = page.getByTestId('agent-chat-earlier')
      const toTop = async () => {
        const [first] = await turns
          .locator('[data-turn]')
          .evaluateAll(all => [Number((all[0] as HTMLElement).dataset.turn)])
        await turns.evaluate(el => void (el.scrollTop = 0))
        await turn(first! - 1).waitFor({ state: 'attached' })
      }
      await timed('scroll up past the first 20 turns', toTop)
      await timed('scroll on to its first turn', async () => {
        while (await earlier.count()) await toTop()
      })
      assert.equal(await turns.locator('[data-turn]').count(), 1_000)
      await timed('jump back to its newest turn', async () => {
        await turns.evaluate(el => void (el.scrollTop = el.scrollHeight))
        await untilTurnInUrl(1_000)
      })
    },
  )

  await t.test('a link to an early turn opens there, and scrolls on both ways', async () => {
    const { topOf } = viewer
    await page.goto(`${origin}/runs/${syntheticRunId}?open=continuous_loop&agent=root&turn=400`)
    await turn(400).waitFor()
    await turn(420).waitFor({ state: 'attached' }) // loaded before the reader moves
    assert.ok(Math.abs(await topOf(400)) < 2, 'the turns loaded around it did not move it')
    assert.ok((await turns.locator('[data-turn]').count()) < 100, 'the rest stays unloaded')
    const wheel = async (dy: number) => {
      await turns.hover()
      await page.mouse.wheel(0, dy)
    }
    await wheel(-900)
    await page.waitForFunction(() => new URL(location.href).searchParams.get('turn') !== '400')
    const up = Number(new URL(page.url()).searchParams.get('turn'))
    assert.ok(up >= 395 && up < 400, `now at ${up}`)
    await turn(380).waitFor({ state: 'attached' })
    await wheel(1_500)
    await page.waitForFunction(() => Number(new URL(location.href).searchParams.get('turn')) >= 400)
  })

  await t.test(
    'a failed turn far from the end opens from its line, and from its link',
    async () => {
      const marked = turns.locator('[aria-label="Turn 12"][aria-current=true]')
      const line = page.locator('[data-row="root.turn-12"]')
      const check = async () => {
        await marked.waitFor()
        assert.ok(Math.abs(await viewer.topOf(12)) < 2)
        assert.ok((await turns.locator('[data-turn]').count()) < 100, 'the rest stays unloaded')
        const inner = marked.locator('[data-relayed][data-failed]')
        assert.notEqual(await inner.evaluate(el => getComputedStyle(el).boxShadow), 'none')
        assert.equal(await line.getAttribute('aria-selected'), 'true')
      }
      await page.goto(`${origin}/runs/${failingRunId}?open=continuous_loop`)
      await row('Root (400 turns)').getByText('some turns failed').waitFor()
      await row('Root (400 turns)').getByRole('button', { name: 'Show 1 failed turn' }).click()
      await line.getByText('Used Kovo’s proof tools the wrong way').click()
      await untilTurnInUrl(12)
      await check()
      await viewer.checkLayout('failed-turn-far')
      await page.goto(page.url())
      await check()
    },
  )
  assert.deepEqual(pageErrors, [])
})
