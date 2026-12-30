/** A lead's long review on the run viewer's timeline page, in a real browser: its times, its verdicts, and its turns. */
import assert from 'node:assert/strict'
import test from 'node:test'
import { openReviewRun, reviewed, saveTurns } from '../helpers/review-steps-run.ts'
import { openRunTimelineViewer } from '../helpers/run-timeline-viewer.ts'
import { settleUi } from './_gates.ts'
import { resolveSharedChromium } from './shared-browser-fixture.ts'

const MINUTE = 60_000

/** Two reviews of one lead that worked for 13 minutes, 8 of them on code, and waited for 12. */
async function recordLongReview(
  sink: Parameters<typeof openReviewRun>[0],
  dataDir: string,
  runId: string,
) {
  const { at, openClose } = openReviewRun(sink, runId, Date.now() - 60 * MINUTE)
  const { review, packet, plan, turn, verdict } = openClose()
  const [first, second] = [packet('a'), { leadId: 'a', packetSha256: 'sha-a-again' }]
  plan(reviewed('a'))
  review.opened(first)
  const saved = [
    { at: turn(first, 0, 5 * MINUTE), calls: ['cat src/keys.ts'] },
    { at: turn(first, 5 * MINUTE, 8 * MINUTE), calls: ['rg -n rotate'] },
    { at: turn(first, 8 * MINUTE, 10 * MINUTE), calls: [] },
  ]
  verdict(first, 'INTENTIONALLY_OPEN_OR_UNSPECIFIED')
  at(22 * MINUTE)
  review.reopened(first, { ...second, caseFile: 'The second case.' })
  saved.push({ at: turn(second, 22 * MINUTE, 25 * MINUTE), calls: [] })
  verdict(second)
  review.settled(first, { kind: 'settled', result: { kind: 'flaw_source_only' } })
  await saveTurns(dataDir, runId, saved)
}

test('run timeline page: a long review: its Time fits, Result has the room, and nothing is cut', async t => {
  const chromium = await resolveSharedChromium()
  if (!chromium) return t.skip('Chromium is not available')
  const viewer = await openRunTimelineViewer(
    t,
    () => chromium.launch(),
    async ({ store, dataDir, newRun }) => {
      const waitingRunId = newRun('A run with a long review')
      await recordLongReview(store, dataDir, waitingRunId)
      return { waitingRunId }
    },
  )
  const { waitingRunId } = viewer.runs
  const { origin, page, pageErrors, row } = viewer
  await page.goto(`${origin}/runs/${waitingRunId}?open=post_loop_review.review_leads`)
  const lead = row('POST /a')
  const time = lead.getByText('13 min work (8 min reading code), 12 min waiting')
  await time.waitFor()
  await page.setViewportSize({ width: 1440, height: 900 })
  await settleUi(page)
  const isWhole = (el: Element) => el.scrollWidth <= el.clientWidth
  const widthOf = async (name: string) =>
    (await page.getByRole('columnheader', { name }).boundingBox())!.width
  const textWidth = await time.evaluate(el => {
    const range = document.createRange()
    range.selectNodeContents(el)
    return range.getBoundingClientRect().width
  })
  assert.ok(await time.evaluate(isWhole), 'the longest time is not cut')
  const slack = (await widthOf('Time')) - textWidth
  assert.ok(slack < 60, `Time is ${Math.round(slack)} px wider than its longest text`)
  assert.ok((await widthOf('Result')) > 200)
  assert.ok((await widthOf('Waterfall')) > 300)
  await viewer.checkLayout('long-review-closed')

  await lead.locator('[data-arrow]').click()
  const resultOf = (name: string) => row(name).last().locator('[data-result]').innerText()
  assert.equal(await resultOf('First review'), 'no violation')
  assert.equal(await resultOf('Second review'), 'violation')
  await row('First review').locator('[data-arrow]').click()
  assert.equal(await resultOf('Reading code'), '2 turns')
  assert.equal(await resultOf('Thinking only'), '1 turn')
  await viewer.checkLayout('long-review-open')

  await row('Reading code').click()
  const note = page.getByTestId('turn-row-note')
  await note.getByText('Reading code · 2 turns').waitFor()
  const text = note.getByText('Includes the model’s thinking.')
  assert.ok(await text.evaluate(isWhole))
  await viewer.checkLayout('long-review-chat')
  await row('Thinking only').click()
  await note.getByText('Thinking only · 1 turn').waitFor()
  assert.deepEqual(pageErrors, [])
})
