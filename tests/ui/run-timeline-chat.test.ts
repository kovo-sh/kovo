/**
 * The Root's chat beside the run viewer's timeline, in a real browser: scrolling, URL state, live turns and older runs; and
 * Kovo's own web app without it.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { resolve } from 'node:path'
import test from 'node:test'
import { createV9DurableTranscriptWriter } from '../../src/server/engine/live-transcript-writer.ts'
import { openLoopTimeline } from '../../src/server/observability/loop-timeline.ts'
import type { Store } from '../../src/server/store.ts'
import { spawnKovoServer } from '../helpers/kovo-server.ts'
import { eventsTable, openRunTimelineViewer } from '../helpers/run-timeline-viewer.ts'
import { settleUi } from './_gates.ts'
import { ensureUiBuilt, resolveSharedChromium } from './shared-browser-fixture.ts'

const REPO_ROOT = resolve(import.meta.dirname, '../..')

const UPDATE = `Board update (#4..#5):\n${'- lead #5 GET /items/{id}\n'.repeat(60)}LAST LINE OF THE UPDATE`

const progressOf = (turn: number) =>
  `[host progress] turn ${turn} · ${'open_leads 3 · explores_since_prove 4 · '.repeat(8)}END OF PROGRESS`

/**
 * A Root loop recorded turn by turn through the real recorder and transcript writer. Turn 2 runs two calls at once,
 * turn 3's call fails, turn 4's reply is empty, and turn 5's model call fails.
 */
function loopRecorder(
  sink: Parameters<typeof openLoopTimeline>[0],
  dataDir: string,
  runId: string,
) {
  let now = Date.now()
  const clock = { wallNow: () => now, monotonicNow: () => now }
  const file = randomUUID()
  const loop = openLoopTimeline(sink, runId, file, clock)
  const transcript = createV9DurableTranscriptWriter({ directory: dataDir, sessionId: file })
  const { signal } = new AbortController()
  const root = loop.openAgent({ kind: 'root', sessionId: 'root', signal, scrub: String })
  const say = (text: string) =>
    loop.hostMessage({ sessionId: 'root', role: 'user', text: () => text })
  const record = async (turn: number) => {
    root.beginTurn(turn)
    if (turn > 1) say(UPDATE)
    say(progressOf(turn))
    now += 2
    const calls = (turn === 2 ? ['slow', 'fast'] : ['only']).map(name => ({
      ...{
        id: `call_${turn}_${name}`,
        function: { name: name === 'fast' ? 'spawn_worker' : 'bash' },
      },
      ms: name === 'slow' ? 1200 : 400,
    }))
    const usage = {
      inputTokens: 41_250,
      cachedInputTokens: 40_100,
      outputTokens: 312,
      costUsd: 0.0021,
    }
    const asked = root.ask(turn, async () => {
      now += 2100
      if (turn === 5) throw Object.assign(new Error('The provider hung up.'), { code: 'HUNG_UP' })
      return { model: 'mock-model', finishReason: 'tool_calls', toolCalls: calls, usage }
    })
    if (turn === 5) return void (await asked.catch(() => {}))
    await asked
    const from = now
    const running = calls.map(call => {
      const { promise, resolve: finish, reject: fail } = Promise.withResolvers<void>()
      return { ...call, finish, fail, done: root.tool(call, () => promise) }
    })
    for (const call of running.toSorted((a, b) => a.ms - b.ms)) {
      now = from + call.ms
      if (turn === 3) call.fail(new Error('The shell went away.'))
      else call.finish()
      await call.done.catch(() => {})
    }
    transcript.recordTurn({
      ...{ assetId: 'root', branchId: 'root', turn, turnsExecuted: turn },
      ...{
        thinking: `Weighing turn ${turn}`,
        text: turn === 4 ? '' : `The reply of turn ${turn}`,
      },
      entries: calls.map(({ id, function: { name } }) => ({
        ...{ callId: id, tool: name, arguments: { command: `rg -n handler # ${id}` } },
        result: `exit=0\noutput of ${id}`,
      })),
    })
  }
  return { record, close: () => transcript.close() }
}

/** The Root's and one sub-agent's transcript of a run older than the loop's records. */
async function saveOldTranscript(store: Store, runId: string) {
  const { sessionId } = store.makeWorker(
    ...([store.run(runId), 'investigation', undefined, 'scan', 'scan'] as const),
  )
  const transcript = createV9DurableTranscriptWriter({ directory: store.directory, sessionId })
  for (let turn = 1; turn <= 3; turn += 1)
    transcript.recordTurn({
      ...{ assetId: 'root', branchId: `${runId}:coordinator`, turn, turnsExecuted: turn },
      ...{ thinking: `Weighing turn ${turn}`, text: `The old reply of turn ${turn}` },
      entries: ['a', 'b'].map(name => ({
        ...{ callId: `call|${turn}/${name}`, tool: 'bash', arguments: { command: `ls ${name}` } },
        ...{ result: `old output ${turn} ${name}`, isError: name === 'b' },
      })),
    })
  transcript.recordTurn({
    ...{ assetId: 'src', branchId: `${runId}:w1`, turn: 1, turnsExecuted: 4 },
    ...{ text: 'The old reply of w1', entries: [] },
  })
  await transcript.close()
}

test('run timeline page: the chat', async t => {
  const chromium = await resolveSharedChromium()
  if (!chromium) return t.skip('Chromium is not available')
  const viewer = await openRunTimelineViewer(
    t,
    () => chromium.launch(),
    async ({ store, dataDir, newRun }) => {
      const loopRunId = newRun('A run with a loop')
      const liveRunId = newRun('A run still going', 'going')
      const finished = loopRecorder(store, dataDir, loopRunId)
      for (let turn = 1; turn <= 30; turn += 1) await finished.record(turn)
      await finished.close()
      const transcriptRunId = newRun('An older run with a transcript')
      await saveOldTranscript(store, transcriptRunId)
      return { loopRunId, liveRunId, transcriptRunId }
    },
  )
  const { loopRunId, liveRunId, transcriptRunId } = viewer.runs
  const {
    origin,
    page,
    pageErrors,
    dataDir,
    step,
    backToChat,
    row,
    focused,
    colorOf,
    tokenColor,
    backgroundOf,
    tokenBackground,
    assertOnlyLabelWarns,
    checkLayout,
    chat,
    turns,
    turn,
    inUrl,
    untilTurnInUrl,
    fromBottom,
    scrollToTop,
    topOf,
  } = viewer

  await t.test(
    'clicking the Root opens its chat beside the table, newest turns first',
    async () => {
      const fetched: string[] = []
      page.on('request', request => {
        const { pathname, search } = new URL(request.url())
        const [, rest] = pathname.split(`/api/runs/${loopRunId}/timeline`)
        if (rest !== undefined && !fetched.includes(rest + search)) fetched.push(rest + search)
      })
      await page.goto(`${origin}/runs/${loopRunId}`)
      await row('Continuous loop').click()
      await row('Root (30 turns)').waitFor()
      assert.deepEqual(fetched, [''])
      await checkLayout('loop-agents')
      await row('Root (30 turns)').click()
      await turn(30).waitFor()
      assert.deepEqual(fetched, ['', '/agents/root?start=-8'])
      assert.equal(await row('Root (30 turns)').getAttribute('aria-expanded'), 'false')
      assert.equal(await page.locator('[data-row][aria-level="3"]').count(), 0)
      assert.equal(await row('Turn-0').isVisible(), true)
      assert.equal(await turns.locator('[data-turn]').count(), 8)
      assert.equal(
        await page.getByTestId('agent-chat-earlier').innerText(),
        'Earlier turns not loaded (22 remaining)\nLoad earlier',
      )
      await untilTurnInUrl(30)
      assert.deepEqual(inUrl(), ['root', '30'])
      assert.ok((await fromBottom()) <= 1)
      await checkLayout('chat-open')
    },
  )

  await t.test(
    'Escape and the close button close it; the keyboard stays on the agent',
    async () => {
      await page.keyboard.press('Escape')
      await chat.waitFor({ state: 'detached' })
      assert.deepEqual(inUrl(), [null, null])
      assert.match(await focused(), /^Root/)
      await page.keyboard.press('ArrowUp')
      assert.match(await focused(), /^Continuous loop/)
      await page.keyboard.press('ArrowDown')
      await page.keyboard.press('Enter')
      await turn(30).waitFor()
      await page.getByRole('button', { name: 'Close chat' }).click()
      await chat.waitFor({ state: 'detached' })
      assert.match(await focused(), /^Root/)
      await page.keyboard.press('Enter')
      await turn(30).waitFor()
    },
  )

  await t.test(
    'scrolling up loads earlier turns in place and puts the turn in the URL',
    async () => {
      const before = await turn(23).locator('[data-testid=turn-divider]').textContent()
      await turns.evaluate(el => void (el.scrollTop = 0))
      await turn(3).waitFor({ state: 'attached' })
      assert.ok(Math.abs(await topOf(23)) < 60, 'the turn being read did not move')
      await turns.evaluate(el => void (el.scrollTop = 0))
      await turn(1).waitFor({ state: 'attached' })
      assert.ok(Math.abs(await topOf(3)) < 60, 'nor did it the second time')
      assert.equal(await page.getByTestId('agent-chat-earlier').count(), 0)
      const dividers = await turns.getByTestId('turn-divider').allTextContents()
      assert.equal(dividers.length, 30)
      assert.equal(dividers[22], before)
      dividers.forEach((text, index) => assert.ok(text.startsWith(`Turn ${index + 1} -- `), text))
      assert.match(
        dividers[1]!,
        /^Turn 2 -- \d\d:\d\d:\d\d\.\d{3} -- 3\.3 s -- 41,562 tokens -- \$0\.0021$/,
      )
      await turn(2).evaluate(scrollToTop)
      await untilTurnInUrl(2)
      await page.reload()
      await turn(2).waitFor()
      assert.ok(Math.abs(await topOf(2)) < 2)
      assert.deepEqual(inUrl(), ['root', '2'])
    },
  )

  await t.test('Kovo and the Root speak on opposite sides, with every text in full', async () => {
    const update = turn(2).locator('[data-from=kovo]').filter({ hasText: 'Board update' })
    assert.equal(await update.locator('p').textContent(), UPDATE.split('\n', 6).join('\n'))
    const top = await topOf(2)
    await update.getByRole('button', { name: 'Show all, 2 KB' }).click()
    await update.getByText('LAST LINE OF THE UPDATE').waitFor()
    assert.equal(await update.locator('p').textContent(), UPDATE)
    assert.equal(await topOf(2), top, 'opening a text moves nothing above it')
    const progress = turn(2).locator('[data-progress]')
    assert.equal(await progress.textContent(), progressOf(2))
    assert.ok(await progress.evaluate(el => el.scrollHeight <= el.clientHeight + 1))
    const reply = turn(2).locator('[data-from=agent]')
    await reply.getByText('The reply of turn 2').waitFor()
    const [left, right] = [(await update.boundingBox())!, (await reply.boundingBox())!]
    assert.ok(left.x < right.x && left.x + left.width < right.x + right.width)
    await turn(4).getByText('(empty reply)').waitFor()

    assert.equal(await reply.getByText('Weighing turn 2').count(), 0)
    await reply.getByRole('button', { name: 'Reasoning' }).click()
    await reply.getByText('Weighing turn 2').waitFor()
    await reply.scrollIntoViewIfNeeded()
    await checkLayout('chat-reasoning')
  })

  await t.test('overlapping calls are grouped, and only what failed is all red', async () => {
    const together = turns.getByTestId('ran-together')
    assert.equal(await together.count(), 1)
    const group = turn(2).getByRole('group', { name: 'Ran together (2 calls)' })
    assert.equal(await group.locator('[data-step]').count(), 2)
    const card = group.locator('[data-step]').filter({ hasText: 'start a worker' })
    assert.match(
      (await card.innerText()).replace(/\s+/g, ' '),
      /^start a worker ok rg -n handler # call_2_fast \d\d:\d\d:\d\d\.\d{3} · 400 ms$/,
    )
    const failedCard = turn(3).locator('[data-step][data-failed]')
    await failedCard.getByText('The shell went away.').waitFor()
    assert.equal(await colorOf(failedCard), await tokenColor('text-danger'))
    for (const container of [row('Root (30 turns)'), row('Continuous loop')])
      await assertOnlyLabelWarns(container, 'some turns failed')
    await turn(5).getByText('HUNG_UP: The provider hung up.').waitFor()
    await failedCard.scrollIntoViewIfNeeded()
    await checkLayout('chat-failures')
  })

  await t.test(
    'a card opens its step over the chat, and Back to chat returns to the same card',
    async () => {
      const card = turn(2).locator('[data-step]').filter({ hasText: 'start a worker' })
      const returned = async () => {
        await card.waitFor()
        assert.deepEqual(inUrl(), ['root', '2'])
        const [box, panel] = [(await card.boundingBox())!, (await turns.boundingBox())!]
        assert.ok(box.y >= panel.y && box.y + box.height <= panel.y + panel.height, 'in view')
        assert.equal(await card.evaluate(el => el === document.activeElement), true)
      }
      await card.click()
      await page.getByText('output of call_2_fast').waitFor()
      await checkLayout('loop-tool-call')
      await backToChat()
      await returned()
      await page.keyboard.press('Enter')
      await page.getByText('output of call_2_fast').waitFor()
      await backToChat()
      await returned()
    },
  )

  await t.test(
    'the status lists the failed turns, and a line opens the chat at its turn',
    async () => {
      await page.goto(`${origin}/runs/${loopRunId}?open=continuous_loop`)
      const root = row('Root (30 turns)')
      await root.getByText('2 failed turns').waitFor()
      const lines = page.locator('[data-row][aria-level="3"]')
      assert.equal(await lines.count(), 0, 'closed at first')
      await checkLayout('failed-turns-closed')
      const status = root.getByRole('button', { name: 'Show 2 failed turns', exact: true })
      const isOpen = () => status.getAttribute('aria-expanded')
      assert.equal(await isOpen(), 'false')
      assert.equal(await root.locator('[data-arrow]').count(), 0)
      const lookOf = () =>
        status.evaluate(el => {
          const { cursor, backgroundColor } = getComputedStyle(el)
          return { cursor, backgroundColor }
        })
      const calm = await lookOf()
      await status.hover()
      await settleUi(page)
      assert.equal(calm.cursor, 'pointer')
      assert.notEqual((await lookOf()).backgroundColor, calm.backgroundColor, 'a hover state')
      await status.click()
      await lines.first().waitFor()
      assert.equal(await isOpen(), 'true')
      assert.equal(await chat.count(), 0, 'the status leaves the chat alone')
      assert.deepEqual(inUrl(), [null, null])
      assert.deepEqual(await lines.locator('[aria-colspan="3"]').allTextContents(), [
        'Turn 3Error (unclassified)',
        'Turn 5HUNG_UP (unclassified)',
      ])
      await checkLayout('failed-turns')
      await lines.first().click()
      await turn(3).waitFor()
      await untilTurnInUrl(3)
      assert.deepEqual(inUrl(), ['root', '3'])
      assert.ok(Math.abs(await topOf(3)) < 2)
      const marked = turns.locator('[aria-current=true]')
      assert.equal(await marked.getAttribute('aria-label'), 'Turn 3')
      const shadowOf = (el: Element) => getComputedStyle(el).boxShadow
      assert.notEqual(await marked.locator('[data-failed]').evaluate(shadowOf), 'none')
      assert.deepEqual(
        await lines.evaluateAll(all => all.map(line => line.getAttribute('aria-selected'))),
        ['true', 'false'],
      )
      const label = root.getByText('some turns failed')
      assert.ok(
        await label.evaluate(el => el.scrollWidth <= el.clientWidth),
        'the status is not cut',
      )
      await checkLayout('failed-turn-open')
      // By keyboard: down to the next line, and Enter; then back up to the agent, which closes.
      await page.keyboard.press('ArrowDown')
      await page.keyboard.press('Enter')
      await untilTurnInUrl(5)
      await turns.locator('[aria-label="Turn 5"][aria-current=true]').waitFor()
      assert.equal(await lines.nth(1).getAttribute('aria-selected'), 'true')
      await page.keyboard.press('ArrowLeft')
      await page.keyboard.press('ArrowLeft')
      await lines.first().waitFor({ state: 'detached' })
      assert.equal(await root.getAttribute('aria-expanded'), 'false')
      await page.keyboard.press('ArrowRight')
      await lines.first().waitFor()
      await status.click()
      await lines.first().waitFor({ state: 'detached' })
      assert.equal(await isOpen(), 'false')
    },
  )

  await t.test('the rest of the row opens the chat and leaves the list as it is', async () => {
    const root = row('Root (30 turns)')
    const lines = page.locator('[data-row][aria-level="3"]')
    for (const [open, count] of [
      ['continuous_loop', 0],
      ['continuous_loop.root', 2],
    ] as const)
      for (const cell of [0, 2, 3]) {
        await page.goto(`${origin}/runs/${loopRunId}?open=${open}`)
        await root.waitFor()
        assert.equal(await lines.count(), count, 'a link says which lists are open')
        await root.getByRole('gridcell').nth(cell).click()
        await chat.waitFor()
        assert.equal(inUrl()[0], 'root')
        assert.equal(await lines.count(), count)
        assert.equal(new URL(page.url()).searchParams.get('open'), open)
      }
  })

  await t.test('the green bar has a yellow mark at each failed turn, which names it', async () => {
    await page.goto(`${origin}/runs/${loopRunId}?open=continuous_loop.root`)
    const root = row('Root (30 turns)')
    const marksIn = (line: typeof root) => line.locator('[data-failed-turn-mark]')
    const marks = marksIn(root)
    await marks.nth(1).waitFor()
    const titles = ['Turn 3: Error', 'Turn 5: HUNG_UP']
    const titlesOf = () =>
      marks.evaluateAll(all => all.map(mark => mark.getAttribute('title')))
    assert.deepEqual(await titlesOf(), titles)
    assert.equal(await marksIn(row('Continuous loop')).count(), 0)
    const bar = (await root.locator('[data-bar]').boundingBox())!
    for (const [index, turnId] of ['root.turn-3', 'root.turn-5'].entries()) {
      const mark = (await marks.nth(index).boundingBox())!
      assert.ok(mark.width >= 2.9, 'wide enough to see')
      assert.ok(mark.x >= bar.x - 0.1 && mark.x + mark.width <= bar.x + bar.width + 0.1)
      const line = marksIn(page.locator(`[data-row="${turnId}"]`))
      const own = (await line.boundingBox())!
      assert.ok(Math.abs(own.x - mark.x) < 0.1, 'its line has it in the same place')
      assert.equal(await backgroundOf(line), await tokenBackground('bg-warn'))
    }
    for (const colorScheme of ['light', 'dark'] as const) {
      await page.emulateMedia({ colorScheme })
      await settleUi(page)
      const [warn, ok] = [await tokenBackground('bg-warn'), await tokenBackground('bg-ok')]
      const waiting = await tokenBackground('bg-fg-subtle/35')
      assert.equal(new Set([warn, ok, waiting]).size, 3, colorScheme)
      assert.equal(await backgroundOf(marks.first()), warn)
      assert.equal(await backgroundOf(root.locator('[data-bar]')), ok)
      assert.notEqual(await marks.first().evaluate(el => getComputedStyle(el).boxShadow), 'none')
    }
    await checkLayout('failed-turn-marks')
    await marks.first().click()
    await chat.waitFor()
    await turn(30).waitFor()
    assert.equal(inUrl()[0], 'root', 'a mark is part of its row')
    await page.getByRole('button', { name: 'Close chat' }).click()
    await chat.waitFor({ state: 'detached' })
    await root.locator('[data-bar]').click({ position: { x: bar.width - 2, y: 5 } })
    await chat.waitFor()
  })

  await t.test('by keyboard, Tab goes to the status, and Enter and Space press it', async () => {
    await page.goto(`${origin}/runs/${loopRunId}?open=continuous_loop`)
    const root = row('Root (30 turns)')
    const status = root.getByRole('button', { name: 'Show 2 failed turns', exact: true })
    const lines = page.locator('[data-row][aria-level="3"]')
    await root.focus()
    await page.keyboard.press('Tab')
    const isFocused = () => status.evaluate(el => el === document.activeElement)
    for (const key of ['Enter', 'Space']) {
      assert.equal(await isFocused(), true)
      await page.keyboard.press(key)
      await lines.first().waitFor()
      assert.equal(await status.getAttribute('aria-expanded'), 'true')
      assert.equal(await isFocused(), true)
      await page.keyboard.press(key)
      await lines.first().waitFor({ state: 'detached' })
      assert.equal(await status.getAttribute('aria-expanded'), 'false')
    }
    assert.equal(await chat.count(), 0, 'no key opened the chat')
    await page.keyboard.press('Shift+Tab')
    await page.keyboard.press('Enter')
    await chat.waitFor()
    assert.equal(await lines.count(), 0, 'on the row, Enter opens the chat')
  })

  await t.test('a live run adds turns below, followed only from the bottom', async () => {
    const live = loopRecorder(eventsTable(dataDir), dataDir, liveRunId)
    t.after(() => live.close())
    for (let n = 1; n <= 7; n += 1) await live.record(n)
    await page.goto(`${origin}/runs/${liveRunId}?open=continuous_loop&agent=root`)
    await turn(7).waitFor()
    await untilTurnInUrl(7)
    await live.record(8)
    await turn(8).waitFor()
    await untilTurnInUrl(8)
    assert.ok((await fromBottom()) <= 1, 'followed')
    const jump = page.getByTestId('agent-chat-jump')
    assert.equal(await jump.count(), 0)

    await turn(6).evaluate(scrollToTop)
    await jump.waitFor()
    await untilTurnInUrl(6)
    await live.record(9)
    await turn(9).waitFor({ state: 'attached' })
    assert.ok(Math.abs(await topOf(6)) < 2, 'the reader was left alone')
    assert.deepEqual(inUrl(), ['root', '6'])
    await checkLayout('chat-live')
    await jump.click()
    await untilTurnInUrl(9)
    assert.ok((await fromBottom()) <= 1)
  })

  await t.test(
    'an older run with a transcript shows its chat and what was not recorded',
    async () => {
      await page.goto(`${origin}/runs/${transcriptRunId}?open=continuous_loop`)
      await row('Root (3 turns)').getByText('times not recorded').waitFor()
      await row('Root (3 turns)').click()
      await turn(3).getByText('The old reply of turn 3').waitFor()
      assert.match(
        (await turn(3).getByTestId('turn-divider').textContent()) ?? '',
        /^Turn 3 -- saved \d\d:\d\d:\d\d\.\d{3} -- duration not recorded -- — tokens -- — cost$/,
      )
      const kovo = turn(3).locator('[data-from=kovo]')
      assert.deepEqual(await kovo.allTextContents(), ['Kovo’s messages: not recorded'])
      assert.equal(await turns.getByTestId('ran-together').count(), 0)
      const card = turn(3).locator('[data-step]').first()
      assert.match(await card.innerText(), /saved \d\d:\d\d:\d\d\.\d{3} · duration not recorded$/)
      await turn(3).getByText('returned an error').waitFor()
      await checkLayout('older-run-chat')
      await card.click()
      await page.getByText('old output 3 a').waitFor()
      await step.getByText('duration not recorded').waitFor()
      await checkLayout('older-run-tool-call')
      await backToChat()
      await card.waitFor()
      assert.equal(await card.evaluate(el => el === document.activeElement), true)
      await row('w1 (1 turn)').getByText('times not recorded').waitFor()
      await row('w1 (1 turn)').click()
      await turn(1).getByText('The old reply of w1').waitFor()
    },
  )

  await t.test('Kovo’s own web app has no link to it and no such page or API', async () => {
    ensureUiBuilt()
    const kovo = await spawnKovoServer({
      dataDir,
      cwd: REPO_ROOT,
      env: { KOVO_ALLOW_LOCAL_MODEL: '1', KOVO_OFFLINE: '', KOVO_PUBLIC_ORIGIN: '' },
    })
    t.after(() => kovo.stop())
    const secret = await kovo.readBootstrapSecret()
    await page.goto(`${kovo.origin}/?bootstrap=${encodeURIComponent(secret ?? '')}`)
    await page.goto(`${kovo.origin}/runs/${loopRunId}`)
    await page.getByTestId('run-header-actions').waitFor()
    assert.equal(await page.getByRole('link', { name: 'Timeline' }).count(), 0)
    await page.goto(`${kovo.origin}/runs/${loopRunId}/timeline`)
    await page.getByTestId('run-header-actions').waitFor() // the run page itself: it has no such child page
    assert.equal(await page.getByRole('treegrid').count(), 0)
    const api = await page.request.get(`${kovo.origin}/api/runs/${loopRunId}/timeline`)
    assert.doesNotMatch(api.headers()['content-type'] ?? '', /json/)
  })
  assert.deepEqual(pageErrors, [])
})
