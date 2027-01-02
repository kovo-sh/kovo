/** Step details in the built viewer's side panel, in a real browser: beside the table, over a chat, by keyboard, and dragged. */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test, { type TestContext } from 'node:test'
import type { Page } from '@playwright/test'
import { liveHostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import { hideSecrets } from '../../src/server/core/redact/hidden-text.ts'
import { openLoopTimeline } from '../../src/server/observability/loop-timeline.ts'
import { PostLoopStepAttempt } from '../../src/server/observability/post-loop-timeline.ts'
import { StepAttempt } from '../../src/server/observability/run-timeline-tracer.ts'
import { Store } from '../../src/server/store.ts'
import { RunViewer } from '../../tools/run-viewer/server/app.ts'
import { LINES, openReviewRun, reviewed, saveTurns } from '../helpers/review-steps-run.ts'
import { recordSyntheticLoop } from '../helpers/synthetic-loop-run.ts'
import { assertLayoutGates, settleUi } from './_gates.ts'
import { resolveSharedChromium } from './shared-browser-fixture.ts'

const REPO_ROOT = resolve(import.meta.dirname, '../..')
const SHOTS_DIR = process.env.KOVO_UI_SHOTS_DIR ?? ''
const HOST = '127.0.0.1'
const TOKEN = 'test-token-0123456789-0123456789-abcdef'
const ORIGIN = 'https://app-a.example'
const TURNS = 40
const LONG_BRIEF = `The brief\n${'unbroken'.repeat(500)}\nEND OF BRIEF`

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-ui-run-viewer-panel-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function createRun(store: Store, projectId: string): string {
  return store.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'Check app-a' },
    ...{ capabilityTier: 2, approvedPersonaIds: [], budgetUsd: 1, budgetRequests: 0 },
    ...{ maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5 },
  }).id
}

/** Two sign-ins and a brief that holds one very long word. */
function recordTurnZero(store: Store, runId: string) {
  const nothing = { failed: () => null }
  const hide = (text: string) => hideSecrets(text, [])
  const auth = new StepAttempt(store, runId, 'persona_auth', hide, liveHostRuntime)
  for (const handle of ['user_a', 'user_b'])
    auth.trace({
      atom: { kind: 'persona_login', handle },
      run: () => {},
      succeeded: () => ({
        ...{ kind: 'persona_login', handle, adapter: 'json', signInOrigin: ORIGIN },
        ...{ refreshIntervalSec: 900, requests: { kind: 'recorded', requests: [] } },
      }),
      ...nothing,
    })
  new StepAttempt(store, runId, 'root_brief', hide, liveHostRuntime).trace({
    atom: { kind: 'brief_rendered' },
    run: () => {},
    succeeded: () => ({ kind: 'brief_rendered', text: LONG_BRIEF }),
    ...nothing,
  })
}

/** The Root sends one request, and the close reads many rejected attempts, each made with that request. */
async function recordAttempts(store: Store, runId: string) {
  const loop = openLoopTimeline(store, runId, randomUUID(), liveHostRuntime)
  const { signal } = new AbortController()
  const root = loop.openAgent({ kind: 'root', sessionId: 'root', signal, scrub: String })
  const call = { id: 'call_probe', function: { name: 'bash' } }
  const probeExchangeId = randomUUID()
  root.beginTurn(1)
  await root.ask(1, async () => ({
    ...{ model: 'mock-model', finishReason: 'tool_calls', toolCalls: [call] },
    usage: { inputTokens: 900, cachedInputTokens: 0, outputTokens: 80, costUsd: 0.001 },
  }))
  const sent = { exchangeId: probeExchangeId, persona: 'user_a', method: 'GET', path: '/api/items' }
  await root.tool(call, async facts => {
    facts.describe(() => ({
      ...{ kind: 'probe', roundId: 'r1', script: null, consoleLines: 0 },
      requests: [{ ...sent, status: 200 }],
    }))
    return { exitCode: 0, text: '' }
  })
  const operationKey = `POST /api/organizations/{id}/${'very-long-segment-'.repeat(8)}rotate`
  const decisions = Array.from({ length: 30 }, (_, index) => ({
    ...{ oracle: 'access_control', origin: ORIGIN, operationKey, reasonCode: 'no_control' },
    ...{ kisSnapshotId: `snapshot-${index}`, probeExchangeId, disposition: 'kept' as const },
  }))
  new PostLoopStepAttempt(store, runId, liveHostRuntime, String).attempts(() => ({
    ...{ evaluated: decisions.length, unreadable: 0, selection: { decisions } },
  }))
}

/** A lead reviewed twice, with a fact check of each answer and every kind of wait. */
function recordReviews(store: Store, runId: string) {
  const { at, endLoop, openClose } = openReviewRun(store, runId, Date.now())
  const { review, packet, plan, turn, verdict } = openClose()
  const [first, second] = [packet('a'), { leadId: 'a', packetSha256: 'sha-a-again' }]
  const check = (own: typeof first, until: number) => {
    verdict(own)
    const { ended } = review.factChecking(own, [LINES])
    at(until)
    ended({ kind: 'consistent' })
  }
  review.opened(first)
  for (let i = 0; i < 15; i += 1) turn(first, i * 10_000, (i + 1) * 10_000)
  check(first, 170_000)
  endLoop(200_000)
  plan(reviewed('a'), reviewed('b'))
  at(260_000)
  review.reopened(first, { ...second, caseFile: `The second case.\n${'one line\n'.repeat(30)}` })
  for (let i = 26; i < 38; i += 1) turn(second, i * 10_000, (i + 1) * 10_000)
  check(second, 400_000)
  at(420_000)
  review.settled(first, { kind: 'settled', result: { kind: 'flaw_seen_live' } })
  review.opened(packet('b'))
  at(425_000)
  review.settled(packet('b'), { kind: 'settled', result: { kind: 'no_violation' } })
  review.ended(null)
}

/** A lead reviewed twice, its conversations saved: each turn takes 20 s, and its commands 2 s. */
async function recordReading(store: Store, runId: string) {
  const { at, endLoop, openClose } = openReviewRun(store, runId, Date.now())
  const { review, packet, plan, turn, verdict } = openClose()
  const [first, second] = [packet('a'), { leadId: 'a', packetSha256: 'sha-a-again' }]
  const code = 'rg -n rotate src'
  const requests = 'jq . /kovo-shared/prior-exchanges/one.json'
  const answer = { tool: 'submit_verdict', arguments: { label: 'EXPLICIT_RESTRICTION_VIOLATED' } }
  const saved: Parameters<typeof saveTurns>[2][number][] = []
  let now = 0
  const ask = (own: typeof first, ...calls: (typeof saved)[number]['calls']) => {
    saved.push({ at: turn(own, now, now + 20_000), calls })
    now += 22_000
  }
  review.opened(first)
  for (const calls of [[code], [code], [requests], [code], [], [code, requests], ['ls /tmp']])
    ask(first, ...calls)
  ask(first, answer)
  verdict(first)
  endLoop(now)
  plan(reviewed('a'))
  now += 60_000
  at(now)
  review.reopened(first, { ...second, caseFile: 'The second case.' })
  for (const calls of [[requests], [code], [code]]) ask(second, ...calls)
  ask(second, answer)
  verdict(second)
  review.settled(first, { kind: 'settled', result: { kind: 'flaw_seen_live' } })
  review.ended(null)
  await saveTurns(store.directory, runId, saved)
}

const paramsOf = (page: Page) => new URL(page.url()).searchParams
const row = (page: Page, name: string) => page.locator('[data-row]').filter({ hasText: name })
const heading = (page: Page, name: string) =>
  page.getByTestId('timeline-step').getByRole('heading', { name, exact: true })
const isFocused = (page: Page, name: string) =>
  row(page, name).evaluate(element => element === document.activeElement)
const panelWidth = async (page: Page) =>
  Math.round((await page.getByTestId('side-panel').boundingBox())!.width)
const back = (page: Page) => page.getByRole('button', { name: 'Back to chat' })

test('step details open in the side panel beside the timeline', async t => {
  const chromium = await resolveSharedChromium()
  if (!chromium) return t.skip('Chromium is not available')
  const pagesDir = tempDir(t)
  const vite = join(REPO_ROOT, 'node_modules/vite/bin/vite.js')
  const build = ['build', 'tools/run-viewer', '--outDir', pagesDir, '--emptyOutDir']
  execFileSync(process.execPath, [vite, ...build], { cwd: REPO_ROOT, stdio: 'pipe' })
  const dataDir = tempDir(t)
  const store = new Store(dataDir)
  const { id: projectId } = store.createProject({
    ...{ requestId: randomUUID(), name: 'app-a', seeds: [ORIGIN] },
  })
  const runId = createRun(store, projectId)
  recordTurnZero(store, runId)
  await recordSyntheticLoop(store, runId, TURNS)
  const attemptsRunId = createRun(store, projectId)
  await recordAttempts(store, attemptsRunId)
  const reviewsRunId = createRun(store, projectId)
  recordReviews(store, reviewsRunId)
  const readingRunId = createRun(store, projectId)
  await recordReading(store, readingRunId)
  store.close()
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

  const problems: string[] = []
  const openPage = async (path: string) => {
    const context = await browser.newContext({
      storageState,
      viewport: { width: 1440, height: 900 },
    })
    const page = await context.newPage()
    page.on('pageerror', error => problems.push(String(error)))
    await page.goto(`${base}${path}`)
    return page
  }
  const runPath = `/runs/${runId}`
  const withLogins = `${runPath}?open=persona_auth.turn0.continuous_loop`
  const chatTurns = (page: Page) => page.getByTestId('agent-chat-turns')
  const scrollTop = (page: Page) => chatTurns(page).evaluate(element => element.scrollTop)
  /** Opens the Root's chat in its middle, with a tool card of that turn in view. */
  const openChatAt = async (page: Page, turn: number) => {
    await chatTurns(page).locator(`[data-turn="${turn}"]`).waitFor()
    const card = chatTurns(page).locator(`[data-turn="${turn}"] a[data-step]`).first()
    await card.evaluate(element => element.scrollIntoView({ block: 'center' }))
    await page.waitForURL(url => url.searchParams.has('turn'))
    await settleUi(page)
    return card
  }

  await t.test('a step row opens beside the table, and a chat takes its place', async () => {
    const page = await openPage(withLogins)
    await row(page, 'user_a login').click()
    await heading(page, 'user_a login').waitFor()
    assert.equal(new URL(page.url()).pathname, runPath)
    assert.equal(await page.getByRole('treegrid').isVisible(), true)
    assert.equal(await row(page, 'user_a login').getAttribute('aria-selected'), 'true')
    const [table, panel] = [
      (await page.getByRole('treegrid').boundingBox())!,
      (await page.getByTestId('side-panel').boundingBox())!,
    ]
    assert.ok(table.x + table.width <= panel.x + 1, 'side by side')
    assert.equal(await back(page).count(), 0)

    // A row that expands still only expands.
    await row(page, 'Run persona auth preflight').click()
    await row(page, 'user_a login').waitFor({ state: 'detached' })
    await heading(page, 'user_a login').waitFor()

    await row(page, `Root (${TURNS} turns)`).click()
    await page.getByTestId('agent-chat').waitFor()
    assert.equal(await page.getByTestId('step-panel').count(), 0)
    assert.equal(paramsOf(page).get('step'), null)
    await row(page, 'Run persona auth preflight').click()
    await row(page, 'user_b login').click()
    await heading(page, 'user_b login').waitFor()
    assert.equal(await page.getByTestId('agent-chat').count(), 0)
    assert.equal(paramsOf(page).get('agent'), null)
    await page.getByRole('button', { name: 'Close step' }).click()
    await page.getByTestId('side-panel').waitFor({ state: 'detached' })
    assert.equal(await isFocused(page, 'user_b login'), true)
    await page.context().close()
  })

  await t.test('a tool card opens over its chat, and Back to chat finds it as it was', async () => {
    const page = await openPage(`${withLogins}&agent=root&turn=20`)
    const card = await openChatAt(page, 20)
    const before = await scrollTop(page)
    assert.ok(before > 0)
    await card.click()
    await heading(page, 'run a shell command').waitFor()
    assert.equal(await page.getByTestId('agent-chat').isVisible(), false)
    await back(page).click()
    await page.getByTestId('step-panel').waitFor({ state: 'detached' })
    assert.equal(await scrollTop(page), before)
    assert.equal(paramsOf(page).get('turn'), '20')
    assert.equal(await card.evaluate(element => element === document.activeElement), true)

    // The address alone is enough for the way back.
    await page.keyboard.press('Enter')
    await heading(page, 'run a shell command').waitFor()
    await page.reload()
    await heading(page, 'run a shell command').waitFor()
    await back(page).click()
    await card.waitFor()
    const [box, view] = [(await card.boundingBox())!, (await chatTurns(page).boundingBox())!]
    assert.ok(box.y >= view.y && box.y + box.height <= view.y + view.height, 'the card is in view')

    await card.click()
    await heading(page, 'run a shell command').waitFor()
    await page.keyboard.press('Escape')
    await page.getByTestId('side-panel').waitFor({ state: 'detached' })
    assert.equal(await isFocused(page, `Root (${TURNS} turns)`), true)
    assert.deepEqual([...paramsOf(page).keys()], ['open'])
    await page.context().close()
  })

  await t.test('an address of the old step page opens the step beside the table', async () => {
    const page = await openPage(withLogins)
    await row(page, 'user_b login').click()
    await heading(page, 'user_b login').waitFor()
    const stepId = paramsOf(page).get('step')
    await page.goto('about:blank')
    await page.goto(`${base}${runPath}/steps/${stepId}?open=persona_auth.turn0`)
    await heading(page, 'user_b login').waitFor()
    assert.equal(new URL(page.url()).pathname, runPath)
    assert.equal(paramsOf(page).get('step'), stepId)
    assert.equal(await row(page, 'user_b login').getAttribute('aria-selected'), 'true')
    await page.goBack()
    assert.equal(page.url(), 'about:blank', 'the old address left no entry')
    await page.context().close()
  })

  await t.test('the arrow keys move the open step along, and Escape closes it', async () => {
    const page = await openPage(withLogins)
    await row(page, 'user_a login').click()
    await heading(page, 'user_a login').waitFor()
    const first = paramsOf(page).get('step')
    await page.keyboard.press('ArrowDown')
    await heading(page, 'user_b login').waitFor()
    assert.equal(await isFocused(page, 'user_b login'), true)
    // Pressed faster than any step loads, each still counts.
    for (const key of ['ArrowUp', 'ArrowDown', 'ArrowUp']) await page.keyboard.press(key)
    await heading(page, 'user_a login').waitFor()
    assert.equal(paramsOf(page).get('step'), first)
    // A row without details leaves the open step alone.
    await page.keyboard.press('ArrowUp')
    assert.equal(await isFocused(page, 'Run persona auth preflight'), true)
    assert.equal(paramsOf(page).get('step'), first)
    await page.keyboard.press('Escape')
    await page.getByTestId('side-panel').waitFor({ state: 'detached' })
    assert.equal(await isFocused(page, 'user_a login'), true)
    // With no step open, the keys only move.
    await page.keyboard.press('ArrowDown')
    assert.equal(await isFocused(page, 'user_b login'), true)
    assert.equal(await page.getByTestId('side-panel').count(), 0)
    await page.context().close()
  })

  await t.test('Back leaves the run in one step, whatever was opened', async () => {
    const page = await openPage('/')
    await page.locator(`a[href="${runPath}"]`).click()
    await row(page, 'Turn-0').click()
    await row(page, 'Run persona auth preflight').click()
    await row(page, 'user_a login').click()
    await heading(page, 'user_a login').waitFor()
    await row(page, 'user_b login').click()
    await heading(page, 'user_b login').waitFor()
    await row(page, 'Continuous loop').click()
    await row(page, `Root (${TURNS} turns)`).click()
    await chatTurns(page).locator('a[data-step]').last().click()
    await back(page).click()
    await page.keyboard.press('Escape')
    await page.getByTestId('side-panel').waitFor({ state: 'detached' })
    await page.goBack()
    await page.locator('tbody tr').first().waitFor()
    assert.equal(page.url(), `${base}/`)
    await page.context().close()
  })

  await t.test('the panel is dragged to a width that a chat and a reload keep', async () => {
    const page = await openPage(withLogins)
    await row(page, 'user_a login').click()
    const handle = page.getByRole('separator', { name: 'Resize panel' })
    const dragTo = async (x: number) => {
      const box = (await handle.boundingBox())!
      await page.mouse.move(box.x + box.width / 2, 400)
      await page.mouse.down()
      await page.mouse.move(x, 420, { steps: 4 })
      await page.mouse.up()
    }
    assert.equal(await panelWidth(page), 576, '40% at first')
    await dragTo(740)
    assert.equal(await panelWidth(page), 700)
    assert.equal(await page.evaluate(() => String(getSelection())), '')
    await row(page, `Root (${TURNS} turns)`).click()
    await page.getByTestId('agent-chat').waitFor()
    assert.equal(await panelWidth(page), 700)
    await page.reload()
    await page.getByTestId('agent-chat').waitFor()
    assert.equal(await panelWidth(page), 700)

    await dragTo(5)
    assert.equal(await panelWidth(page), 1440 - 360, 'the table stays usable')
    await page.setViewportSize({ width: 1100, height: 720 })
    assert.equal(await panelWidth(page), 1100 - 360, 'in a smaller window too')
    await dragTo(1095)
    assert.equal(await panelWidth(page), 320)
    await handle.focus()
    await page.keyboard.press('ArrowLeft')
    assert.equal(await panelWidth(page), 344)
    await page.context().close()
  })

  await t.test('a browser that refuses storage still resizes the panel', async () => {
    const page = await openPage('/')
    await page.addInitScript(() =>
      Object.defineProperty(window, 'localStorage', {
        get: () => {
          throw new DOMException('denied', 'SecurityError')
        },
      }),
    )
    await page.goto(`${base}${withLogins}`)
    await row(page, 'user_a login').click()
    await page.getByRole('separator', { name: 'Resize panel' }).focus()
    await page.keyboard.press('ArrowLeft')
    await page.keyboard.press('Escape')
    await page.getByTestId('side-panel').waitFor({ state: 'detached' })
    await row(page, 'user_b login').click()
    assert.equal(await panelWidth(page), 600)
    await page.context().close()
  })

  await t.test('wide content scrolls in the panel and never widens the page', async () => {
    const page = await openPage(
      `/runs/${attemptsRunId}?open=post_loop_review.choose_leads.continuous_loop`,
    )
    const checkWidths = async (name: string) => {
      for (const width of [1100, 1440])
        for (const colorScheme of ['light', 'dark'] as const) {
          const label = `${name} ${width} ${colorScheme}`
          await page.setViewportSize({ width, height: width === 1440 ? 900 : 720 })
          await page.emulateMedia({ colorScheme })
          await settleUi(page)
          await assertLayoutGates(page, { label })
          const { x, width: own } = (await page.getByTestId('side-panel').boundingBox())!
          assert.ok(x + own <= width + 1, `${label}: the panel leaves the page`)
          const step = page.getByTestId('timeline-step')
          const fits = await step.evaluate(
            element => element.parentElement!.scrollWidth <= element.parentElement!.clientWidth,
          )
          assert.ok(fits, `${label}: the details are wider than the panel`)
          if (!SHOTS_DIR) continue
          mkdirSync(SHOTS_DIR, { recursive: true })
          await page.screenshot({ path: join(SHOTS_DIR, `${name}-${width}-${colorScheme}.png`) })
        }
    }
    await row(page, 'check every rejected proof attempt').click()
    await heading(page, 'check every rejected proof attempt').waitFor()
    await page.getByText('snapshot-29').waitFor()
    await checkWidths('panel-attempts')
    const attempts = page.locator('[data-testid=timeline-step] div:has(> table)')
    assert.ok(await attempts.evaluate(el => el.scrollWidth > el.clientWidth), 'it scrolls sideways')

    // The agent in the table opens in the same panel.
    await attempts.getByRole('link', { name: /^Root/ }).first().click()
    await page.getByTestId('agent-chat').waitFor()
    assert.equal(paramsOf(page).get('agent'), 'root')
    assert.equal(paramsOf(page).get('step'), null)

    await page.goto(`${base}${runPath}?open=root_brief.turn0`)
    await row(page, 'render the brief').click()
    await page.getByRole('button', { name: /^Show all, / }).click()
    await page.getByText('END OF BRIEF').waitFor()
    await checkWidths('panel-brief')
    await page.context().close()
  })

  await t.test('a review opens to its sub-steps, and each opens the chat at its part', async () => {
    const page = await openPage(`/runs/${reviewsRunId}?open=post_loop_review.review_leads`)
    const lead = row(page, 'POST /a')
    await lead.waitFor()
    assert.match(await lead.innerText(), /5 min 10 s work, 1 min 50 s waiting/)
    assert.equal(await row(page, 'POST /b').locator('[data-arrow]').count(), 0)
    const shoot = async (name: string) => {
      for (const [width, height] of [
        [1280, 720],
        [1440, 900],
      ] as const)
        for (const colorScheme of ['light', 'dark'] as const) {
          await page.setViewportSize({ width, height })
          await page.emulateMedia({ colorScheme })
          await settleUi(page)
          await assertLayoutGates(page, { label: `${name} ${width} ${colorScheme}` })
          if (!SHOTS_DIR) continue
          mkdirSync(SHOTS_DIR, { recursive: true })
          await page.screenshot({ path: join(SHOTS_DIR, `${name}-${width}-${colorScheme}.png`) })
        }
    }
    await shoot('review-closed')
    await lead.locator('[data-arrow]').click()
    const steps = page.locator('[data-row][aria-level="4"]')
    await steps.first().waitFor()
    assert.equal(await page.getByTestId('agent-chat').count(), 0, 'the arrow opens no chat')
    assert.deepEqual(await steps.locator('[role=gridcell]:first-child').allTextContents(), [
      ...['First review', 'Fact check', 'Waiting for the loop to end'],
      ...['Waiting for the second review', 'Second review', 'Fact check'],
      'Waiting for the final result',
    ])
    await shoot('review-open')

    await steps.nth(2).click()
    assert.equal(await page.getByTestId('side-panel').count(), 0, 'a wait opens nothing')
    const partTop = async (part: string) => {
      const node = chatTurns(page).locator(`[data-part^="${part}"]`)
      await node.waitFor()
      await settleUi(page)
      return Math.round((await node.boundingBox())!.y - (await chatTurns(page).boundingBox())!.y)
    }
    const isInView = (top: number) => top >= -1 && top < 700
    // One after the other in the chat that is already open: each click moves it.
    await steps.nth(4).click()
    assert.ok(Math.abs(await partTop('second-')) <= 2, 'the second review is at the top')
    await steps.nth(0).click()
    await page.waitForURL(url => url.searchParams.get('part') === 'first')
    assert.ok(Math.abs(await partTop('first')) <= 2, 'the first review is at the top')
    await steps.nth(5).focus()
    await page.keyboard.press('Enter')
    await page.waitForURL(url => url.searchParams.get('part')!.startsWith('check-'))
    assert.ok(isInView(await partTop('check-')), 'the fact check is in view')
    await shoot('review-chat')
    // The first review's check is not on the page: the turn that asked for it is.
    await page.setViewportSize({ width: 1440, height: 900 })
    await steps.nth(1).click()
    await page.waitForURL(url => url.searchParams.get('turn') === '15')
    const asked = chatTurns(page).locator('[data-turn="15"]')
    await asked.waitFor()
    await settleUi(page)
    const view = (await chatTurns(page).boundingBox())!
    assert.ok(Math.abs((await asked.boundingBox())!.y - view.y) <= 2)

    // The address alone brings back the open review and the place in its chat.
    await steps.nth(4).click()
    await page.waitForURL(url => url.searchParams.get('part')!.startsWith('second-'))
    await page.reload()
    await steps.first().waitFor()
    assert.ok(Math.abs(await partTop('second-')) <= 2, 'the same place after a reload')
    await chatTurns(page).evaluate(element => element.scrollBy(0, 900))
    await page.waitForURL(url => !url.searchParams.has('part'))
    await steps.nth(4).focus()
    await page.keyboard.press('Escape')
    await page.getByTestId('side-panel').waitFor({ state: 'detached' })
    const isSecond = await steps.nth(4).evaluate(element => element === document.activeElement)
    assert.equal(isSecond, true, 'the keyboard stays on the sub-step')

    await page.keyboard.press('ArrowLeft')
    assert.equal(await isFocused(page, 'POST /a'), true)
    await page.keyboard.press('ArrowLeft')
    await steps.first().waitFor({ state: 'detached' })
    await page.keyboard.press('ArrowRight')
    await steps.first().waitFor()
    await page.keyboard.press('Enter')
    await page.getByTestId('agent-chat').waitFor()
    assert.equal(paramsOf(page).get('part'), null)
    await page.context().close()
  })

  await t.test(
    'a review opens to what its turns did, and each row opens its first turn',
    async () => {
      const page = await openPage(`/runs/${readingRunId}?open=post_loop_review.review_leads`)
      const lead = row(page, 'POST /a')
      await lead.waitFor()
      const time = '4 min work (2 min reading code), 1 min waiting'
      assert.match(await lead.innerText(), new RegExp(time.replaceAll(/[()]/g, '\\$&')))
      const shoot = async (name: string) => {
        for (const [width, height] of [
          [1280, 720],
          [1440, 900],
        ] as const)
          for (const colorScheme of ['light', 'dark'] as const) {
            await page.setViewportSize({ width, height })
            await page.emulateMedia({ colorScheme })
            await settleUi(page)
            await assertLayoutGates(page, { label: `${name} ${width} ${colorScheme}` })
            if (!SHOTS_DIR) continue
            mkdirSync(SHOTS_DIR, { recursive: true })
            await page.screenshot({ path: join(SHOTS_DIR, `${name}-${width}-${colorScheme}.png`) })
          }
      }
      await shoot('reading-closed')
      await lead.locator('[data-arrow]').click()
      await row(page, 'First review').locator('[data-arrow]').click()
      const kinds = page.locator('[data-row][aria-level="5"]')
      await kinds.first().waitFor()
      assert.equal(await page.getByTestId('agent-chat').count(), 0, 'the arrow opens no chat')
      assert.deepEqual(await kinds.locator('[role=gridcell]:first-child').allTextContents(), [
        ...['Reading code', 'Running commands', 'Reading recorded requests', 'Thinking only'],
        ...['Reading code and requests', 'Other', 'Giving the verdict'],
      ])
      assert.equal(await kinds.nth(0).locator('[data-bar-part]').count(), 2)
      await row(page, 'Second review').locator('[data-arrow]').click()
      await kinds.nth(10).waitFor()
      await shoot('reading-open')
      await page.setViewportSize({ width: 1440, height: 900 })
      const opensAt = async (index: number, turn: number) => {
        await kinds.nth(index).click()
        await page.waitForURL(url => url.searchParams.get('turn') === String(turn))
        assert.equal(paramsOf(page).get('part'), null)
        const node = chatTurns(page).locator(`[data-turn="${turn}"]`)
        await node.waitFor()
        await settleUi(page)
        const [box, view] = [await node.boundingBox(), await chatTurns(page).boundingBox()]
        assert.ok(box!.y < view!.y + view!.height && box!.y + box!.height > view!.y, 'in view')
      }
      await opensAt(2, 3)
      await shoot('reading-chat')
      await opensAt(9, 10)
      await kinds.nth(9).focus()
      await page.keyboard.press('Escape')
      await page.getByTestId('side-panel').waitFor({ state: 'detached' })
      const isKept = await kinds.nth(9).evaluate(element => element === document.activeElement)
      assert.equal(isKept, true, 'the keyboard stays on the row')
      await page.context().close()
    },
  )
  assert.deepEqual(problems, [])
})
