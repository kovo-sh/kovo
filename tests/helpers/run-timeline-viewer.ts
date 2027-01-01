/**
 * What the `tests/ui/run-timeline*.test.ts` files share: a store to record runs in, the run viewer serving it, one signed-in
 * browser page, and the ways to read that page. Set `KOVO_UI_SHOTS_DIR=<dir>` to also capture screenshots.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import type { TestContext } from 'node:test'
import type { Browser, Locator, Page } from '@playwright/test'
import { Store } from '../../src/server/store.ts'
import { RunViewer } from '../../tools/run-viewer/server/app.ts'
import { assertLayoutGates, settleUi } from '../ui/_gates.ts'
import { ensureRunViewerPages } from './run-viewer-pages.ts'
import { seedEnabledModelProfile } from './seed-model-profile.ts'
import { mountSourceRepo } from './source-repo.ts'

const SHOTS_DIR = process.env.KOVO_UI_SHOTS_DIR ?? ''
const TOKEN = 'test-token-0123456789-0123456789-abcdef'
export const ORIGIN = 'https://app-a.example'

function createRun(store: Store, projectId: string, goal: string): string {
  return store.createRun({
    requestId: randomUUID(),
    projectId,
    goal,
    sourceMode: 'public',
    capabilityTier: 2,
    approvedPersonaIds: [],
    budgetUsd: 5,
    budgetRequests: 0,
    maxRpsPerOrigin: 5,
    workerConcurrency: 1,
    workerMaxTurns: 5,
  }).id
}

/** Writes event rows beside the running server, which holds the store's lock. */
export const eventsTable = (dataDir: string) => ({
  event(runId: string, kind: string, message: string, detail: Record<string, unknown>) {
    using db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
    db.exec('PRAGMA busy_timeout = 5000;')
    db.prepare(
      `INSERT INTO events (workspace_id, run_id, kind, message, detail, created_at)
         SELECT workspace_id, id, ?, ?, ?, ? FROM runs WHERE id = ?`,
    ).run(kind, message, JSON.stringify(detail), Date.now(), runId)
  },
})

export interface RunRecording {
  readonly store: Store
  readonly dataDir: string
  /** Adds a run. Only a run that is `going` has a live stream. */
  readonly newRun: (goal: string, state?: 'going') => string
}

/** Records runs, then opens the viewer on them in the test's own browser, signed in and at the runs list. */
export async function openRunTimelineViewer<Runs>(
  t: TestContext,
  launch: () => Promise<Browser>,
  record: (recording: RunRecording) => Promise<Runs>,
) {
  const pagesDir = ensureRunViewerPages()
  const dataDir = await mkdtemp(join(tmpdir(), 'kovo-ui-timeline-'))
  t.after(() => rm(dataDir, { recursive: true, force: true }))
  await seedEnabledModelProfile(dataDir)
  const store = new Store(dataDir)
  const { id: projectId } = store.createProject({
    requestId: randomUUID(),
    name: 'app-a',
    seeds: [ORIGIN],
    environment: 'public',
  })
  mountSourceRepo(dataDir, projectId)
  const going: string[] = []
  const newRun = (goal: string, state?: 'going') => {
    const runId = createRun(store, projectId, goal)
    if (state === 'going') going.push(runId)
    return runId
  }
  const runs = await record({ store, dataDir, newRun })
  store.close() // Kovo's server takes the data directory's lock
  {
    using db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
    const start = db.prepare("UPDATE runs SET status = 'running' WHERE id = ?")
    for (const id of going) start.run(id)
  }

  const workRoot = join(dataDir, 'viewer-work')
  mkdirSync(workRoot)
  const viewer = new RunViewer({
    roots: [dataDir],
    auth: { kind: 'token', token: TOKEN },
    pagesDir,
    workRoot,
  })
  const server = await viewer.listen(0, '127.0.0.1')
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const browser = await launch()
  t.after(() => browser.close())
  const context = await browser.newContext({ viewport: { width: 1280, height: 720 } })
  const page = await context.newPage()
  const pageErrors: string[] = []
  page.on('pageerror', error => pageErrors.push(String(error)))
  await page.goto(`${origin}/`)
  await page.getByLabel('Access token').fill(TOKEN)
  await page.getByRole('button', { name: 'Sign in' }).click()
  return { runs, dataDir, origin, page, pageErrors, ...timelineReaders(page), ...chatReaders(page) }
}

/** The timeline table and the step page. */
function timelineReaders(page: Page) {
  const step = page.getByTestId('timeline-step')
  const closeStep = async () => {
    await page.keyboard.press('Escape')
    await step.waitFor({ state: 'detached' })
  }
  const backToChat = async () => {
    await page.getByRole('button', { name: 'Back to chat' }).click()
    await step.waitFor({ state: 'detached' })
  }
  const row = (name: string) => page.locator('[data-row]').filter({ hasText: name })
  const focused = () => page.evaluate(() => document.activeElement?.textContent ?? '')
  const colorOf = (el: Locator) => el.evaluate(node => getComputedStyle(node).color)
  /** The computed text colour of a design token's class. */
  const tokenColor = (className: string) =>
    page.evaluate(name => {
      const probe = document.body.appendChild(document.createElement('i'))
      probe.className = name
      const { color } = getComputedStyle(probe)
      probe.remove()
      return color
    }, className)
  /** The computed background of a design token's class. */
  const tokenBackground = (className: string) =>
    page.evaluate(name => {
      const probe = document.body.appendChild(document.createElement('i'))
      probe.className = name
      const { backgroundColor } = getComputedStyle(probe)
      probe.remove()
      return backgroundColor
    }, className)
  const backgroundOf = (el: Locator) => el.evaluate(node => getComputedStyle(node).backgroundColor)
  /** Only the label of a row that merely contains a failure is coloured, and as a warning; its bar is as for "ok". */
  const assertOnlyLabelWarns = async (container: Locator, label: string) => {
    const [warn, normal] = [await tokenColor('text-warn-text'), await tokenColor('text-fg')]
    assert.notEqual(warn, normal)
    assert.notEqual(warn, await tokenColor('text-danger'))
    assert.equal(await colorOf(container.getByText(label)), warn)
    assert.equal(await colorOf(container), normal)
    for (const cell of [0, 2, 3, 4])
      assert.equal(await colorOf(container.getByRole('gridcell').nth(cell)), normal)
    const bar = container.locator('[data-bar]')
    assert.equal(await bar.count(), 1)
    assert.equal(await backgroundOf(bar), await tokenBackground('bg-ok'))
  }
  const checkLayout = async (name: string) => {
    for (const [width, height] of [
      [1280, 720],
      [1440, 900],
    ] as const) {
      await page.setViewportSize({ width, height })
      for (const theme of ['light', 'dark'] as const) {
        await page.emulateMedia({ colorScheme: theme })
        await settleUi(page)
        await assertLayoutGates(page, { label: `${name} ${width} ${theme}` })
        if (!SHOTS_DIR) continue
        mkdirSync(SHOTS_DIR, { recursive: true })
        await page.screenshot({ path: join(SHOTS_DIR, `${name}-${width}-${theme}.png`) })
      }
    }
    await page.setViewportSize({ width: 1280, height: 720 })
  }
  return {
    ...{ step, closeStep, backToChat, row, focused },
    ...{ backgroundOf, tokenBackground, colorOf, tokenColor, assertOnlyLabelWarns, checkLayout },
  }
}

/** One agent's chat beside the table. */
function chatReaders(page: Page) {
  const chat = page.getByTestId('agent-chat')
  const turns = page.getByTestId('agent-chat-turns')
  const turn = (position: number) => turns.locator(`[data-turn="${position}"]`)
  const inUrl = () => {
    const { searchParams } = new URL(page.url())
    return [searchParams.get('agent'), searchParams.get('turn')]
  }
  const untilTurnInUrl = (position: number) =>
    page.waitForURL(url => url.searchParams.get('turn') === String(position))
  const fromBottom = () =>
    turns.evaluate(el => Math.round(el.scrollHeight - el.clientHeight - el.scrollTop))
  const scrollToTop = (el: Element) =>
    void (el.parentElement!.scrollTop = (el as HTMLElement).offsetTop)
  /** Where a turn's top edge is, below the top edge of the panel. */
  const topOf = async (position: number) =>
    (await turn(position).boundingBox())!.y - (await turns.boundingBox())!.y
  return { chat, turns, turn, inUrl, untilTurnInUrl, fromBottom, scrollToTop, topOf }
}
