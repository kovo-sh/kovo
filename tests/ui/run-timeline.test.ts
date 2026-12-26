/**
 * Run timeline page in a real browser: first view, keyboard, URL state, step pages, live rows, layout, and the dev
 * setting. Set `KOVO_UI_SHOTS_DIR=<dir>` to also capture screenshots.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, writeFileSync } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { createV9DurableTranscriptWriter } from '../../src/server/engine/live-transcript-writer.ts'
import { openLoopTimeline } from '../../src/server/observability/loop-timeline.ts'
import { StepAttempt } from '../../src/server/observability/run-timeline-tracer.ts'
import { Store } from '../../src/server/store.ts'
import { spawnKovoServer } from '../helpers/kovo-server.ts'
import { seedEnabledModelProfile } from '../helpers/seed-model-profile.ts'
import { assertLayoutGates, settleUi } from './_gates.ts'
import { ensureUiBuilt, resolveSharedChromium } from './shared-browser-fixture.ts'

const REPO_ROOT = resolve(import.meta.dirname, '../..')
const SHOTS_DIR = process.env.KOVO_UI_SHOTS_DIR ?? ''
const ORIGIN = 'https://app-a.example'
const BRIEF = `# Turn-0 brief for app-a\n\n${'- GET /items/{id}\n'.repeat(120)}LAST LINE OF THE BRIEF`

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

/** Records steps through the real tracer, on a hand-moved clock. */
function tracer(sink: ConstructorParameters<typeof StepAttempt>[0], runId: string) {
  let now = Date.now()
  const clock = { wallNow: () => now, monotonicNow: () => now }
  const took = (ms: number) => () => void (now += ms)
  const nothing = { failed: () => null, scrub: String }
  const login = (on: StepAttempt<'persona_auth'>, handle: string, ms: number, fails = false) => {
    const detail = () => ({
      kind: 'persona_login' as const,
      handle,
      adapter: 'json',
      signInOrigin: ORIGIN,
      refreshIntervalSec: 900,
      requests: {
        kind: 'recorded' as const,
        requests: [
          {
            ...{ method: 'POST', path: '/login', purpose: 'sign_in' as const },
            ...{ status: fails ? 401 : 200, durationMs: ms },
          },
          ...(fails
            ? []
            : [
                {
                  ...{ method: 'GET', path: '/api/me', purpose: 'token_baseline' as const },
                  ...{ status: 401, durationMs: 3 },
                },
                {
                  ...{ method: 'GET', path: '/api/me', purpose: 'token_replay' as const },
                  ...{ status: 200, durationMs: 4 },
                },
              ]),
        ],
      },
    })
    const run = () => {
      now += ms
      if (fails)
        throw Object.assign(new Error('The sign-in was rejected.'), { code: 'LOGIN_REJECTED' })
    }
    const call = { atom: { kind: 'persona_login' as const, handle }, run, scrub: String }
    try {
      on.trace({ ...call, succeeded: detail, failed: detail })
    } catch (error) {
      if (!fails) throw error
    }
  }
  return {
    failedAttempt() {
      const auth = new StepAttempt(sink, runId, 'persona_auth', clock)
      auth.trace({
        atom: { kind: 'personas_loaded' },
        run: took(4),
        succeeded: () => ({
          kind: 'personas_loaded',
          personas: [
            { handle: 'user_a', authKind: 'login', signsIn: true },
            { handle: 'user_c', authKind: 'cookie', signsIn: false },
          ],
        }),
        ...nothing,
      })
      login(auth, 'user_a', 213)
      login(auth, 'user_b', 190, true)
    },
    /** A second attempt that signs in and gets as far as the brief. */
    resumedAttempt() {
      now += 400
      const auth = new StepAttempt(sink, runId, 'persona_auth', clock)
      login(auth, 'user_a', 180)
      login(auth, 'user_b', 205)
      new StepAttempt(sink, runId, 'workspace', clock).trace({
        atom: { kind: 'sdk_docs_written' },
        run: took(35),
        succeeded: () => ({
          kind: 'sdk_docs_written',
          files: [{ path: 'shared/sdk.md', bytes: 21 }],
        }),
        ...nothing,
      })
      new StepAttempt(sink, runId, 'root_brief', clock).trace({
        atom: { kind: 'brief_rendered' },
        run: took(60),
        succeeded: () => ({ kind: 'brief_rendered', text: BRIEF }),
        ...nothing,
      })
    },
  }
}

const UPDATE = `Board update (#4..#5):\n${'- lead #5 GET /items/{id}\n'.repeat(60)}LAST LINE OF THE UPDATE`

/** Records a Root loop of `turnCount` turns through the real recorder and transcript writer; turn 2 runs two calls at once. */
async function recordLoop(store: Store, runId: string, turnCount: number) {
  let now = Date.now()
  const clock = { wallNow: () => now, monotonicNow: () => now }
  const file = randomUUID()
  const loop = openLoopTimeline(store, runId, file, clock)
  const transcript = createV9DurableTranscriptWriter({
    directory: store.directory,
    sessionId: file,
  })
  const { signal } = new AbortController()
  const root = loop.openAgent({ kind: 'root', sessionId: 'root', signal, scrub: String })
  for (let turn = 1; turn <= turnCount; turn += 1) {
    root.beginTurn(turn)
    if (turn > 1) loop.hostMessage({ sessionId: 'root', role: 'user', text: () => UPDATE })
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
    const ask = root.ask(turn, async () => {
      now += 2100
      return { model: 'mock-model', finishReason: 'tool_calls', toolCalls: calls, usage }
    })
    await ask
    const from = now
    const running = calls.map(call => {
      const { promise, resolve: finish } = Promise.withResolvers<void>()
      return { ...call, finish, done: root.tool(call, () => promise) }
    })
    for (const call of running.toSorted((a, b) => a.ms - b.ms)) {
      now = from + call.ms
      call.finish()
      await call.done
    }
    transcript.recordTurn({
      ...{ assetId: 'root', branchId: 'root', turn, turnsExecuted: turn },
      ...{ thinking: `Weighing turn ${turn}`, text: `The reply of turn ${turn}` },
      entries: calls.map(({ id, function: { name } }) => ({
        ...{ callId: id, tool: name, arguments: { command: `rg -n handler # ${id}` } },
        result: `exit=0\noutput of ${id}`,
      })),
    })
  }
  await transcript.close()
}

/** Writes event rows beside the running server, which holds the store's lock. */
const eventsTable = (dataDir: string) => ({
  event(runId: string, kind: string, message: string, detail: Record<string, unknown>) {
    using db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
    db.exec('PRAGMA busy_timeout = 5000;')
    db.prepare(
      `INSERT INTO events (workspace_id, run_id, kind, message, detail, created_at)
         SELECT workspace_id, id, ?, ?, ?, ? FROM runs WHERE id = ?`,
    ).run(kind, message, JSON.stringify(detail), Date.now(), runId)
  },
})

test('run timeline page', async t => {
  const chromium = await resolveSharedChromium()
  if (!chromium) return t.skip('Chromium is not available')
  ensureUiBuilt()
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
  const runId = createRun(store, projectId, 'Check app-a')
  const olderRunId = createRun(store, projectId, 'An older run')
  const loopRunId = createRun(store, projectId, 'A run with a loop')
  tracer(store, runId).failedAttempt()
  await recordLoop(store, loopRunId, 30)
  store.close() // the server takes the data directory's lock
  const shared = join(dataDir, 'scratch', runId, 'shared')
  mkdirSync(shared, { recursive: true })
  writeFileSync(join(shared, 'sdk.md'), 'SDK docs for the run\n')

  const serve = (setting: string) =>
    spawnKovoServer({
      dataDir,
      cwd: REPO_ROOT,
      env: {
        KOVO_ALLOW_LOCAL_MODEL: '1',
        KOVO_OFFLINE: '',
        KOVO_PUBLIC_ORIGIN: '',
        KOVO_DEV_RUN_TIMELINE: setting,
        // This process writes the events, so the server only sees them on its keepalive tick.
        KOVO_SSE_KEEPALIVE_MS: '200',
      },
    })
  let server = await serve('1')
  t.after(() => server.stop())
  const browser = await chromium.launch()
  t.after(() => browser.close())
  const context = await browser.newContext({ viewport: { width: 1280, height: 720 } })
  const page = await context.newPage()
  const pageErrors: string[] = []
  page.on('pageerror', error => pageErrors.push(String(error)))
  const secret = await server.readBootstrapSecret()
  await page.goto(`${server.origin}/?bootstrap=${encodeURIComponent(secret ?? '')}`)

  const row = (name: string) => page.locator('[data-row]').filter({ hasText: name })
  const focused = () => page.evaluate(() => document.activeElement?.textContent ?? '')
  const checkLayout = async (name: string) => {
    for (const [width, height] of [
      [1280, 720],
      [1440, 900],
    ] as const) {
      await page.setViewportSize({ width, height })
      for (const theme of ['light', 'dark']) {
        await page.evaluate(mode => {
          document.documentElement.dataset.appearance = mode
          document.documentElement.dataset.theme = mode
        }, theme)
        await settleUi(page)
        await assertLayoutGates(page, { label: `${name} ${width} ${theme}` })
        if (!SHOTS_DIR) continue
        mkdirSync(SHOTS_DIR, { recursive: true })
        await page.screenshot({ path: join(SHOTS_DIR, `${name}-${width}-${theme}.png`) })
      }
    }
    await page.setViewportSize({ width: 1280, height: 720 })
  }

  await t.test('the run header links to three collapsed rows', async () => {
    await page.goto(`${server.origin}/runs/${runId}`)
    await page.getByTestId('run-timeline-link').click()
    await row('Turn-0').waitFor()
    assert.equal(new URL(page.url()).pathname, `/runs/${runId}/timeline`)
    assert.equal(await page.locator('[data-row]').count(), 3)
    await checkLayout('first-view')
  })

  await t.test('the keyboard opens rows into the URL, and Back returns to them', async () => {
    assert.match(await focused(), /^Turn-0/)
    await page.keyboard.press('ArrowRight')
    await row('Run persona auth preflight').waitFor()
    await page.keyboard.press('ArrowDown')
    await checkLayout('turn0-open')
    await page.keyboard.press('Enter')
    await row('user_b login').waitFor()
    assert.equal(new URL(page.url()).searchParams.get('open'), 'persona_auth.turn0')
    await checkLayout('persona-auth-open')
    for (let i = 0; i < 3; i += 1) await page.keyboard.press('ArrowDown')
    assert.match(await focused(), /^user_b login/)
    await page.keyboard.press('Enter')
    await page.getByRole('heading', { name: 'user_b login' }).waitFor()
    await page.getByRole('alert').filter({ hasText: 'LOGIN_REJECTED' }).waitFor()
    await checkLayout('failed-login')
    await page.goBack()
    await row('user_b login').waitFor()
    assert.match(await focused(), /^user_b login/, 'the keyboard is where it was')
    await page.reload()
    await row('user_b login').waitFor()
  })

  await t.test('steps recorded while the page is open appear without a reload', async () => {
    assert.equal(await row("Render Root's Turn-0 brief").getAttribute('aria-expanded'), null)
    tracer(eventsTable(dataDir), runId).resumedAttempt()
    await row('user_b login (attempt 2)').waitFor()
    await checkLayout('resumed')
  })

  await t.test('the brief and written files show in full', async () => {
    await row("Render Root's Turn-0 brief").click()
    await row('render the brief').click()
    const text = await page.locator('[data-testid=timeline-step] pre').textContent()
    assert.equal(text, BRIEF)
    await checkLayout('brief')
    await page.getByRole('link', { name: 'Timeline' }).click()
    await row('user_a login (attempt 2)').click()
    await page.getByRole('heading', { name: 'user_a login' }).waitFor()
    await checkLayout('successful-login')
    await page.goBack()
    await row('Provision workspaces and shared plane').click()
    await row('write the SDK docs').click()
    await page.getByRole('button', { name: 'shared/sdk.md' }).click()
    await page.getByText('SDK docs for the run').waitFor()
    await checkLayout('written-files')
  })

  await t.test(
    'the loop opens agent, turn and step, and fetches each level only when opened',
    async () => {
      const fetched: string[] = []
      page.on('request', request => {
        const { pathname } = new URL(request.url())
        const [, rest] = pathname.split(`/api/runs/${loopRunId}/timeline`)
        if (rest !== undefined && !fetched.includes(rest)) fetched.push(rest)
      })
      await page.goto(`${server.origin}/runs/${loopRunId}/timeline`)
      await row('Continuous loop').click()
      await row('Root (30 turns)').waitFor()
      assert.deepEqual(fetched, [''])
      await checkLayout('loop-agents')
      await row('Root (30 turns)').click()
      await row('Turn 30').waitFor()
      assert.deepEqual(fetched, ['', '/agents/root'])
      assert.equal(await page.locator('[data-row][aria-level="3"]').count(), 30)
      await checkLayout('loop-root-open')
      await row('Turn 2').first().press('ArrowRight')
      await row('spawn_worker').waitFor()
      assert.equal(fetched.length, 3)
      assert.match(fetched[2]!, /^\/turns\/turn-/)
      const names = await page
        .locator('[data-row][aria-level="4"] [role=gridcell]:first-child')
        .allTextContents()
      assert.deepEqual(names, ['read updates from Kovo', 'ask the model', 'bash', 'spawn_worker'])
      const barOf = async (name: string) =>
        (await page
          .locator('[data-row][aria-level="4"]')
          .filter({ hasText: name })
          .locator('[data-bar]')
          .boundingBox())!
      const [slow, fast] = [await barOf('bash'), await barOf('spawn_worker')]
      assert.ok(Math.abs(slow.x - fast.x) < 1 && slow.width > fast.width, 'the two bars overlap')
      await checkLayout('loop-turn-open')

      await row('ask the model').click()
      await page.getByText('The reply of turn 2').waitFor()
      await page.getByText('Weighing turn 2').waitFor()
      await checkLayout('loop-model-call')
      await page.goBack()
      await row('spawn_worker').click()
      await page.getByText('output of call_2_fast').waitFor()
      await checkLayout('loop-tool-call')
      await page.goBack()
      await row('read updates from Kovo').click()
      const text = await page.locator('[data-testid=timeline-step] pre').textContent()
      assert.equal(text, UPDATE)
      await checkLayout('loop-updates')
      await page.reload()
      await page.getByText('LAST LINE OF THE UPDATE').waitFor()
      await page.goBack()
      await row('spawn_worker').waitFor()
    },
  )

  await t.test('an older run says it was not recorded', async () => {
    await page.goto(`${server.origin}/runs/${olderRunId}/timeline?open=turn0`)
    await page.getByRole('row', { name: /^Turn-0 not recorded for this run/ }).waitFor()
    await page.getByRole('row', { name: /^Continuous loop not recorded for this run/ }).waitFor()
    assert.equal(await page.locator('[data-bar]').count(), 0)
    await checkLayout('older-run')
  })

  await t.test('without the dev setting there is no link and no page', async () => {
    await server.stop()
    server = await serve('')
    const again = await server.readBootstrapSecret()
    await page.goto(`${server.origin}/?bootstrap=${encodeURIComponent(again ?? '')}`)
    await page.goto(`${server.origin}/runs/${runId}`)
    await page.getByTestId('run-header-actions').waitFor()
    assert.equal(await page.getByTestId('run-timeline-link').count(), 0)
    await page.goto(`${server.origin}/runs/${runId}/timeline`)
    await page.getByTestId('state-not-found').waitFor()
  })
  assert.deepEqual(pageErrors, [])
})
