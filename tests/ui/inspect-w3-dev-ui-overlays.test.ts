/**
 * INSPECT-W3: the dev-mode UI panels + generic `AnnotationOverlayV1` badges, in a real Chromium against the real
 * `vite build` bundle.
 *
 * 1. The real `kovo inspect serve` CLI (loopback, `--overlay`) renders the dev session inspector (`?sel=session:<id>`):
 *    unclipped turns with paired tool results + usage/cost/latency, the stop-reason banner, tool call -> round ->
 *    exchange deep links, the cross-worker timeline (kind filter), inline counterfactual `why`, and the overlay label,
 *    reached / missed targets, finding verdict badges and `compareBundlePath` indicator; list rows carry `DevRowBadge`s.
 * 2. Normal `kovo serve` (a copy of the same data dir) answers `/api/inspect/capabilities` 404 and renders zero dev
 *    chrome: no inspect badge, no `DevRowBadge`, and `?sel=session:<id>` falls back to the generic inspector.
 * 3. The run picker at `/` and the header Autopsy button each open the highest-turn worker's session in one click;
 *    overlay targets match exchanges older than the newest-500 window and open the exchange or the filtered `why`.
 * 4. The workflow graph carries per-worker overlay badges and the target bar only under `inspect serve --overlay`; without
 *    `--overlay`, and on normal `kovo serve`, it renders neither.
 * 5. Browsing inspect serve leaves every SQLite file SHA-256-identical with no `-wal` / `-shm` sidecar.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import type { Browser, Page } from 'playwright-core'
import { Store } from '../../src/server/store.ts'
import { spawnDisposable } from '../helpers/disposable.ts'
import { seedInspectDataDir, type InspectUiDataDir } from '../helpers/inspect-ui-fixture.ts'
import { spawnKovoServer } from '../helpers/kovo-server.ts'

const ROOT = join(import.meta.dirname, '..', '..')
const BUILD = join(ROOT, 'build')
const ORIGIN = 'https://app-a.inspect-ui.example'
/** Exchange ids are UUIDs, as recorded: the UI's exchange reader refuses anything else. */
const EX_A = 'aaaaaaaa-0000-4000-8000-000000000001'
const EX_B = 'bbbbbbbb-0000-4000-8000-000000000002'
const HARDENED = [
  '--disable-proto=delete',
  '--enable-experimental-regexp-engine-on-excessive-backtracks',
  '--regexp-backtracks-before-fallback=10000',
]
const SYSTEM_CHROMIUM = ['/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/google-chrome']
const BIG_RESULT = `result:${'r'.repeat(20_000)}:end-of-unclipped-result`

/** Chromium for Playwright, or why it is unavailable (the test then skips, like every UI suite). */
async function launchChromium(): Promise<Browser | string> {
  const { chromium } = await import('playwright-core')
  let bundled = ''
  try {
    bundled = chromium.executablePath()
  } catch {
    bundled = '' // no bundled browser: fall back to a system Chromium
  }
  const executablePath = [bundled, ...SYSTEM_CHROMIUM].find(p => p && existsSync(p))
  if (!executablePath) return 'Chromium unavailable'
  return chromium.launch({ headless: true, executablePath, args: ['--no-sandbox'] })
}

/** The real UI bundle, rebuilt when missing or when it predates the workflow graph overlay. */
function ensureFreshBuild(): void {
  const assets = join(BUILD, 'client', 'assets')
  const fresh =
    existsSync(join(BUILD, 'server', 'server.js')) &&
    existsSync(assets) &&
    readdirSync(assets).some(
      f =>
        f.endsWith('.js') &&
        readFileSync(join(assets, f), 'utf8').includes('dev-graph-overlay-bar'),
    )
  if (!fresh) execFileSync('npm', ['run', 'build'], { cwd: ROOT, stdio: 'pipe' })
}

/** SHA-256 of every SQLite file under `dir` (recursive), keyed by relative path; a new `-wal` / `-shm` is a new key. */
function sqliteTree(dir: string): Record<string, string> {
  const out: Record<string, string> = {}
  const walk = (d: string): void => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, e.name)
      if (e.isDirectory()) walk(p)
      else if (e.name.includes('.sqlite'))
        out[relative(dir, p)] = createHash('sha256').update(readFileSync(p)).digest('hex')
    }
  }
  walk(dir)
  return out
}

interface Seeded extends InspectUiDataDir {
  readonly workerId: string
  readonly findingId: string
  readonly overlayPath: string
}

/** One worker session (2 turns, the last cut by the output limit), 2 exchanges, a round sidecar, a finding, an overlay. */
function seed(t: { after(fn: () => void): void }): Seeded {
  const f = seedInspectDataDir(t)
  const findingId = 'finding-w3-labelled'
  const store = new Store(f.dataDir)
  let workerId: string
  try {
    const run = store.run(f.runId)
    workerId = store.client.prepare('SELECT id FROM assignments WHERE run_id = ?').get(f.runId)!
      .id as string
    store.event(f.runId, 'worker.probe', 'probe sent', {
      assignmentId: workerId,
      exchangeId: EX_A,
    })
    store.event(f.runId, 'finding.proposed', 'finding proposed', { findingId })
    const insertX = store.client
      .prepare(`INSERT INTO broker_exchanges (id, run_id, assignment_id, scope_revision, origin,
      final_origin, redirect_origins, method, path_and_query, persona_handle, status, media_type, req_headers, resp_headers,
      body_preview, body_artifact_id, body_sha256, duration_ms, created_at)
      VALUES (?, ?, ?, 0, ?, ?, '[]', 'GET', ?, ?, ?, 'application/json', '{}', ?, '{}', NULL, ?, 9, ?)`)
    insertX.run(
      EX_A,
      f.runId,
      workerId,
      ORIGIN,
      ORIGIN,
      '/api/notes/n1',
      'alice',
      200,
      '{"x-a":"1"}',
      'aa',
      Date.now() - 2000,
    )
    insertX.run(
      EX_B,
      f.runId,
      workerId,
      ORIGIN,
      ORIGIN,
      '/api/notes/n2',
      'mallory',
      403,
      '{"x-b":"2"}',
      'bb',
      Date.now() - 1000,
    )
    store.client
      .prepare(`INSERT INTO findings (id, run_id, asset_id, goal_revision, check_id, case_id, finding_kind, source_origins,
        finding) VALUES (?, ?, ?, ?, 'chain', 'w3-case', 'multi_step_chain', ?, ?)`)
      .run(
        findingId,
        f.runId,
        'asset-w3',
        run.goalRevision,
        JSON.stringify([ORIGIN]),
        JSON.stringify({
          id: findingId,
          origin: ORIGIN,
          title: 'Overlay labelled cross-account read',
          status: 'static_verified',
          severity: 'high',
          reason: 'Fixture.',
          remediation: 'Fixture.',
          evidenceIds: [],
          exchangeIds: [EX_A],
          scopeRevision: run.scopeRevision,
        }),
      )
    store.client.prepare("UPDATE assignments SET status = 'failed' WHERE id = ?").run(workerId)
    store.client
      .prepare("UPDATE runs SET status = 'stopped', phase = 'investigation' WHERE id = ?")
      .run(f.runId)
  } finally {
    store.close()
  }
  mkdirSync(join(f.dataDir, 'agent-sessions'), { recursive: true })
  const sessionDb = new DatabaseSync(join(f.dataDir, 'agent-sessions', `${f.sessionId}.sqlite`))
  sessionDb.exec(
    'CREATE TABLE entries (id TEXT PRIMARY KEY, commit_seq INTEGER NOT NULL, record TEXT NOT NULL)',
  )
  const usage = {
    input: 1200,
    output: 340,
    cacheRead: 800,
    cacheWrite: 0,
    reasoning: 90,
    totalTokens: 2340,
    cost: { total: 0.0123 },
  }
  const turn = (stopReason: string, content: unknown[], extra: unknown[] = []) =>
    JSON.stringify({
      model: [
        {
          role: 'assistant',
          timestamp: Date.now(),
          durationMs: 250,
          model: 'fixture-model',
          provider: 'fixture',
          stopReason,
          usage,
          content,
        },
        ...extra,
      ],
    })
  const insert = sessionDb.prepare('INSERT INTO entries (id, commit_seq, record) VALUES (?, ?, ?)')
  insert.run(
    'e1',
    1,
    turn(
      'toolUse',
      [
        { type: 'thinking', thinking: 'plan the differential probe' },
        { type: 'text', text: 'Reading note n1 as alice.' },
        {
          type: 'toolCall',
          id: 'call-1',
          name: 'bash',
          arguments: { command: 'kovo-run probe.js' },
        },
      ],
      [
        {
          role: 'toolResult',
          toolCallId: 'call-1',
          isError: false,
          durationMs: 42,
          content: [{ type: 'text', text: BIG_RESULT }],
        },
      ],
    ),
  )
  insert.run('e2', 2, turn('length', [{ type: 'text', text: 'Output limit reached mid-sentence' }]))
  sessionDb.close()
  const ex = join(f.dataDir, 'scratch', f.runId, 'exchanges')
  mkdirSync(ex, { recursive: true })
  writeFileSync(
    join(ex, 'r1.call.json'),
    JSON.stringify({ toolCallId: 'call-1', sessionId: f.sessionId }),
  )
  writeFileSync(join(ex, 'r1-e1.meta.json'), JSON.stringify({ exchangeId: EX_A }))
  const overlayPath = join(f.dir, 'overlay.json')
  writeFileSync(
    overlayPath,
    JSON.stringify({
      schemaVersion: 1,
      label: 'W3 overlay label',
      expectedTargets: [
        { method: 'GET', pathAndQuery: '/api/notes/n1', origin: ORIGIN, note: 'owner read' },
        { method: 'DELETE', pathAndQuery: '/api/notes/n9' },
      ],
      findingLabels: { [findingId]: { verdict: 'true_positive', note: 'operator confirmed' } },
      compareBundlePath: '/bundles/compare-w3.json',
    }),
  )
  return { ...f, workerId, findingId, overlayPath }
}

async function startInspectCli(
  t: { after(fn: () => void): void },
  s: Seeded,
  overlayArgs: readonly string[] = ['--overlay', s.overlayPath],
): Promise<string> {
  const args = [
    'scripts/cli.ts',
    'inspect',
    'serve',
    '--port',
    '0',
    '--data-dir',
    s.dataDir,
    '--ui-build',
    BUILD,
  ]
  const { child } = spawnDisposable(t, process.execPath, [...HARDENED, ...args, ...overlayArgs], {
    cwd: ROOT,
    env: { ...process.env, NODE_ENV: 'test', KOVO_ALLOW_UNHARDENED_NODE_FOR_TEST: '1' },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let out = ''
  child.stderr?.on('data', chunk => (out += chunk))
  return new Promise<string>((resolveUrl, rejectUrl) => {
    child.stdout?.on('data', chunk => {
      out += chunk
      const found = /listening on (http:\/\/127\.0\.0\.1:\d+) /.exec(out)
      if (found) resolveUrl(found[1]!)
    })
    child.once('close', code => rejectUrl(new Error(`inspect serve exited ${code}: ${out}`)))
  })
}

/** Open a run URL and wait until the page has hydrated and settled its one dev-mode capabilities probe. */
async function openRun(page: Page, url: string): Promise<number> {
  const probed = page.waitForResponse(
    r => new URL(r.url()).pathname === '/api/inspect/capabilities',
  )
  await page.goto(url, { waitUntil: 'load' })
  return (await probed).status()
}

test(
  'inspect serve renders the dev session inspector + overlay badges; kovo serve renders zero dev chrome',
  { timeout: 240_000 },
  async t => {
    const browser = await launchChromium()
    if (typeof browser === 'string') return t.skip(browser)
    t.after(() => browser.close())
    ensureFreshBuild()
    const s = seed(t)
    const plain = join(s.dir, 'plain-data')
    cpSync(s.dataDir, plain, { recursive: true })
    const before = sqliteTree(s.dataDir)
    assert.ok(
      Object.keys(before).some(k => k.startsWith('agent-sessions/')),
      'the session DB is hashed too',
    )
    const errors: string[] = []

    const origin = await startInspectCli(t, s)
    const page = await browser.newPage({ viewport: { width: 1440, height: 900 } })
    page.on('pageerror', e => errors.push(e.message))
    const base = `${origin}/runs/${s.runId}`
    assert.equal(await openRun(page, `${base}?view=findings&sel=session:${s.workerId}`), 200)

    const inspector = page.getByTestId('dev-session-inspector')
    await inspector.waitFor()
    await page
      .getByTestId('inspect-overlay-label')
      .filter({ hasText: 'W3 overlay label' })
      .waitFor()
    await page.locator('[data-testid="dev-session-turn"][data-turn="2"]').waitFor()
    const banner = await page.getByTestId('dev-stop-banner').innerText()
    assert.match(banner, /worker failed/i)
    assert.match(banner, /Turn 2 hit the model output limit/)
    assert.equal(await page.getByTestId('dev-session-turn').count(), 2)
    assert.ok(
      (await page.getByTestId('dev-tool-result').innerText()).endsWith(':end-of-unclipped-result'),
      'unclipped',
    )
    assert.match(await inspector.innerText(), /1,200 in · 340 out · 800 cached/)
    assert.match(
      await inspector.innerText(),
      /\$0\.0246 · 500 ms/,
      'per-session cost + latency totals',
    )
    assert.equal(await page.getByTestId('dev-overlay-label').innerText(), 'W3 overlay label')
    assert.equal(await page.getByTestId('dev-compare-bundle').count(), 1)
    assert.match(
      await page.getByTestId('dev-overlay-summary').innerText(),
      /\/bundles\/compare-w3\.json/,
    )
    const states = await page
      .getByTestId('dev-target')
      .evaluateAll(els => els.map(e => e.getAttribute('data-state')))
    assert.deepEqual(states, ['reached', 'missed'])
    assert.deepEqual(
      await inspector
        .getByTestId('dev-verdict-badge')
        .evaluateAll(els => els.map(e => e.getAttribute('data-verdict'))),
      ['true_positive'],
    )
    await page.getByTestId('dev-finding-link').filter({ hasText: 'Overlay labelled' }).waitFor()
    const shots = process.env.KOVO_UI_SHOTS_DIR
    if (shots) {
      await page.screenshot({ path: join(shots, 'w3-session-1440x900.png') })
      await page.setViewportSize({ width: 1280, height: 720 })
      await page.screenshot({ path: join(shots, 'w3-session-1280x720.png') })
      await page.setViewportSize({ width: 1440, height: 900 })
    }

    const timeline = page.getByTestId('dev-timeline')
    await timeline.getByTestId('dev-timeline-event').first().waitFor()
    await timeline.getByLabel('Event kind').selectOption('worker.probe')
    await timeline.locator('[data-testid="dev-timeline-event"][data-kind="worker.probe"]').waitFor()
    assert.deepEqual(
      [
        ...new Set(
          await timeline
            .getByTestId('dev-timeline-event')
            .evaluateAll(els => els.map(e => e.getAttribute('data-kind'))),
        ),
      ],
      ['worker.probe'],
    )
    await page.getByTestId('dev-why').getByRole('button', { name: 'Run why' }).click()
    assert.match(
      await page.getByTestId('dev-why-report').innerText(),
      /0 read · 0 invalid · 0 matched/,
    )

    // tool call -> round -> exchange -> (exchange inspector) round -> session focused on the tool call
    await page.getByTestId('dev-tool-call').getByRole('button', { name: 'Rounds' }).click()
    await page.getByTestId('dev-exchange-link').filter({ hasText: EX_A }).click()
    await page.waitForURL(new RegExp(`view=exchanges&sel=exchange(%3A|:)${EX_A}`))
    const joins = page.getByTestId('dev-exchange-joins')
    await joins.getByTestId('dev-round-link').waitFor()
    await joins.getByLabel('Diff with exchange id').fill(EX_B)
    await joins.getByRole('button', { name: 'Diff' }).click()
    assert.match(await page.getByTestId('dev-exchange-diff').innerText(), /200 → 403 \(differs\)/)
    assert.equal(
      await page.locator('[data-testid="dev-row-badge"][data-target="reached"]').count(),
      1,
      'the reached exchange row',
    )
    await joins.getByTestId('dev-round-link').click()
    await page.waitForURL(new RegExp(`sel=session(%3A|:)${s.workerId}(%2F|/)call-1`))
    await page.locator('[data-testid="dev-tool-call"][data-tool-call-id="call-1"]').waitFor()

    // finding row verdict badge + finding inspector -> session link
    assert.equal(await openRun(page, `${base}?view=findings&sel=finding:${s.findingId}`), 200)
    await page
      .locator('[data-testid="dev-row-badge"] [data-verdict="true_positive"]')
      .first()
      .waitFor()
    await page.getByTestId('dev-finding-overlay').getByTestId('dev-session-link').click()
    await inspector.waitFor()
    assert.deepEqual(errors, [], 'no page errors on inspect serve')
    await page.close()

    // normal `kovo serve` over a copy of the same data: 404 probe, zero dev chrome
    const kovo = await spawnKovoServer({
      dataDir: plain,
      cwd: ROOT,
      env: { KOVO_ALLOW_LOCAL_LAB: '1', KOVO_OFFLINE: '', KOVO_PUBLIC_ORIGIN: '' },
    })
    t.after(() => kovo.stop())
    const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } })
    const normal = await ctx.newPage()
    const normalErrors: string[] = []
    normal.on('pageerror', e => normalErrors.push(e.message))
    await normal.goto(
      `${kovo.origin}/?bootstrap=${encodeURIComponent(await kovo.readBootstrapSecret())}`,
      { waitUntil: 'load' },
    )
    const caps = await normal.request.get(`${kovo.origin}/api/inspect/capabilities`)
    assert.equal(
      caps.status(),
      404,
      'normal kovo serve has no /api/inspect/* route (signed-in session)',
    )
    const coverage = await normal.request.get(
      `${kovo.origin}/api/inspect/runs/${s.runId}/overlay-coverage`,
    )
    assert.equal(coverage.status(), 404, 'normal kovo serve has no overlay-coverage route')
    for (const path of [
      `?view=findings&sel=finding:${s.findingId}`,
      '?view=exchanges',
      `?view=findings&sel=session:${s.workerId}`,
    ]) {
      const probe = await openRun(normal, `${kovo.origin}/runs/${s.runId}${path}`)
      assert.ok(
        probe >= 400 && probe < 500,
        `in-page capabilities probe is refused on kovo serve (${probe}) ${path}`,
      )
      await normal.locator('main').first().waitFor()
      await normal.waitForTimeout(300)
      const dev = await normal.locator('[data-testid^="dev-"], [data-testid^="inspect-"]').count()
      assert.equal(dev, 0, `zero dev chrome on kovo serve ${path}`)
    }
    await normal.getByText('Details unavailable').waitFor()
    assert.deepEqual(normalErrors, [], 'no page errors on kovo serve')
    await ctx.close()

    assert.deepEqual(sqliteTree(s.dataDir), before, 'SQLite SHA-256 unchanged, no -wal / -shm')
  },
)

/** Push `EX_A` / `EX_B` out of the newest-500 window, add a busier second worker, and record rejected snapshots. */
function seedBeyondWindow(s: Seeded): string {
  const store = new Store(s.dataDir)
  try {
    const db = store.client
    const run = store.run(s.runId)
    const busiest = store.makeWorker(run, 'investigation', run.candidates[0], 'busiest', 'test').id
    db.prepare('UPDATE assignments SET turns_used = 9 WHERE id = ?').run(busiest)
    const insertX =
      db.prepare(`INSERT INTO broker_exchanges (id, run_id, assignment_id, scope_revision, origin,
      final_origin, redirect_origins, method, path_and_query, persona_handle, status, media_type, req_headers, resp_headers,
      body_preview, body_artifact_id, body_sha256, duration_ms, created_at)
      VALUES (?, ?, ?, 0, ?, ?, '[]', 'GET', ?, 'alice', 200, 'application/json', '{}', '{}', '{}', NULL, 'cc', 1, ?)`)
    for (let i = 0; i < 620; i++)
      insertX.run(`noise-${i}`, s.runId, busiest, ORIGIN, ORIGIN, `/noise/${i}`, Date.now() + i)
    const insertKis =
      db.prepare(`INSERT INTO kernel_input_snapshots (id, run_id, attempt_index, oracle, op_id,
      outcome, snapshot_json, created_at) VALUES (?, ?, ?, 'tenancy_canary', ?, 'rejected', '{}', '2026-01-01')`)
    insertKis.run('kis-1', s.runId, 0, 'DELETE /api/notes/n9')
    insertKis.run('kis-2', s.runId, 1, 'DELETE /api/boards/b1')
    return busiest
  } finally {
    store.close()
  }
}

test(
  'run picker, Autopsy button and overlay targets navigate in one click over the full run DB',
  { timeout: 240_000 },
  async t => {
    const browser = await launchChromium()
    if (typeof browser === 'string') return t.skip(browser)
    t.after(() => browser.close())
    ensureFreshBuild()
    const s = seed(t)
    const busiest = seedBeyondWindow(s)
    writeFileSync(
      s.overlayPath,
      JSON.stringify({
        schemaVersion: 1,
        label: 'Deep overlay',
        expectedTargets: [
          { method: 'GET', pathAndQuery: '/api/notes/:id', origin: ORIGIN },
          { method: 'DELETE', pathAndQuery: '/api/notes/:id' },
          { method: 'PUT', pathAndQuery: '/api/never' },
        ],
      }),
    )
    const before = sqliteTree(s.dataDir)
    const origin = await startInspectCli(t, s)
    const page = await browser.newPage({ viewport: { width: 1280, height: 720 } })
    const errors: string[] = []
    page.on('pageerror', e => errors.push(e.message))
    const shots = process.env.KOVO_UI_SHOTS_DIR
    const shoot = async (name: string) => {
      if (!shots) return
      for (const [width, height] of [
        [1440, 900],
        [1280, 720],
      ] as const)
        for (const colorScheme of ['light', 'dark'] as const) {
          await page.emulateMedia({ colorScheme })
          await page.setViewportSize({ width, height })
          await page.screenshot({ path: join(shots, `${name}-${width}-${colorScheme}.png`) })
        }
      await page.emulateMedia({ colorScheme: 'light' })
    }
    const noOverflow = async (where: string) =>
      assert.equal(
        await page.evaluate(
          () => document.documentElement.scrollWidth <= document.documentElement.clientWidth,
        ),
        true,
        `no horizontal overflow: ${where}`,
      )
    const sessionUrl = new RegExp(`sel=session(%3A|:)${busiest}`)

    await page.goto(`${origin}/`, { waitUntil: 'load' })
    assert.match(await page.getByTestId('inspect-picker-overlay').innerText(), /Deep overlay/)
    assert.equal(await page.getByTestId('inspect-run').count(), 1)
    await noOverflow('run picker')
    await shoot('picker')
    await page.getByTestId('inspect-open-autopsy').click()
    const inspector = page.getByTestId('dev-session-inspector')
    await inspector.waitFor()
    assert.match(page.url(), sessionUrl)

    await openRun(page, `${origin}/runs/${s.runId}`)
    const autopsy = page.getByTestId('inspect-autopsy-btn')
    await autopsy.click()
    await inspector.waitFor()
    await page.waitForURL(sessionUrl)
    const box = await autopsy.boundingBox()
    assert.ok(box && box.x + box.width <= 1280 && box.y < 60, 'Autopsy sits in the top bar')
    const targets = page.getByTestId('dev-target')
    await targets.first().waitFor()
    assert.deepEqual(await targets.evaluateAll(els => els.map(e => e.getAttribute('data-state'))), [
      'reached',
      'missed',
      'missed',
    ])
    assert.match(
      await targets.nth(0).innerText(),
      /2 exchanges · 200, 403 · alice, mallory/,
      'exchanges older than the newest 500 are matched',
    )
    assert.equal(await targets.nth(2).getByRole('button').count(), 0, 'nothing recorded to open')
    await noOverflow('session inspector')
    await targets.first().scrollIntoViewIfNeeded()
    await shoot('targets')

    await targets.nth(1).getByRole('button').first().click()
    const why = page.getByTestId('dev-why')
    await why.getByTestId('dev-why-report').waitFor()
    assert.equal(await why.getByLabel('Why operation filter').inputValue(), 'DELETE /api/notes/n9')
    assert.match(await why.innerText(), /1 matched/, 'only the clicked operation, not both rejects')

    await targets.nth(0).getByRole('button').first().click()
    await page.waitForURL(new RegExp(`view=exchanges&sel=exchange(%3A|:)${EX_A}`))
    await page.getByTestId('dev-exchange-joins').getByTestId('dev-round-link').waitFor()
    await page.getByText('Response').first().waitFor()
    assert.equal(await page.getByText('load the full request').count(), 0, 'the exchange loads')
    await shoot('exchange')

    assert.deepEqual(errors, [], 'no page errors')
    assert.deepEqual(sqliteTree(s.dataDir), before, 'SQLite SHA-256 unchanged, no -wal / -shm')
  },
)

/** Open the workflow view and switch it from the default list to the graph; resolves once worker cards render. */
async function openGraph(page: Page, url: string): Promise<void> {
  await openRun(page, url)
  const graph = page.getByRole('radio', { name: 'Graph' })
  await graph.click()
  await page.locator('[data-wf-kind="worker"]').first().waitFor()
}

test(
  'workflow graph overlay: per-worker badges and target bar only under inspect serve --overlay',
  { timeout: 240_000 },
  async t => {
    const browser = await launchChromium()
    if (typeof browser === 'string') return t.skip(browser)
    t.after(() => browser.close())
    ensureFreshBuild()
    const s = seed(t)
    const other = seedBeyondWindow(s)
    const plain = join(s.dir, 'plain-graph')
    cpSync(s.dataDir, plain, { recursive: true })
    writeFileSync(
      s.overlayPath,
      JSON.stringify({
        schemaVersion: 1,
        label: 'Graph overlay',
        expectedTargets: [
          { method: 'GET', pathAndQuery: '/api/notes/:id', origin: ORIGIN, note: 'note reads' },
          { method: 'DELETE', pathAndQuery: '/api/notes/:id' },
        ],
        findingLabels: { [s.findingId]: { verdict: 'false_positive' } },
      }),
    )
    const before = sqliteTree(s.dataDir)
    const errors: string[] = []
    const overlayParts = '[data-testid="dev-node-overlay"], [data-testid="dev-graph-overlay-bar"]'
    const path = `/runs/${s.runId}?view=workflow`

    const page = await browser.newPage({ viewport: { width: 1280, height: 720 } })
    page.on('pageerror', e => errors.push(e.message))
    await openGraph(page, `${await startInspectCli(t, s)}${path}`)
    const bar = page.getByTestId('dev-graph-overlay-bar')
    await bar.waitFor()
    assert.match(await bar.innerText(), /1 reached · 1 missed/)
    const chips = bar.getByTestId('dev-graph-target')
    assert.deepEqual(await chips.evaluateAll(els => els.map(e => e.getAttribute('data-state'))), [
      'reached',
      'missed',
    ])
    const badgeOf = (id: string) => page.locator(`[data-n="${id}"]`).getByTestId('dev-node-overlay')
    const badge = badgeOf(s.workerId)
    assert.equal(await badge.getByTestId('dev-node-targets').innerText(), '1/2 targets')
    assert.match(
      (await badge.getAttribute('title')) ?? '',
      /\/api\/notes\/:id · 2 exchanges · note reads/,
    )
    assert.deepEqual(
      await badge
        .locator('[data-finding-label]')
        .evaluateAll(els =>
          els.map(e => `${e.getAttribute('data-finding-label')}:${e.textContent}`),
        ),
      ['falsePositive:FP 1'],
    )
    assert.equal(await badgeOf(other).getByTestId('dev-node-targets').innerText(), '0/2 targets')
    assert.equal(await badgeOf(other).locator('[data-finding-label]').count(), 0)

    const shots = process.env.KOVO_UI_SHOTS_DIR
    for (const [width, height] of [
      [1440, 900],
      [1280, 720],
    ] as const) {
      await page.setViewportSize({ width, height })
      const geometry = await page.evaluate(() => {
        const rect = (q: string) => document.querySelector(q)!.getBoundingClientRect()
        const root = document.documentElement
        return {
          overflow: root.scrollWidth - root.clientWidth,
          barBottom: rect('[data-testid="dev-graph-overlay-bar"]').bottom,
          phasesTop: rect('[data-wf-topbar]').top,
          covered: [...document.querySelectorAll('[data-wf-kind="worker"]')].some(card => {
            const b = card
              .querySelector('[data-testid="dev-node-overlay"]')!
              .getBoundingClientRect()
            const turns = card.querySelector('[data-wf-turns]')!.getBoundingClientRect()
            const next = card.nextElementSibling?.getBoundingClientRect()
            return b.top < turns.bottom - 2 || (!!next && next.top > b.top && b.bottom > next.top)
          }),
          clipped: [...document.querySelectorAll('[data-testid="dev-node-overlay"]')].some(
            e => e.scrollWidth > e.clientWidth || e.scrollHeight > e.clientHeight + 2,
          ),
        }
      })
      assert.ok(geometry.overflow <= 0, 'no horizontal overflow')
      assert.ok(geometry.barBottom <= geometry.phasesTop, 'the bar never covers the graph chrome')
      assert.equal(geometry.covered, false, 'badges cover neither card text nor the next card')
      assert.equal(geometry.clipped, false, 'badges are not clipped')
      if (shots)
        for (const colorScheme of ['light', 'dark'] as const) {
          await page.evaluate(theme => {
            document.documentElement.dataset.appearance = theme
            document.documentElement.dataset.theme = theme
          }, colorScheme)
          await page.waitForTimeout(400)
          await page.screenshot({ path: join(shots, `graph-${width}-${colorScheme}.png`) })
        }
    }

    await chips.first().click()
    await page.waitForURL(new RegExp(`sel=worker(%3A|:)${s.workerId}`))
    if (shots) {
      await page.waitForTimeout(600)
      await page.screenshot({ path: join(shots, 'graph-selected.png') })
    }
    await page.close()

    const bare = await browser.newPage({ viewport: { width: 1280, height: 720 } })
    bare.on('pageerror', e => errors.push(e.message))
    await openGraph(bare, `${await startInspectCli(t, s, [])}${path}`)
    await bare.getByTestId('inspect-dev-badge').waitFor()
    await bare.waitForTimeout(500)
    assert.equal(await bare.locator(overlayParts).count(), 0, 'inspect serve without --overlay')
    await bare.close()

    const kovo = await spawnKovoServer({
      dataDir: plain,
      cwd: ROOT,
      env: { KOVO_ALLOW_LOCAL_LAB: '1', KOVO_OFFLINE: '', KOVO_PUBLIC_ORIGIN: '' },
    })
    t.after(() => kovo.stop())
    const normal = await browser.newPage({ viewport: { width: 1280, height: 720 } })
    normal.on('pageerror', e => errors.push(e.message))
    await normal.goto(
      `${kovo.origin}/?bootstrap=${encodeURIComponent(await kovo.readBootstrapSecret())}`,
      { waitUntil: 'load' },
    )
    await openGraph(normal, `${kovo.origin}${path}`)
    await normal.waitForTimeout(500)
    assert.equal(
      await normal.locator('[data-testid^="dev-"], [data-testid^="inspect-"]').count(),
      0,
      'normal kovo serve',
    )

    assert.deepEqual(errors, [], 'no page errors')
    assert.deepEqual(sqliteTree(s.dataDir), before, 'SQLite SHA-256 unchanged, no -wal / -shm')
  },
)
