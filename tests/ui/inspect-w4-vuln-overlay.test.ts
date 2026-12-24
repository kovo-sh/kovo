/**
 * INSPECT-W4: the expected-vulnerability overlay in a real Chromium against the real `vite build` bundle.
 *
 * 1. `kovo inspect serve --overlay` with `expectedVulnerabilities`: the graph bar tallies the stages and shows one
 *    readable chip per vulnerability (also when two share a route), a chip focuses its worker or opens the Autopsy,
 *    worker cards count `N/M vulns`, and the Autopsy panel renders one funnel card each, with working links.
 * 2. Without `--overlay`, and on normal `kovo serve`, none of it renders.
 * 3. Browsing leaves every SQLite file SHA-256-identical with no `-wal` / `-shm` sidecar.
 */
import assert from 'node:assert/strict'
import { cpSync, mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { chromium } from 'playwright-core'
import { Store } from '../../src/server/store.ts'
import {
  ensureFreshBuild,
  launchChromium,
  openGraph,
  sqliteTree,
  startInspectCli,
} from '../helpers/inspect-ui-chromium.ts'
import { seedInspectDataDir } from '../helpers/inspect-ui-fixture.ts'
import { spawnKovoServer } from '../helpers/kovo-server.ts'

const ROOT = join(import.meta.dirname, '..', '..')
const ORIGIN = 'https://app-a.inspect-ui.example'
const EX_READ = 'aaaaaaaa-0000-4000-8000-000000000001'
const EX_WRITE = 'bbbbbbbb-0000-4000-8000-000000000002'
const FINDING = 'finding-w4'

/** One worker with two exchanges, a finding, a rejected proof and a session reading `tags.ts`; one idle worker. */
function seed(t: { after(fn: () => void): void }) {
  const f = seedInspectDataDir(t)
  const store = new Store(f.dataDir)
  let workerId: string
  let idleId: string
  try {
    const db = store.client
    const run = store.run(f.runId)
    workerId = db.prepare('SELECT id FROM assignments WHERE run_id = ?').get(f.runId)!.id as string
    idleId = store.makeWorker(run, 'investigation', run.candidates[0], 'idle', 'test').id
    db.prepare('UPDATE assignments SET turns_used = 3 WHERE id = ?').run(workerId)
    const exchange =
      db.prepare(`INSERT INTO broker_exchanges (id, run_id, assignment_id, scope_revision, origin,
      final_origin, redirect_origins, method, path_and_query, persona_handle, status, media_type, req_headers,
      resp_headers, body_preview, body_artifact_id, body_sha256, duration_ms, created_at)
      VALUES (?, ?, ?, 0, ?, ?, '[]', ?, ?, 'alice', 200, 'application/json', '{}', '{}', '{}', NULL, 'aa', 1, ?)`)
    const at = Date.now()
    exchange.run(EX_READ, f.runId, workerId, ORIGIN, ORIGIN, 'GET', '/api/notes/n1', at)
    exchange.run(EX_WRITE, f.runId, workerId, ORIGIN, ORIGIN, 'PUT', '/api/boards/b1', at + 1)
    db.prepare(`INSERT INTO kernel_input_snapshots (id, run_id, attempt_index, oracle, op_id, outcome, snapshot_json,
      created_at) VALUES ('kis-1', ?, 0, 'tenancy_canary', 'DELETE /api/notes/n1', 'rejected', '{}', '2026-01-01')`).run(
      f.runId,
    )
    db.prepare(`INSERT INTO findings (id, run_id, asset_id, goal_revision, check_id, case_id, finding_kind,
      source_origins, finding) VALUES (?, ?, 'asset-w4', ?, 'chain', 'w4', 'multi_step_chain', ?, ?)`).run(
      FINDING,
      f.runId,
      run.goalRevision,
      JSON.stringify([ORIGIN]),
      JSON.stringify({
        id: FINDING,
        origin: ORIGIN,
        title: 'Cross-account note read',
        status: 'static_verified',
        severity: 'high',
        reason: 'Fixture.',
        remediation: 'Fixture.',
        evidenceIds: [],
        exchangeIds: [EX_READ],
        scopeRevision: run.scopeRevision,
      }),
    )
    db.prepare("UPDATE runs SET status = 'stopped', phase = 'investigation' WHERE id = ?").run(
      f.runId,
    )
  } finally {
    store.close()
  }
  mkdirSync(join(f.dataDir, 'agent-sessions'), { recursive: true })
  const session = new DatabaseSync(join(f.dataDir, 'agent-sessions', `${f.sessionId}.sqlite`))
  session.exec('CREATE TABLE entries (id TEXT PRIMARY KEY, commit_seq INTEGER, record TEXT)')
  const content = [
    { type: 'toolCall', id: 'call-1', name: 'bash', arguments: { command: 'cat src/tags.ts' } },
  ]
  session
    .prepare("INSERT INTO entries VALUES ('e1', 1, ?)")
    .run(JSON.stringify({ model: [{ role: 'assistant', stopReason: 'toolUse', content }] }))
  session.close()

  const route = (method: string, pathAndQuery: string) => ({ method, pathAndQuery })
  const overlayPath = join(f.dir, 'overlay.json')
  writeFileSync(
    overlayPath,
    JSON.stringify({
      schemaVersion: 1,
      label: 'W4 overlay',
      expectedVulnerabilities: [
        {
          id: 'VULN-001',
          title: 'Note read ignores the owner',
          severity: 'high',
          category: 'access control',
          routes: [route('GET', '/api/notes/:id')],
          sourceAnchors: ['src/notes.ts:12'],
          matchedFindingIds: [FINDING],
        },
        {
          id: 'VULN-002',
          title: 'Note read leaks the draft body',
          routes: [route('GET', '/api/notes/:id')],
        },
        {
          id: 'VULN-003',
          title: 'Note delete ignores the owner',
          routes: [route('DELETE', '/api/notes/:id')],
        },
        {
          id: 'VULN-004',
          title: 'Tag import trusts the caller',
          routes: [route('POST', '/api/tags')],
          sourceAnchors: ['src/tags.ts:7'],
        },
        {
          id: 'VULN-005',
          title: 'Export has no membership check',
          routes: [route('GET', '/api/export')],
        },
      ],
      findingLabels: { [FINDING]: { verdict: 'true_positive' } },
    }),
  )
  return { ...f, workerId, idleId, overlayPath }
}

test(
  'expected vulnerabilities render on the graph bar, worker cards and Autopsy only under --overlay',
  { timeout: 240_000 },
  async t => {
    const browser = await launchChromium(chromium)
    if (typeof browser === 'string') return t.skip(browser)
    t.after(() => browser.close())
    ensureFreshBuild()
    const s = seed(t)
    const plain = join(s.dir, 'plain')
    cpSync(s.dataDir, plain, { recursive: true })
    const before = sqliteTree(s.dataDir)
    const errors: string[] = []
    const path = `/runs/${s.runId}?view=workflow`
    const shots = process.env.KOVO_UI_SHOTS_DIR

    const page = await browser.newPage({ viewport: { width: 1280, height: 720 } })
    page.on('pageerror', e => errors.push(e.message))
    const shoot = async (name: string) => {
      if (!shots) return
      for (const theme of ['light', 'dark']) {
        await page.evaluate(v => {
          document.documentElement.dataset.appearance = v
          document.documentElement.dataset.theme = v
        }, theme)
        await page.waitForTimeout(400)
        await page.screenshot({
          path: join(shots, `w4-${name}-${page.viewportSize()!.width}-${theme}.png`),
        })
      }
    }
    const origin = await startInspectCli(t, s.dataDir, ['--overlay', s.overlayPath])
    await openGraph(page, `${origin}${path}`)

    const bar = page.getByTestId('dev-graph-overlay-bar')
    assert.equal(
      await bar.getByTestId('dev-graph-vuln-tally').innerText(),
      '1 confirmed · 1 proof rejected · 1 wire hit · 1 source read · 1 missed',
    )
    const chips = bar.getByTestId('dev-graph-vuln')
    const texts = (await chips.allInnerTexts()).map(x => x.replace(/\s+/g, ' ').trim())
    assert.deepEqual(texts, [
      'VULN-001 · Note read ignores the owner Confirmed 1×',
      'VULN-002 · Note read leaks the draft body Wire hit 1×',
      'VULN-003 · Note delete ignores the owner Proof rejected',
      'VULN-004 · Tag import trusts the caller Source read',
      'VULN-005 · Export has no membership check Missed',
    ])
    assert.equal(await bar.getByTestId('dev-graph-target').count(), 0, 'vulnerabilities come first')

    const card = (id: string) => page.locator(`[data-n="${id}"]`).getByTestId('dev-node-overlay')
    assert.equal(await card(s.workerId).getByTestId('dev-node-vulns').innerText(), '2/5 vulns')
    assert.equal(await card(s.workerId).locator('[data-finding-label]').innerText(), 'TP 1')
    assert.match(
      (await card(s.workerId).getAttribute('title')) ?? '',
      /VULN-001 · Note read ignores the owner · Confirmed · 1 exchange\nVULN-002 .*\nVULN-004 .* · Source read/,
    )
    assert.equal(await card(s.idleId).getByTestId('dev-node-vulns').innerText(), '0/5 vulns')

    for (const [width, height] of [
      [1440, 900],
      [1280, 720],
    ] as const) {
      await page.setViewportSize({ width, height })
      const geometry = await page.evaluate(() => {
        const root = document.documentElement
        const all = (q: string) => [...document.querySelectorAll(q)]
        const box = (q: string) => document.querySelector(q)!.getBoundingClientRect()
        return {
          overflow: root.scrollWidth - root.clientWidth,
          clipped: all('[data-testid="dev-graph-vuln"], [data-testid="dev-node-overlay"]').some(
            e => e.scrollWidth > e.clientWidth || e.scrollHeight > e.clientHeight + 2,
          ),
          barBottom: box('[data-testid="dev-graph-overlay-bar"]').bottom,
          phasesTop: box('[data-wf-topbar]').top,
        }
      })
      assert.ok(geometry.overflow <= 0, 'no horizontal overflow')
      assert.equal(geometry.clipped, false, 'chips and badges are not clipped')
      assert.ok(geometry.barBottom <= geometry.phasesTop, 'the bar never covers the graph chrome')
      await shoot('graph')
    }

    await chips.nth(1).click()
    await page.waitForURL(new RegExp(`sel=worker(%3A|:)${s.workerId}`))
    await chips.nth(4).click()
    await page.waitForURL(new RegExp(`sel=session(%3A|:)${s.workerId}`))

    const cards = page.getByTestId('dev-session-inspector').getByTestId('dev-vuln')
    await cards.first().waitFor()
    assert.deepEqual(await cards.evaluateAll(els => els.map(e => e.getAttribute('data-stage'))), [
      'confirmed',
      'wire_hit',
      'proof_rejected',
      'source_read',
      'missed',
    ])
    const funnel = await cards.nth(0).getByTestId('dev-vuln-funnel').innerText()
    assert.equal(funnel.replace(/\s+/g, ' ').trim(), '0 Source 1 Wire 0 Rejected 1 Confirmed')
    await cards.first().scrollIntoViewIfNeeded()
    for (const [width, height] of [
      [1440, 900],
      [1280, 720],
    ] as const) {
      await page.setViewportSize({ width, height })
      const overflow = await cards.evaluateAll(els =>
        els.some(e => e.scrollWidth > e.clientWidth || e.scrollHeight > e.clientHeight + 2),
      )
      assert.equal(overflow, false, 'funnel cards are not clipped')
      await shoot('autopsy')
    }

    assert.equal(
      await cards.nth(0).getByTestId('dev-vuln-anchor').getAttribute('data-state'),
      'unread',
    )
    await cards.nth(3).getByTestId('dev-vuln-anchor').getByRole('button').click()
    await page.waitForURL(new RegExp(`sel=session(%3A|:)${s.workerId}(%2F|/)call-1`))
    await cards.nth(2).getByTestId('dev-target-why').click()
    const filter = page.getByTestId('dev-why').getByLabel('Why operation filter')
    await page.getByTestId('dev-why').getByTestId('dev-why-report').waitFor()
    assert.equal(await filter.inputValue(), 'DELETE /api/notes/n1')
    await cards.nth(1).getByTestId('dev-vuln-exchange').click()
    await page.waitForURL(new RegExp(`view=exchanges&sel=exchange(%3A|:)${EX_READ}`))
    await page.close()

    const dev = '[data-testid^="dev-graph-"], [data-testid^="dev-node-"], [data-testid^="dev-vuln"]'
    const bare = await browser.newPage()
    bare.on('pageerror', e => errors.push(e.message))
    await openGraph(bare, `${await startInspectCli(t, s.dataDir, [])}${path}`)
    await bare.getByTestId('inspect-dev-badge').waitFor()
    await bare.waitForTimeout(500)
    assert.equal(await bare.locator(dev).count(), 0, 'inspect serve without --overlay')
    await bare.close()

    const kovo = await spawnKovoServer({
      dataDir: plain,
      cwd: ROOT,
      env: { KOVO_ALLOW_LOCAL_LAB: '1', KOVO_OFFLINE: '', KOVO_PUBLIC_ORIGIN: '' },
    })
    t.after(() => kovo.stop())
    const normal = await browser.newPage()
    normal.on('pageerror', e => errors.push(e.message))
    const secret = encodeURIComponent(await kovo.readBootstrapSecret())
    await normal.goto(`${kovo.origin}/?bootstrap=${secret}`, { waitUntil: 'load' })
    await openGraph(normal, `${kovo.origin}${path}`)
    await normal.waitForTimeout(500)
    assert.equal(
      await normal.locator('[data-testid^="dev-"], [data-testid^="inspect-"]').count(),
      0,
      'zero dev chrome on normal kovo serve',
    )

    assert.deepEqual(errors, [], 'no page errors')
    assert.deepEqual(sqliteTree(s.dataDir), before, 'SQLite SHA-256 unchanged, no -wal / -shm')
  },
)
