// Reviewed tiers vs internal leads: UI truthfulness (Playwright). Seeded isolated server, one stopped run with
// 2 runtime-confirmed findings, 1 Tier 2 Live Verified + 2 Tier 3 Source-Evidenced rows, and 4 unreviewed internal leads
// (3 finding-backed drafts + 1 stored lead), checked at 1280×720 and 1440×900 in light and dark:
//   - Overview chart, "Most serious findings", rail Findings badge and Findings → Confirmed show 2; the rail pill, the
//     Overview link and the Reviewed leads tab show the 3 reviewed rows (never the 4 internal ones);
//   - the Reviewed leads tab renders "Tier 2 — Live Verified" and "Tier 3 — Source-Evidenced" cards (case, steelman, missing
//     runtime proof, pinned spans, optional wire-witness badge) with zero severity / "Confirmed" glyphs;
//   - internal leads sit in a collapsed debug drawer whose stored rows are requested only once it opens;
//   - the Report shows the reviewed tiers read-only and none of the internal leads;
//   - geometry: no horizontal overflow, first banner above the fold at 1280×720, no clipped or overlapping controls;
//   - typed notes survive a real data refresh (dismissing another lead through the server).
// Screenshots: `KOVO_UI_SHOTS_DIR=<dir>` (default git-ignored `.kovo-scratch/c19-ui`) → `c19-ui-*.png`.
import assert from 'node:assert/strict'
import { existsSync, mkdirSync } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, before, describe, it } from 'node:test'
import type { Browser, BrowserContext, Page } from '@playwright/test'
import { spawnKovoServer } from '../helpers/kovo-server.ts'
import type { KovoServerProcess } from '../helpers/kovo-server.ts'
import { seedEnabledModelProfile } from '../helpers/seed-model-profile.ts'
import { settle } from '../helpers/ui-settle.ts'
import { chooseLocalLab, mountOpenProjectSource } from '../helpers/ui-lab-project.ts'

const REPO_ROOT = resolve(import.meta.dirname, '../..')
const T = 20_000 * (process.env.CI ? 2 : 1)
const IT = { timeout: 4 * T }
const SHOTS_DIR = process.env.KOVO_UI_SHOTS_DIR ?? join(REPO_ROOT, '.kovo-scratch', 'c19-ui')
const ORIGIN = 'https://app.leads-ux.localhost'
const ENV = { KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1', KOVO_OFFLINE: '' }
const exId = (i: number) => `c19c19c1-0000-4000-8000-00000000000${i}`

/** [id, title, severity, status]; per-lead structured extras live in `EXTRA`. */
const SEEDS: [string, string, string, string][] = [
  ['f-c1', 'Cross-tenant invoice read on GET /api/invoices/:id', 'high', 'confirmed'],
  ['f-c2', 'Order export omits the tenant guard', 'medium', 'confirmed'],
  ['l-nr', 'Possible role bypass on the admin settings route', 'critical', 'needs_review'],
  ['l-pe', 'Coupon redemption may skip the per-user limit', 'high', 'pending'],
  ['l-in', 'Report download may leak another tenant’s file', 'high', 'inconclusive'],
]
const NR_CODES = { rejectCode: 'missing_role_restriction_premise', missingFact: 'victim_anchor' }
const EXTRA: Record<string, object> = {
  'l-nr': { ...NR_CODES, witnessKind: 'http_exchange', exchangeIds: [exId(1), exId(2)] },
  'l-in': { exchangeIds: [exId(3)] },
}
const BASE = { cwe: 'CWE-639', category: 'broken-access-control', reason: 'Responses differ.' }
const BASE2 = {
  remediation: 'Scope by tenant.',
  evidenceIds: [],
  exchangeIds: [],
  scopeRevision: 1,
}
const CONFIRMED_IDS = ['f-c1', 'f-c2']
const STORED_LEAD = 'vl-internal'
const T3_BOARD = 't3-board'
const T3_WIRE = 't3-wire'
const INTERNAL_TITLE = SEEDS[2]![1]
const LEAD_IDS = ['l-nr', 'l-pe', 'l-in']
/** Severity glyph fills/strokes and the confirmed status glyph: none may render in a lead card. */
const SEV_OR_CONFIRMED_GLYPH = ['crit', 'high', 'med']
  .map(c => `svg [fill="var(--${c})"], svg [stroke="var(--${c})"]`)
  .concat('[data-status-glyph="confirmed"]', '[data-slot="sev-override"]')
  .join(', ')
const FORBIDDEN =
  /Verify Fix|Generate patch proposal|Generate verified patch|Confirmed by replay|undefined|\bnull\b/
const OPEN_CARDS = '[data-slot="lead-disclosure-card"][data-lead-state="open"]'
const ACTIONS = '[data-slot="lead-reverify"], [data-slot="lead-dismiss"]'
const DRAWER = '[data-slot="internal-leads-drawer"]'
const T3_OPEN = '[data-slot="source-evidenced-card"][data-lead-state="open"]'

type Combo = { width: number; height: number; theme: 'light' | 'dark' }
const COMBOS: Combo[] = [
  { width: 1280, height: 720, theme: 'light' },
  { width: 1280, height: 720, theme: 'dark' },
  { width: 1440, height: 900, theme: 'light' },
  { width: 1440, height: 900, theme: 'dark' },
]
const tag = (c: Combo) => `${c.width}x${c.height}-${c.theme}`

async function chromium() {
  try {
    const pw = await import('@playwright/test')
    const fallback = ['/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/google-chrome']
    const exe = [pw.chromium.executablePath(), ...fallback].find(p => p && existsSync(p))
    return exe ? { pw, exe } : null
  } catch {
    return null
  }
}

function seedRun(dataDir: string, runId: string): void {
  const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
  try {
    db.exec('PRAGMA busy_timeout = 5000;')
    const q = 'SELECT goal_revision g FROM runs WHERE id = ?'
    const { g } = db.prepare(q).get(runId) as { g: number }
    const cand = `[{"id":"cand-1","origin":"${ORIGIN}","source":"Project seed","thirdParty":false}]`
    db.prepare(`UPDATE runs SET phase = 'investigation', status = 'stopped', scope_revision = 1,
      candidates = ?, approved = '["cand-1"]' WHERE id = ?`).run(cand, runId)
    const ins = db.prepare(`INSERT INTO findings (id, run_id, asset_id, goal_revision, check_id,
      case_id, finding_kind, replay_spec_id, provenance, verification_class, source_origins, status,
      severity, cwe, origin, triage_status, finding) VALUES (?, ?, 'cand-1', ?, 'tenant-isolation',
      ?, 'baseline_check', NULL, 'agent_only', ?, ?, ?, ?, 'CWE-639', ?, 'open', ?)`)
    for (const [id, title, severity, status] of SEEDS) {
      const core = { id, origin: ORIGIN, title, severity, status, findingKind: 'baseline_check' }
      const finding = JSON.stringify({ ...core, ...BASE, ...BASE2, ...EXTRA[id] })
      const cls = status === 'confirmed' ? 'runtime_confirmed' : 'open_proof_gap'
      ins.run(id, runId, g, `c19-${id}`, cls, `["${ORIGIN}"]`, status, severity, ORIGIN, finding)
    }
    seedLeadRows(db, runId)
    // The report snapshot carries the same rows, so its lead section is checked against real drafts.
    const findings = SEEDS.map(([id, title, severity, status]) => ({
      ...{ id, origin: ORIGIN, title, severity, status, findingKind: 'baseline_check' },
      ...BASE,
      ...BASE2,
      ...EXTRA[id],
    }))
    const scope = JSON.parse(cand) as unknown
    const facts = { goal: 'Check leads', capabilityTier: 2, scope, scopeRevision: 1 }
    const body = { ...facts, goalRevision: g, coverage: [], findings, gaps: [] }
    db.prepare(
      'INSERT INTO reports (id, run_id, version, partial, body, created_at) VALUES (?, ?, 1, 0, ?, 1)',
    ).run('rep-leads', runId, JSON.stringify(body))
  } finally {
    db.close()
  }
}

/**
 * Rows as the run-close passes persist them: one judged lead, two Tier 3 rows, one internal lead. A reviewed row stands
 * only while its backing lead is stored, so both promoted leads are seeded too (never listed as internal).
 */
function seedLeadRows(db: DatabaseSync, runId: string): void {
  const insert = (table: string, row: Record<string, string | number>) => {
    const cols = Object.keys(row)
    const marks = cols.map(() => '?').join(', ')
    db.prepare(`INSERT INTO ${table} (${cols.join(', ')}) VALUES (${marks})`).run(
      ...Object.values(row),
    )
  }
  const op = (method: string, path: string) => ({
    run_id: runId,
    origin: ORIGIN,
    method,
    path_template: path,
    operation_key: `${method} ${path}`,
    created_at: 1,
  })
  const spans = (path: string) =>
    JSON.stringify([
      {
        spanId: `span:${path}`,
        path,
        startLine: 42,
        endLine: 68,
        commitSha: 'c'.repeat(40),
        fileSha256: 'f'.repeat(64),
        spanSha256: 'e'.repeat(64),
      },
    ])
  const lead = { vuln_class: 'explore', oracle: 'explore_unproved', updated_at: 1 }
  insert('verification_leads', { id: STORED_LEAD, ...op('GET', '/api/usage'), ...lead })
  insert('verification_leads', { id: 'vl-judged', ...op('GET', '/api/notes/{id}'), ...lead })
  const promoted = op('DELETE', '/api/admin/workspaces/{id}')
  insert('verification_leads', { id: 'vl-promoted', ...promoted, ...lead })
  insert('policy_corroborated_assessments', {
    id: 'pca-1',
    lead_id: 'vl-judged',
    ...op('GET', '/api/notes/{id}'),
    label: 'EXPLICIT_RESTRICTION_VIOLATED',
    steelman_defense: 'Notes might be shared by design.',
    cited_spans_json: spans('src/notes.ts'),
    packet_sha256: 'a'.repeat(64),
  })
  const t3 = {
    vuln_class: 'authz',
    label: 'SOURCE_EVIDENCED_DEFECT',
    vulnerability_case: 'The handler updates the account named in the request body with no guard.',
    steelman_defense: 'A gateway could verify the signature upstream.',
    guard_check_trace: 'No middleware is mounted on this route.',
    missing_runtime_proof_reason: 'The provider secret is not configured in this environment.',
    intake_commit_sha: 'c'.repeat(40),
    packet_sha256: 'b'.repeat(64),
    reviewer_model: 'test-model',
    updated_at: 1,
  }
  insert('source_evidenced_findings', {
    id: T3_BOARD,
    intake_source: 'board_lead',
    source_lead_ref: 'board-1',
    ...op('POST', '/api/webhooks/billing'),
    cited_spans_json: spans('src/routes/webhooks.ts'),
    ...t3,
  })
  insert('source_evidenced_findings', {
    id: T3_WIRE,
    intake_source: 'kernel_reject_unreviewed',
    source_lead_ref: 'vl-promoted',
    kis_snapshot_id: 'kis-1',
    admit_class: 'safety_blocked_destructive',
    reject_code: 'missing_victim_anchor',
    ...promoted,
    cited_spans_json: spans('src/routes/admin/workspaces/very/deeply/nested/handlers/delete.ts'),
    ...t3,
  })
}

/** Geometry offenders: horizontal overflow, clipped buttons, overlapping lead actions (empty = clean). */
function geometryOffenders(page: Page): Promise<string[]> {
  return page.evaluate(actions => {
    const out: string[] = []
    const vis = (el: Element) => el.getBoundingClientRect().width > 1
    const doc = document.documentElement
    if (doc.scrollWidth > doc.clientWidth + 1) out.push(`document ${doc.scrollWidth}`)
    const boxes = 'main, [data-slot="leads-view"], [data-slot$="-card"]'
    for (const el of document.querySelectorAll(boxes)) {
      const wide = el.scrollWidth > el.clientWidth + 1
      if (vis(el) && wide && getComputedStyle(el).overflowX !== 'auto')
        out.push(`overflow ${el.tagName}`)
    }
    for (const b of document.querySelectorAll<HTMLElement>('main button')) {
      const label = (b.textContent ?? '').trim().slice(0, 40)
      if (vis(b) && b.scrollHeight > b.clientHeight + 2) out.push(`clipped-y "${label}"`)
      const clipX = getComputedStyle(b).overflowX !== 'visible'
      if (vis(b) && clipX && b.scrollWidth > b.clientWidth + 2) out.push(`clipped-x "${label}"`)
    }
    for (const card of document.querySelectorAll('[data-slot="lead-disclosure-card"]')) {
      const [a, c] = [...card.querySelectorAll(actions)].map(b => b.getBoundingClientRect())
      if (!a || !c) continue
      const xOverlap = a.left < c.right - 1 && c.left < a.right - 1
      if (xOverlap && a.top < c.bottom - 1 && c.top < a.bottom - 1) out.push('overlapping actions')
    }
    return out
  }, ACTIONS)
}

async function shot(page: Page, name: string): Promise<void> {
  mkdirSync(SHOTS_DIR, { recursive: true })
  await page.screenshot({ path: join(SHOTS_DIR, `c19-ui-${name}.png`) })
}

const attrs = (page: Page, sel: string, attr: string) =>
  page.locator(sel).evaluateAll((els, a) => els.map(e => e.getAttribute(a)).sort(), attr)
const railFindings = async (page: Page) =>
  (await page.locator('#run-rail button', { hasText: 'Findings' }).first().textContent()) ?? ''
const leadSlot = (page: Page, id: string, slot: string) =>
  page.locator(`[data-lead-id="finding:${id}"] [data-slot="${slot}"]`)

describe('confirmed vs reviewed tiers vs internal leads — no inflation, cards, debug drawer', () => {
  let skip: string | null = null
  let server: KovoServerProcess | undefined
  let dataDir = ''
  let browser: Browser | undefined
  let storageState: Awaited<ReturnType<BrowserContext['storageState']>> | undefined
  let runId = ''
  const pageErrors: string[] = []

  before(
    async () => {
      const env = await chromium()
      if (!env) return void (skip = 'Playwright or Chromium unavailable')
      if (!existsSync(join(REPO_ROOT, 'build/server/server.js')))
        return void (skip = 'npm run build')
      dataDir = await mkdtemp(join(tmpdir(), 'kovo-c19-'))
      await seedEnabledModelProfile(dataDir)
      const serverEnv = { ...ENV, KOVO_PUBLIC_ORIGIN: '' }
      server = await spawnKovoServer({ dataDir, cwd: REPO_ROOT, env: serverEnv })
      const secret = await server.readBootstrapSecret()
      const launch = { headless: true, executablePath: env.exe, args: ['--no-sandbox'] }
      browser = await env.pw.chromium.launch(launch)
      const ctx = await browser.newContext({ viewport: { width: 1280, height: 720 } })
      const page = await ctx.newPage()
      page.setDefaultTimeout(T)
      const url = `${server.origin}/?bootstrap=${encodeURIComponent(secret)}`
      await page.goto(url, { waitUntil: 'load' })
      await page.getByRole('heading', { name: 'Projects', level: 1 }).waitFor({ state: 'visible' })
      await page.getByLabel('Project name').fill('Leads UX')
      await page.getByLabel('Sites').fill(ORIGIN)
      await chooseLocalLab(page)
      await page.getByRole('button', { name: 'Create project', exact: true }).click()
      await page.waitForURL(/\/projects\/[a-f0-9-]+/)
      mountOpenProjectSource(dataDir, page)
      await page.getByRole('button', { name: 'New run', exact: true }).click()
      const start = page.getByRole('dialog').getByRole('button', { name: 'Start run', exact: true })
      await start.click()
      await page.waitForURL(/\/runs\/[a-f0-9-]+/)
      runId = /\/runs\/([a-f0-9-]+)/.exec(page.url())?.[1] ?? ''
      assert.ok(runId)
      await page.waitForTimeout(500)
      seedRun(dataDir, runId)
      storageState = await ctx.storageState()
      await ctx.close()
    },
    { timeout: 6 * T },
  )

  after(async () => {
    await browser?.close().catch(() => undefined)
    await server?.stop().catch(() => undefined)
    if (dataDir) await rm(dataDir, { recursive: true, force: true }).catch(() => undefined)
  })

  async function open(combo: Combo, view: 'overview' | 'findings' | 'report') {
    const viewport = { width: combo.width, height: combo.height }
    const ctx = await browser!.newContext({ viewport, colorScheme: combo.theme, storageState })
    await ctx.addInitScript({ content: 'globalThis.__name = globalThis.__name || (f => f)' })
    await ctx.addInitScript(
      `try { localStorage.setItem('kovo-appearance', '${combo.theme}') } catch {}`,
    )
    const page = await ctx.newPage()
    page.setDefaultTimeout(T)
    page.on('pageerror', err => pageErrors.push(`${view}: ${String(err)}`))
    await page.goto(`${server!.origin}/runs/${runId}?view=${view}`, { waitUntil: 'load' })
    const ready = {
      overview: '[data-ov-confirmed-chart]',
      findings: '[data-findings-tab]',
      report: '[data-slot="report-leads"]',
    }[view]
    await page.locator(ready).first().waitFor({ state: 'visible' })
    await settle(page)
    return { page, ctx }
  }

  async function openLeadsTab(page: Page) {
    await page.getByRole('tab', { name: /Reviewed leads/ }).click()
    await page.locator(T3_OPEN).first().waitFor({ state: 'visible' })
    await settle(page)
  }

  async function openDrawer(page: Page) {
    await page
      .locator(DRAWER)
      .getByRole('button', { name: /Internal Investigation Leads/ })
      .click()
    await page.locator(`[data-lead-id="lead:${STORED_LEAD}"]`).waitFor({ state: 'visible' })
    await settle(page)
  }

  const ready = (t: { skip: (m?: string) => void }) =>
    skip || !runId ? (t.skip(skip ?? 'not seeded'), false) : true

  // Read-only: each combo opens its own browser contexts and never mutates the server, so the four size/theme
  // cases run concurrently. The dismiss test (a real POST) runs after this group; page errors stay last.
  describe('size × theme layout', { concurrency: true }, () => {
    for (const combo of COMBOS) {
      it(
        `counts 2 confirmed, 3 reviewed leads apart, internal leads collapsed (${tag(combo)})`,
        IT,
        async t => {
          if (!ready(t)) return
          const ov = await open(combo, 'overview')
          try {
            const chart = ov.page.locator('[data-ov-confirmed-chart]')
            assert.equal(await chart.getAttribute('data-confirmed-total'), '2')
            const bars = (await chart.locator('span.text-right').allTextContents()).map(Number)
            assert.equal(
              bars.reduce((a, b) => a + b, 0),
              2,
              `confirmed bars: ${bars.join(',')}`,
            )
            assert.equal(
              await ov.page.locator('[data-ov-leads]').getAttribute('data-ov-leads'),
              '3',
            )
            const top = await attrs(ov.page, '[data-ov-finding]', 'data-ov-finding')
            assert.deepEqual(top, CONFIRMED_IDS, 'Most serious findings never lists a lead')
            assert.match(await railFindings(ov.page), /Findings\s*2\s*3/, 'badge 2 + leads pill 3')
            const text = await ov.page.locator('main').innerText()
            assert.doesNotMatch(text, /\b5 findings\b|undefined|\bnull\b/)
            assert.deepEqual(await geometryOffenders(ov.page), [])
            await shot(ov.page, `overview-${tag(combo)}`)
          } finally {
            await ov.ctx.close()
          }

          const { page, ctx } = await open(combo, 'findings')
          try {
            const tab = await page.locator('[data-findings-tab]').getAttribute('data-findings-tab')
            assert.equal(tab, 'confirmed', 'Findings defaults to Confirmed')
            const rows = await attrs(page, '[data-findings-tab] [data-id]', 'data-id')
            assert.deepEqual(rows, CONFIRMED_IDS, 'Confirmed never lists a lead')
            // Every leads RPC response body, so the opt-in is judged by what the server actually sent.
            const bodies: Promise<string>[] = []
            page.on('response', r => {
              if (r.url().includes('_serverFn')) bodies.push(r.text().catch(() => ''))
            })
            const leadsReads = async () =>
              (await Promise.all(bodies)).filter(x => x.includes('sourceEvidencedFindings'))
            await openLeadsTab(page)
            const judged = page.getByRole('region', { name: 'Tier 2 — Live Verified' })
            const evidenced = page.getByRole('region', { name: 'Tier 3 — Source-Evidenced' })
            assert.equal(await judged.locator('[data-slot="judged-assessment-card"]').count(), 1)
            assert.equal(await evidenced.locator(T3_OPEN).count(), 2)
            const box = await page.locator('[data-slot$="banner"]').first().boundingBox()
            assert.ok(box && box.y + box.height <= combo.height, 'first tier banner above the fold')
            const wire = page.locator(`[data-source-finding-id="${T3_WIRE}"]`)
            const wireText = await wire.innerText()
            for (const text of [
              /advisory, not wire-proven/,
              /updates the account named in the request body/,
              /could verify the signature upstream/,
              /provider secret is not configured/,
              /handlers\/delete\.ts:42-68/,
            ])
              assert.match(wireText, text)
            const badge = '[data-slot="wire-witness-badge"]'
            assert.match(await wire.locator(badge).innerText(), /missing_victim_anchor/)
            const board = page.locator(`[data-source-finding-id="${T3_BOARD}"]`)
            assert.equal(await board.locator(badge).count(), 0, 'no witness, no badge')
            const view = page.locator('[data-slot="leads-view"]')
            assert.doesNotMatch(await view.innerText(), FORBIDDEN)
            assert.equal(
              await view.locator(SEV_OR_CONFIRMED_GLYPH).count(),
              0,
              'no severity glyphs',
            )
            assert.deepEqual(await geometryOffenders(page), [])
            await shot(page, `leads-${tag(combo)}`)

            // Collapsed by default: no internal card renders and no internal row was requested.
            assert.equal(
              await page.locator(OPEN_CARDS).count(),
              0,
              'internal leads start collapsed',
            )
            assert.match(await page.locator(DRAWER).innerText(), /Internal Investigation Leads.*4/s)
            const closed = await leadsReads()
            assert.ok(closed.length > 0, 'the leads read is observed')
            assert.equal(
              closed.some(x => x.includes('internalLeads')),
              false,
              'closed: none sent',
            )
            await openDrawer(page)
            assert.ok(
              (await leadsReads()).some(x => x.includes('internalLeads')),
              'opening the drawer is the opt-in',
            )
            assert.equal(await page.locator(OPEN_CARDS).count(), 4)
            for (const id of LEAD_IDS) {
              const card = page.locator(`[data-lead-id="finding:${id}"]`)
              const banner = await leadSlot(page, id, 'lead-disclosure-banner').innerText()
              assert.match(banner, /Internal lead, unreviewed — Not Confirmed/)
              assert.doesNotMatch(await card.innerText(), FORBIDDEN)
              assert.equal(
                await card.locator(SEV_OR_CONFIRMED_GLYPH).count(),
                0,
                `${id}: no glyphs`,
              )
            }
            const reject = await leadSlot(page, 'l-nr', 'lead-reject-code').innerText()
            assert.equal(reject, 'missing_role_restriction_premise')
            assert.equal(
              await leadSlot(page, 'l-nr', 'lead-missing-fact').innerText(),
              'victim_anchor',
            )
            assert.equal(
              await leadSlot(page, 'l-nr', 'lead-witness-kind').innerText(),
              'http_exchange',
            )
            assert.equal(await leadSlot(page, 'l-nr', 'lead-trace-row').count(), 2)
            assert.equal(
              await leadSlot(page, 'l-pe', 'lead-reject-code').innerText(),
              'Not recorded',
            )
            assert.ok(await leadSlot(page, 'l-nr', 'lead-reverify').isDisabled(), 'stopped run')
            assert.deepEqual(await geometryOffenders(page), [])
            await page.locator(DRAWER).scrollIntoViewIfNeeded()
            await shot(page, `internal-${tag(combo)}`)
          } finally {
            await ctx.close()
          }

          const rp = await open(combo, 'report')
          try {
            const section = rp.page.locator('[data-slot="report-leads"]')
            await section.locator(T3_OPEN).first().waitFor({ state: 'visible' })
            assert.equal(await section.locator('article').count(), 3, 'reviewed tiers only')
            assert.equal(await section.getByRole('button').count(), 0, 'read-only in the report')
            const text = await rp.page.locator('main').innerText()
            assert.equal(text.includes(INTERNAL_TITLE), false, 'no internal lead in the report')
            assert.deepEqual(await geometryOffenders(rp.page), [])
            await section.scrollIntoViewIfNeeded()
            await shot(rp.page, `report-${tag(combo)}`)
          } finally {
            await rp.ctx.close()
          }
        },
      )
    }
  })

  it('typed notes survive a real refresh; dismissing leads keeps confirmed at 2', IT, async t => {
    if (!ready(t)) return
    const { page, ctx } = await open(COMBOS[0]!, 'findings')
    try {
      await openLeadsTab(page)
      const t3Slot = (id: string, slot: string) =>
        page.locator(`[data-source-finding-id="${id}"] [data-slot="source-evidenced-${slot}"]`)
      await t3Slot(T3_WIRE, 'note').fill('Ask the platform team')
      await t3Slot(T3_BOARD, 'dismiss').click()
      await page
        .locator(`[data-source-finding-id="${T3_BOARD}"][data-lead-state="dismissed"]`)
        .waitFor({ state: 'visible' })
      await settle(page)
      assert.equal(await t3Slot(T3_WIRE, 'note').inputValue(), 'Ask the platform team')
      assert.match(await railFindings(page), /Findings\s*2\s*2/, 'one reviewed lead fewer')

      await openDrawer(page)
      const note = leadSlot(page, 'l-nr', 'lead-note')
      await note.fill('Retry with the second tenant persona')
      await leadSlot(page, 'l-in', 'lead-dismiss').click()
      const dismissed = '[data-lead-id="finding:l-in"][data-lead-state="dismissed"]'
      await page.locator(dismissed).waitFor({ state: 'visible' })
      await settle(page)
      assert.equal(await note.inputValue(), 'Retry with the second tenant persona', 'note kept')
      assert.equal(await page.locator(OPEN_CARDS).count(), 3)
      assert.match(
        await railFindings(page),
        /Findings\s*2\s*2/,
        'internal leads never move a badge',
      )
      await shot(page, 'leads-after-dismiss-1280x720-light')
    } finally {
      await ctx.close()
    }
  })

  it('no page errors across overview / findings / leads', t => {
    if (ready(t)) assert.deepEqual(pageErrors, [])
  })
})
