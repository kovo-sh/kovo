/**
 * Shared Playwright harness for the Run Workbench polish suites (`tests/ui/ui-polish-run-workbench*.test.ts`).
 *
 * One seeded stress run (180-char project + goal, 999,999 counters, multi-day offsets, long hosts/personas/tool
 * names, failed workers) served by a real `scripts/serve.ts` child, plus the view/combo matrix, geometry probe and a
 * page-settle latch. Each suite file registers its own `before`/`after` via `useRunWorkbenchHarness()`, so CI shards
 * run the matrix files in parallel. Set `KOVO_UI_SHOTS_DIR=<dir>` to also capture screenshots.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, before } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import type { Browser, BrowserContext, Page } from '@playwright/test'
import { installHydrationLatch, waitHydratedAndSettled } from './hydration-latch.ts'
import { spawnKovoServer } from './kovo-server.ts'
import type { KovoServerProcess } from './kovo-server.ts'
import { seedEnabledModelProfile } from './seed-model-profile.ts'
import { chooseLocalLab, mountOpenProjectSource } from './ui-lab-project.ts'

const REPO_ROOT = resolve(import.meta.dirname, '../..')
export const CI_MULT = process.env.CI ? 2 : 1
const HOOK_TIMEOUT_MS = 90_000 * CI_MULT
const SHOTS_DIR = process.env.KOVO_UI_SHOTS_DIR ?? ''
/** Upper bound for finite load-time animations to finish before `settle` fails loudly. */
const SETTLE_LATCH_MS = 5_000 * CI_MULT
const HYDRATION_TIMEOUT_MS = 20_000 * CI_MULT

const SYSTEM_CHROMIUM = [
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
  '/usr/bin/google-chrome',
  '/usr/bin/google-chrome-stable',
]

interface PlaywrightModule {
  chromium: {
    executablePath(): string
    launch(options?: {
      headless?: boolean
      executablePath?: string
      args?: string[]
    }): Promise<Browser>
  }
}

async function loadPlaywright(): Promise<{ pw: PlaywrightModule; executablePath: string } | null> {
  let pw: PlaywrightModule | null = null
  for (const modName of ['@playwright/test', 'playwright-core', 'playwright'] as const) {
    try {
      const loaded = (await import(modName)) as Partial<PlaywrightModule>
      if (loaded.chromium && typeof loaded.chromium.launch === 'function') {
        pw = loaded as PlaywrightModule
        break
      }
    } catch {
      // try next package
    }
  }
  if (!pw) return null
  let bundled = ''
  try {
    bundled = pw.chromium.executablePath()
  } catch {
    bundled = ''
  }
  if (bundled && existsSync(bundled)) return { pw, executablePath: bundled }
  const sys = SYSTEM_CHROMIUM.find(p => existsSync(p))
  return sys ? { pw, executablePath: sys } : null
}

function ensureBuilt(): void {
  if (
    existsSync(resolve(REPO_ROOT, 'build/server/server.js')) &&
    existsSync(resolve(REPO_ROOT, 'build/client'))
  )
    return
  execFileSync('npm', ['run', 'build'], { cwd: REPO_ROOT, stdio: 'pipe' })
}

interface Kovo {
  origin: string
  dataDir: string
  bootstrapSecret: string
  stop(): Promise<void>
}

async function startKovo(): Promise<Kovo> {
  const dataDir = await mkdtemp(join(tmpdir(), 'kovo-pr3-polish-'))
  let server: KovoServerProcess | undefined
  const stop = async () => {
    await server?.stop()
    await rm(dataDir, { recursive: true, force: true })
  }
  try {
    // Web-UI scans require an enabled model profile (MODEL_REQUIRED); seed an inert loopback one.
    await seedEnabledModelProfile(dataDir)
    server = await spawnKovoServer({
      dataDir,
      cwd: REPO_ROOT,
      env: {
        KOVO_ALLOW_LOCAL_LAB: '1',
        KOVO_ALLOW_LOCAL_MODEL: '1',
        KOVO_OFFLINE: '',
        KOVO_PUBLIC_ORIGIN: '',
      },
    })
    const bootstrapSecret = await server.readBootstrapSecret()
    if (!bootstrapSecret) throw new Error('bootstrap secret missing')
    return { origin: server.origin, dataDir, bootstrapSecret, stop }
  } catch (error) {
    await stop()
    throw error
  }
}

function withDb<T>(dataDir: string, fn: (db: DatabaseSync) => T): T {
  const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
  try {
    db.exec('PRAGMA busy_timeout = 5000;')
    return fn(db)
  } finally {
    db.close()
  }
}

/** Clone a run row under a new id (every column copied, then overridden). */
function cloneRun(
  db: DatabaseSync,
  fromId: string,
  toId: string,
  set: Record<string, string | number>,
): void {
  const cols = (db.prepare('PRAGMA table_info(runs)').all() as Array<{ name: string }>).map(
    c => c.name,
  )
  const select = cols.map(c => (c === 'id' ? '?' : c)).join(', ')
  db.prepare(`INSERT INTO runs (${cols.join(', ')}) SELECT ${select} FROM runs WHERE id = ?`).run(
    toId,
    fromId,
  )
  const keys = Object.keys(set)
  if (keys.length)
    db.prepare(`UPDATE runs SET ${keys.map(k => `${k} = ?`).join(', ')} WHERE id = ?`).run(
      ...keys.map(k => set[k]!),
      toId,
    )
}

const LONG_NAME = (
  'Acme Enterprise Customer Identity & Billing Platform — Multi-Region Production Regression Sweep ' +
  'for the Q4 Release Train including Legacy Partner Portals and Internal Admin Consoles'
)
  .padEnd(180, ' X')
  .slice(0, 180)
const LONG_HOST =
  'https://very-long-unbroken-subdomain-for-tenant-routing-and-regional-failover-0.api.acme-enterprise-customer-identity.example'
const ORIGINS = ['https://app.acme-cloud.localhost', 'https://api.acme-cloud.localhost', LONG_HOST]
const DAY = 86_400_000

export interface Seeded {
  runId: string
  consentRunId: string
  emptyRunId: string
  findingIds: string[]
  exchangeIds: string[]
  workerIds: string[]
}

function seedStressRun(dataDir: string, runId: string): Seeded {
  const now = Date.now()
  const started = now - 7 * DAY - 8 * 3_600_000
  const candidates = ORIGINS.map((origin, i) => ({
    id: `cand-${i + 1}`,
    origin,
    source: 'Project seed',
    thirdParty: false,
  }))
  const findingIds: string[] = []
  const exchangeIds: string[] = []
  const workerIds: string[] = []
  return withDb(dataDir, db => {
    const meta = db
      .prepare('SELECT workspace_id, project_id, goal_revision FROM runs WHERE id = ?')
      .get(runId) as { workspace_id: string; project_id: string; goal_revision: number }
    db.prepare('UPDATE projects SET name = ? WHERE id = ?').run(LONG_NAME, meta.project_id)
    db.prepare(
      `UPDATE runs SET phase = 'investigation', status = 'paused', scope_revision = 1, candidates = ?, approved = ?,
         spent_requests = 999999, budget_requests = 1000000, spent_usd = 999999, budget_usd = 1000000,
         spent_tokens = 999999999, turns_used = 999999, created_at = ?, goal = ? WHERE id = ?`,
    ).run(
      JSON.stringify(candidates),
      JSON.stringify(candidates.map(c => c.id)),
      started,
      LONG_NAME,
      runId,
    )

    db.prepare('DELETE FROM assignments WHERE run_id = ?').run(runId)
    const insW = db.prepare(
      `INSERT INTO assignments (id, run_id, asset_id, step_id, input_assignment_id, phase, status, scope_revision, goal_revision,
         session_id, attempt, max_turns, turns_used, requests_used, parent_fact_ids, source_origins, title, objective, outcome, created_at)
       VALUES (?, ?, ?, NULL, NULL, ?, ?, 1, ?, ?, 0, ?, ?, ?, '[]', ?, ?, ?, ?, ?)`,
    )
    const phases = ['discovery', 'threat_model', 'investigation', 'verification'] as const
    for (let i = 0; i < 36; i += 1) {
      const phase = phases[i % phases.length]!
      const failed = i % 9 === 4
      const id = `w-${i}`
      workerIds.push(id)
      const title =
        i === 0
          ? `Cross-tenant invoice authorization differential probe across every regional billing replica ${LONG_NAME}`.slice(
              0,
              180,
            )
          : `${phase.replace('_', ' ')} worker ${i} · ${ORIGINS[i % 3]!.replace('https://', '')}`
      insW.run(
        id,
        runId,
        `cand-${(i % 3) + 1}`,
        phase,
        failed ? 'failed' : 'complete',
        meta.goal_revision,
        `s-${i}`,
        999999,
        i < 4 ? 999998 : 12,
        i < 6 ? 999999 : 40 + i,
        JSON.stringify(i % 2 ? ORIGINS : [ORIGINS[2]]),
        title,
        'Differential control vs. variant comparison on the approved surface.',
        failed
          ? 'Worker failed: upstream model endpoint returned 503 after 3 retries; the lease expired before verification completed and the partial transcript was quarantined.'
          : 'No issue found.',
        started + i * 60_000,
      )
    }

    const insX = db.prepare(
      `INSERT INTO broker_exchanges (id, run_id, assignment_id, scope_revision, origin, final_origin, redirect_origins, method, path_and_query,
         persona_handle, status, media_type, req_headers, resp_headers, body_preview, body_artifact_id, body_sha256, secret_matches, duration_ms, created_at, extent)
       VALUES (?, ?, ?, 1, ?, ?, '[]', ?, ?, ?, ?, 'application/json', ?, ?, ?, NULL, ?, '[]', ?, ?, 'whole')`,
    )
    const methods = ['GET', 'POST', 'OPTIONS', 'PATCH', 'DELETE']
    const respHeaders = {
      'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
      'strict-transport-security': 'max-age=63072000; includeSubDomains; preload',
      'access-control-allow-origin': 'https://app.acme-cloud.localhost',
      'x-request-correlation-identifier-for-distributed-tracing-pipeline': 'a'.repeat(120),
    }
    for (let i = 0; i < 30; i += 1) {
      const id = `x-${i}`
      exchangeIds.push(id)
      insX.run(
        id,
        runId,
        `w-${i % 36}`,
        ORIGINS[i % 3],
        ORIGINS[i % 3],
        methods[i % methods.length],
        `/api/v2/tenants/acme-enterprise/billing/invoices/${100000 + i}/line-items?expand=adjustments,credits,taxes&page=${i}`,
        i % 4 === 0
          ? 'tenant-admin-with-extended-billing-export-permissions-for-regional-finance-operations-team-west'
          : null,
        [200, 403, 402, 500, 204][i % 5],
        JSON.stringify({ accept: 'application/json' }),
        JSON.stringify(respHeaders),
        JSON.stringify({ ok: true, items: i }),
        'sha256-' + String(i).padStart(4, '0'),
        120 + i * 37,
        started + Math.round((i / 29) * (now - started - 3_600_000)),
      )
    }

    const insF = db.prepare(
      `INSERT INTO findings (id, run_id, asset_id, goal_revision, check_id, case_id, finding_kind, provenance, verification_class,
         source_origins, status, severity, cwe, origin, triage_status, finding)
       VALUES (?, ?, ?, ?, 'chain', ?, 'multi_step_chain', 'agent_only', 'runtime_confirmed', ?, ?, ?, ?, ?, 'open', ?)`,
    )
    const sevs = ['critical', 'high', 'medium', 'low', 'info'] as const
    for (let i = 0; i < 12; i += 1) {
      const id = `f-${i}`
      findingIds.push(id)
      const degenerate = i === 11
      const origin = degenerate ? '' : ORIGINS[i % 3]!
      const severity = sevs[i % sevs.length]!
      const title = degenerate
        ? ''
        : i === 0
          ? `Cross-tenant invoice line-item read through the regional billing replica exposes sibling tenant adjustments ${LONG_NAME}`.slice(
              0,
              180,
            )
          : `Finding ${i}: authorization differential on invoice export`
      const finding = {
        id,
        origin,
        title,
        cwe: 'CWE-639',
        category: 'broken-access-control',
        severity,
        status: (['pending', 'inconclusive', 'pending', 'dismissed'] as const)[i % 4],
        reason: 'Control vs. variant differential showed a sibling-tenant read.',
        verification: 'Automated replay',
        remediation: degenerate
          ? ''
          : 'Enforce the tenant check in `InvoiceLineItemsController#index` and scope `LineItem.where(tenant_id: current_tenant.id)` before serialising. Re-run the differential probe afterwards.',
        evidenceIds: [],
        exchangeIds: exchangeIds.slice(0, 5),
        scopeRevision: 1,
      }
      insF.run(
        id,
        runId,
        `cand-${(i % 3) + 1}`,
        meta.goal_revision,
        `pr3-case-${i}`,
        JSON.stringify(origin ? [origin] : []),
        finding.status,
        severity,
        'CWE-639',
        origin,
        JSON.stringify(finding),
      )
    }

    const insE = db.prepare(
      'INSERT INTO events (workspace_id, run_id, kind, message, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)',
    )
    for (let i = 0; i < 20; i += 1) {
      insE.run(
        meta.workspace_id,
        runId,
        i % 2 ? 'worker.complete' : 'phase0.stage',
        `Event ${i} on ${ORIGINS[i % 3]}`,
        JSON.stringify({ origin: ORIGINS[i % 3] }),
        started + i * 9 * 3_600_000,
      )
    }

    const consentRunId = `${runId.slice(0, 24)}c0c0c0c0c0c1`
    cloneRun(db, runId, consentRunId, {
      phase: 'consent',
      status: 'waiting',
      scope_revision: 0,
      approved: '[]',
      spent_requests: 0,
      spent_usd: 0,
      spent_tokens: 0,
      turns_used: 0,
    })
    const emptyRunId = `${runId.slice(0, 24)}e0e0e0e0e0e1`
    cloneRun(db, runId, emptyRunId, {
      phase: 'complete',
      status: 'complete',
      candidates: '[]',
      approved: '[]',
      spent_requests: 0,
      spent_usd: 0,
      spent_tokens: 0,
      turns_used: 0,
    })
    return { runId, consentRunId, emptyRunId, findingIds, exchangeIds, workerIds }
  })
}

export type Theme = 'light' | 'dark'
export interface Combo {
  width: number
  height: number
  theme: Theme
  reduced: boolean
}
export const COMBOS: Combo[] = [
  { width: 1280, height: 720, theme: 'light', reduced: false },
  { width: 1280, height: 720, theme: 'dark', reduced: false },
  { width: 1440, height: 900, theme: 'light', reduced: false },
  { width: 1440, height: 900, theme: 'dark', reduced: false },
  { width: 390, height: 844, theme: 'light', reduced: false },
  { width: 390, height: 844, theme: 'dark', reduced: false },
  { width: 1280, height: 720, theme: 'light', reduced: true },
]
export const comboName = (c: Combo) =>
  `${c.width}x${c.height}__${c.theme}${c.reduced ? '__reduced' : ''}`
/** Narrow (mobile) layouts collapse `<main>` to 0px ([U1]); geometry probes only check the document there. */
export const isNarrow = (c: Combo) => c.width < 600

export const VIEWS = (s: Seeded) => [
  { name: 'overview', path: `/runs/${s.runId}?view=overview` },
  { name: 'workers-list', path: `/runs/${s.runId}?view=workflow` },
  { name: 'worker-inspector-failed', path: `/runs/${s.runId}?view=workflow&sel=worker:w-4` },
  { name: 'workflow-graph', path: `/runs/${s.runId}?view=workflow&mode=graph` },
  { name: 'findings-inspector', path: `/runs/${s.runId}?view=findings&sel=finding:f-0` },
  { name: 'findings-degenerate', path: `/runs/${s.runId}?view=findings&sel=finding:f-11` },
  { name: 'traffic-drawer', path: `/runs/${s.runId}?view=exchanges&sel=exchange:x-0` },
  { name: 'activity', path: `/runs/${s.runId}?view=activity` },
  { name: 'queue', path: `/runs/${s.runId}?view=queue` },
  { name: 'consent', path: `/runs/${s.consentRunId}?view=overview` },
  { name: 'empty-complete', path: `/runs/${s.emptyRunId}?view=overview` },
]

/** Geometry offenders inside the run shell (empty list = clean). `narrow` skips the 0px-main mobile layout ([U1]). */
export async function geometryOffenders(page: Page, narrow: boolean): Promise<string[]> {
  return page.evaluate((isNarrowLayout: boolean) => {
    const out: string[] = []
    const visible = (el: Element) => {
      const r = el.getBoundingClientRect()
      return r.width > 1 && r.height > 1
    }
    const label = (el: Element) =>
      el.tagName.toLowerCase() +
      (el.getAttribute('aria-label') ? `[${el.getAttribute('aria-label')}]` : '') +
      (el.getAttribute('data-testid') ? `#${el.getAttribute('data-testid')}` : '') +
      '.' +
      [...el.classList].slice(0, 4).join('.')
    const doc = document.documentElement
    if (doc.scrollWidth > doc.clientWidth + 1)
      out.push(`document ${doc.scrollWidth}>${doc.clientWidth}`)
    const shell = document.querySelector('main')?.closest('.h-screen') ?? document.body
    if (shell.scrollLeft !== 0) out.push(`shell scrollLeft=${shell.scrollLeft}`)
    if (isNarrowLayout) return out
    const containers = document.querySelectorAll(
      'main, aside[aria-label="Inspector"], aside[aria-label="Inspector"] .overflow-auto, main [role="region"], main .overflow-auto, [role="dialog"]',
    )
    for (const el of containers) {
      if (!visible(el)) continue
      if (el.scrollWidth > el.clientWidth + 1) {
        const edge = el.getBoundingClientRect().left + el.clientWidth
        const culprit = [...el.querySelectorAll('*')].find(
          c => c.getBoundingClientRect().right > edge + 1 && c.children.length === 0,
        )
        out.push(
          `${label(el)} scrollWidth ${el.scrollWidth}>${el.clientWidth}` +
            (culprit
              ? ` (widest leaf: ${label(culprit)} "${(culprit.textContent ?? '').trim().slice(0, 30)}")`
              : ''),
        )
      }
    }
    for (const t of document.querySelectorAll('main table, aside table')) {
      const p = t.parentElement
      if (p && visible(t) && t.getBoundingClientRect().right > p.getBoundingClientRect().right + 1)
        out.push(`table overflows ${label(p)}`)
    }
    for (const b of document.querySelectorAll<HTMLElement>(
      'main button, aside button, header button',
    )) {
      if (!visible(b) || getComputedStyle(b).overflow === 'visible') continue
      if (b.scrollHeight > b.clientHeight + 2)
        out.push(
          `button clipped vertically "${(b.textContent ?? '').trim().slice(0, 40)}" ${b.scrollHeight}>${b.clientHeight}`,
        )
    }
    return out
  }, narrow)
}

// Init script: record (event, property/animation, element) for every CSS transition/animation start.
const MOTION_RECORDER = `globalThis.__kovoMotionLog = [];
for (const ev of ['transitionrun', 'animationstart']) document.addEventListener(ev, e => {
  const t = e.target, cls = String((t.getAttribute && t.getAttribute('class')) || '').slice(0, 60)
  globalThis.__kovoMotionLog.push({ ev, p: e.propertyName || e.animationName, el: (t.tagName || '').toLowerCase() + (cls ? '.' + cls : '') })
}, true)`

/** Fonts + a double rAF so the post-hydration commit has painted. */
async function paintLatch(page: Page): Promise<void> {
  await page.evaluate(async () => {
    try {
      await document.fonts?.ready
    } catch {
      /* offline */
    }
    await new Promise<void>(r => requestAnimationFrame(() => requestAnimationFrame(() => r())))
  })
}

/**
 * Animation latch: after the paint latch, wait until no finite CSS/Web animation is running (infinite ones such as
 * `animate-ping` never finish and are ignored), then double-rAF again. Fails loudly if load-time motion outlives
 * `SETTLE_LATCH_MS`, instead of silently measuring a page mid-flight.
 */
export async function settle(page: Page): Promise<void> {
  await paintLatch(page)
  const stuck = await page.evaluate(async (latchMs: number) => {
    const deadline = performance.now() + latchMs
    const finiteRunning = () =>
      document
        .getAnimations()
        .filter(
          a =>
            a.playState === 'running' &&
            Number.isFinite(a.effect?.getComputedTiming().endTime ?? 0),
        )
    for (let running = finiteRunning(); running.length > 0; running = finiteRunning()) {
      const left = deadline - performance.now()
      if (left <= 0)
        return running.map(
          a =>
            `${a.constructor.name}:${(a as CSSAnimation).animationName ?? (a as CSSTransition).transitionProperty ?? a.id}`,
        )
      await Promise.race([
        Promise.allSettled(running.map(a => a.finished)),
        new Promise(r => setTimeout(r, left)),
      ])
      await new Promise<void>(r => requestAnimationFrame(() => requestAnimationFrame(() => r())))
    }
    return []
  }, SETTLE_LATCH_MS)
  assert.deepEqual(
    stuck,
    [],
    `finite animations still running ${SETTLE_LATCH_MS}ms after load at ${page.url()}`,
  )
}

/**
 * Fixed-window settle kept for `recordMotion` opens: the A-137 motion log must observe every transition/animation a
 * late hydration correction could start, so it samples a fixed wall-clock window rather than "nothing running now".
 */
async function settleFixedWindow(page: Page): Promise<void> {
  await paintLatch(page)
  await delay(350)
}

export async function shot(page: Page, name: string): Promise<void> {
  if (!SHOTS_DIR) return
  mkdirSync(SHOTS_DIR, { recursive: true })
  await page.screenshot({ path: join(SHOTS_DIR, `${name}.png`) })
}

/** Per-view page checkpoint run after the geometry probe; a thrown assertion is reported as that view's offender. */
export type ViewCheckpoint = (page: Page, label: string) => Promise<void>

/**
 * Open every stress view at `combo` and collect geometry offenders (plus `checkpoint` failures) across all of them,
 * so one combo test reports every broken view at once. Empty list = clean.
 */
export async function stressViewOffenders(
  h: RunWorkbenchHarness,
  seeded: Seeded,
  combo: Combo,
  checkpoint?: ViewCheckpoint,
): Promise<string[]> {
  const offenders: string[] = []
  for (const view of VIEWS(seeded)) {
    const { page, ctx } = await h.open(combo, view.path)
    try {
      for (const o of await geometryOffenders(page, isNarrow(combo)))
        offenders.push(`${view.name}: ${o}`)
      if (checkpoint) {
        try {
          await checkpoint(page, `${view.name}@${comboName(combo)}`)
        } catch (error) {
          offenders.push(`${view.name}: ${error instanceof Error ? error.message : String(error)}`)
        }
      }
      await shot(page, `${view.name}__${comboName(combo)}`)
    } finally {
      await ctx.close()
    }
  }
  return offenders
}

export interface RunWorkbenchHarness {
  /** Reason the browser suite is skipped (no Playwright/Chromium), else null. */
  readonly skip: string | null
  readonly seeded: Seeded | undefined
  /** Uncaught page errors from every page this suite opened. */
  readonly pageErrors: readonly string[]
  /** Write extra rows into the served database. */
  withDb(fn: (db: DatabaseSync) => void): void
  open(
    combo: Combo,
    path: string,
    opts?: { recordMotion?: boolean },
  ): Promise<{ page: Page; ctx: BrowserContext }>
}

/** Register `before`/`after` hooks (call inside a `describe`) that boot Kovo, seed the stress run and launch Chromium. */
export function useRunWorkbenchHarness(): RunWorkbenchHarness {
  let skip: string | null = null
  let kovo: Kovo | undefined
  let browser: Browser | undefined
  let storageState: Awaited<ReturnType<BrowserContext['storageState']>> | undefined
  let seeded: Seeded | undefined
  const pageErrors: string[] = []

  before(
    async () => {
      const env = await loadPlaywright()
      if (!env) {
        skip = 'Playwright or Chromium unavailable'
        return
      }
      ensureBuilt()
      kovo = await startKovo()
      browser = await env.pw.chromium.launch({
        headless: true,
        executablePath: env.executablePath,
        args: ['--no-sandbox'],
      })
      const ctx = await browser.newContext({ viewport: { width: 1280, height: 720 } })
      await installHydrationLatch(ctx)
      const page = await ctx.newPage()
      await page.goto(`${kovo.origin}/?bootstrap=${encodeURIComponent(kovo.bootstrapSecret)}`, {
        waitUntil: 'load',
      })
      await page
        .getByRole('heading', { name: 'Projects', level: 1 })
        .waitFor({ state: 'visible', timeout: 20_000 * CI_MULT })
      await waitHydratedAndSettled(page, HYDRATION_TIMEOUT_MS)
      await page.getByLabel('Project name').fill('PR3 polish stress')
      await page.getByLabel('Sites').fill(ORIGINS.slice(0, 2).join('\n'))
      await chooseLocalLab(page)
      await page.getByRole('button', { name: 'Create project', exact: true }).click()
      await page.waitForURL(/\/projects\/[a-f0-9-]+/, { timeout: 20_000 * CI_MULT })
      mountOpenProjectSource(kovo.dataDir, page)
      await page.getByRole('button', { name: 'New run', exact: true }).click()
      const dialog = page.getByRole('dialog')
      await dialog.waitFor({ state: 'visible' })
      await dialog.getByRole('button', { name: 'Start run', exact: true }).click()
      await page.waitForURL(/\/runs\/[a-f0-9-]+/, { timeout: 20_000 * CI_MULT })
      const runId = /\/runs\/([a-f0-9-]+)/.exec(page.url())?.[1]
      assert.ok(runId)
      // Let the freshly created run settle out of the live loop before we overwrite its rows.
      await delay(500)
      seeded = seedStressRun(kovo.dataDir, runId)
      storageState = await ctx.storageState()
      await ctx.close()
    },
    { timeout: HOOK_TIMEOUT_MS },
  )

  after(async () => {
    await browser?.close().catch(() => undefined)
    await kovo?.stop().catch(() => undefined)
  })

  const writeDb = (fn: (db: DatabaseSync) => void): void => {
    assert.ok(kovo, 'the server runs')
    withDb(kovo.dataDir, fn)
  }

  async function open(
    combo: Combo,
    path: string,
    opts: { recordMotion?: boolean } = {},
  ): Promise<{ page: Page; ctx: BrowserContext }> {
    const ctx = await browser!.newContext({
      viewport: { width: combo.width, height: combo.height },
      colorScheme: combo.theme,
      reducedMotion: combo.reduced ? 'reduce' : 'no-preference',
      storageState,
    })
    // tsx/esbuild keep-names wraps named inner functions in `__name(...)`; give serialized evaluate bodies a no-op.
    await ctx.addInitScript({ content: 'globalThis.__name = globalThis.__name || (f => f)' })
    await ctx.addInitScript((theme: string) => {
      try {
        localStorage.setItem('kovo-appearance', theme)
      } catch {
        /* noop */
      }
    }, combo.theme)
    // Log every transition/animation that starts from first paint, so a load-time state flip fails
    // deterministically instead of only when CI samples it mid-flight (A-137).
    if (opts.recordMotion) await ctx.addInitScript({ content: MOTION_RECORDER })
    await installHydrationLatch(ctx)
    const page = await ctx.newPage()
    page.setDefaultTimeout(20_000 * CI_MULT)
    page.on('pageerror', err => {
      pageErrors.push(`${path}: ${err instanceof Error ? err.message : String(err)}`)
    })
    await page.goto(`${kovo!.origin}${path}`, { waitUntil: 'load' })
    await page.locator('main').first().waitFor({ state: 'attached' })
    // React's hydration commit (not just fibers attached mid-render): layout effects such as the run-line and tab
    // fitters have run, so the geometry gates never measure raw SSR markup on a CPU-starved runner.
    await waitHydratedAndSettled(page, HYDRATION_TIMEOUT_MS)
    await (opts.recordMotion ? settleFixedWindow(page) : settle(page))
    assert.equal(await page.evaluate(() => document.documentElement.dataset.theme), combo.theme)
    return { page, ctx }
  }

  return {
    get skip() {
      return skip
    },
    get seeded() {
      return seeded
    },
    pageErrors,
    withDb: writeDb,
    open,
  }
}
