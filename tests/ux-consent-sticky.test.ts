import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, before, describe, it } from 'node:test'
import type { Browser, BrowserContext, Page } from '@playwright/test'
import { spawnKovoServer } from './helpers/kovo-server.ts'
import type { KovoServerProcess } from './helpers/kovo-server.ts'
import { consentStickySummary, isCustomRunGoal } from '../src/components/run/views/start-model.ts'
import type { ApprovalPolicy, CapabilityTier } from '../src/domain.ts'
import { seedEnabledModelProfile } from './helpers/seed-model-profile.ts'
import { mountOpenProjectSource } from './helpers/ui-lab-project.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')

const SYSTEM_CHROMIUM_CANDIDATES = [
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
  '/usr/bin/google-chrome',
  '/usr/bin/google-chrome-stable',
]

interface PlaywrightModule {
  chromium: {
    executablePath(): string
    launch(options?: { headless?: boolean; executablePath?: string; args?: string[] }): Promise<Browser>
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
      // Try next candidate package.
    }
  }
  if (!pw) return null

  const bundled = (() => {
    try {
      return pw.chromium.executablePath()
    } catch {
      return ''
    }
  })()
  if (bundled && existsSync(bundled)) return { pw, executablePath: bundled }
  for (const candidate of SYSTEM_CHROMIUM_CANDIDATES) {
    if (existsSync(candidate)) return { pw, executablePath: candidate }
  }
  return null
}

function ensureBuilt(): void {
  const serverEntry = resolve(REPO_ROOT, 'build/server/server.js')
  const clientDir = resolve(REPO_ROOT, 'build/client')
  if (existsSync(serverEntry) && existsSync(clientDir)) return
  execFileSync('npm', ['run', 'build'], { cwd: REPO_ROOT, stdio: 'pipe' })
}

interface SpawnedKovoServer {
  origin: string
  dataDir: string
  bootstrapSecret: string
  stop(): Promise<void>
}

async function startKovoServer(): Promise<SpawnedKovoServer> {
  const dataDir = await mkdtemp(join(tmpdir(), 'kovo-consent-sticky-'))
  // Web-UI scans require an enabled model profile (MODEL_REQUIRED); seed an inert loopback one.
  await seedEnabledModelProfile(dataDir)
  let server: KovoServerProcess
  try {
    server = await spawnKovoServer({
      dataDir,
      cwd: REPO_ROOT,
      env: { KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1', KOVO_OFFLINE: '', KOVO_PUBLIC_ORIGIN: '' },
    })
  } catch (error) {
    await rm(dataDir, { recursive: true, force: true })
    throw error
  }
  const stop = async () => {
    await server.stop()
    await rm(dataDir, { recursive: true, force: true })
  }
  const bootstrapSecret = await server.readBootstrapSecret().catch(() => '')
  if (!bootstrapSecret) {
    await stop()
    throw new Error(`Bootstrap secret file was not written in ${dataDir}.\n${server.output()}`)
  }
  return { origin: server.origin, dataDir, bootstrapSecret, stop }
}

function withSqlite<T>(dataDir: string, fn: (db: DatabaseSync) => T): T {
  const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
  try {
    db.exec('PRAGMA busy_timeout = 5000;')
    return fn(db)
  } finally {
    db.close()
  }
}

function build27Candidates() {
  const prefixes = [
    'app', 'api', 'auth', 'admin', 'billing', 'portal', 'console', 'graphql', 'gateway',
    'accounts', 'sso', 'docs', 'status', 'dashboard', 'webhooks', 'files', 'media', 'cdn',
    'staging', 'beta', 'sandbox', 'internal', 'metrics', 'support',
  ]
  const thirdPartyPrefixes = [
    { sub: 'mail', cname: 'sendgrid.net' },
    { sub: 'help', cname: 'acme.zendesk.com' },
    { sub: 'blog', cname: 'acme.ghost.io' },
  ]
  const out: Array<{
    id: string
    origin: string
    source: string
    thirdParty: boolean
    dnsSource?: { externalAliases: string[] }
  }> = []
  prefixes.forEach((sub, idx) => {
    out.push({
      id: `cand-1p-${idx + 1}`,
      origin: idx === 0 ? 'https://acme-saas.localhost' : `https://${sub}.acme-saas.localhost`,
      source: idx < 3 ? 'Project seed' : 'phase0_subdomain_discovery',
      thirdParty: false,
    })
  })
  thirdPartyPrefixes.forEach((entry, idx) => {
    out.push({
      id: `cand-3p-${idx + 1}`,
      origin: `https://${entry.sub}.acme-saas.localhost`,
      source: 'phase0_subdomain_discovery',
      thirdParty: true,
      dnsSource: { externalAliases: [entry.cname] },
    })
  })
  assert.equal(out.length, 27)
  return out
}

describe('Scope Review (consent.tsx) — Sticky Action Bar & Compact Header', { timeout: 90_000 }, () => {
  it('unit: suppresses built-in preset goals, preserves custom goals, and formats live sticky summary', () => {
    assert.equal(
      isCustomRunGoal('Run safe active checks, auth/access-control probes, and high-impact proofs while pausing for human approval before risky state-changing actions.'),
      false,
      'Default supervised goal must not be treated as a custom goal',
    )
    assert.equal(
      isCustomRunGoal('Map endpoints, API routes, and client bundles, and verify read-only exposures and cross-account reads without state-changing requests.'),
      false,
      'Default passive goal must not be treated as a custom goal',
    )
    assert.equal(
      isCustomRunGoal('Run all in-scope active probes, mutations, and race bursts automatically with full audit logs and no approval pauses.'),
      false,
      'Default autonomous goal must not be treated as a custom goal',
    )
    assert.equal(isCustomRunGoal('   '), false)
    assert.equal(isCustomRunGoal('Focus on billing checkout IDOR and tenant isolation'), true)

    const summary = (capabilityTier: CapabilityTier, approvalPolicy: ApprovalPolicy, hostCount = 3) =>
      consentStickySummary({ discovery: false, hostCount, capabilityTier, approvalPolicy })
    assert.equal(summary(3, 'auto_review'), '3 hosts · Supervised')
    assert.equal(summary(1, 'auto_review', 1), '1 host · Passive')
    assert.equal(summary(3, 'yolo'), '3 hosts · Autonomous')
    assert.equal(
      consentStickySummary({ discovery: true, hostCount: 2, capabilityTier: 1, approvalPolicy: 'auto_review' }),
      '2 seeds · Discovery',
    )
  })

  describe('Playwright geometry & copy verification with 27 candidate hosts', () => {
    let skipReason: string | null = null
    let kovo: SpawnedKovoServer | undefined
    let browser: Browser | undefined
    let context: BrowserContext | undefined
    let page: Page | undefined
    const pageErrors: string[] = []
    let runId = ''
    let projectId = ''

    before(async () => {
      const pwEnv = await loadPlaywright()
      if (!pwEnv) {
        skipReason = 'Playwright or Chromium binary unavailable in this environment'
        return
      }
      ensureBuilt()
      // Boot scripts/serve.ts and Chromium concurrently: the two startups are independent.
      const [kovoBoot, browserLaunch] = await Promise.allSettled([
        startKovoServer(),
        pwEnv.pw.chromium.launch({
          headless: true,
          executablePath: pwEnv.executablePath,
          args: ['--no-sandbox'],
        }),
      ])
      if (kovoBoot.status === 'rejected' || browserLaunch.status === 'rejected') {
        if (kovoBoot.status === 'fulfilled') await kovoBoot.value.stop().catch(() => {})
        if (browserLaunch.status === 'fulfilled') await browserLaunch.value.close().catch(() => {})
        throw kovoBoot.status === 'rejected' ? kovoBoot.reason : (browserLaunch as PromiseRejectedResult).reason
      }
      kovo = kovoBoot.value
      browser = browserLaunch.value
      context = await browser.newContext({ viewport: { width: 1280, height: 720 } })
      page = await context.newPage()
      page.on('pageerror', err => {
        pageErrors.push(err instanceof Error ? err.message : String(err))
      })

      // 1. Bootstrap auth & create a project via UI
      await page.goto(`${kovo.origin}/?bootstrap=${encodeURIComponent(kovo.bootstrapSecret)}`, {
        waitUntil: 'domcontentloaded',
      })
      await page.getByRole('heading', { name: 'Projects', level: 1 }).waitFor({ state: 'visible', timeout: 15_000 })
      await page.getByLabel('Project name').fill('Acme SaaS Sticky Scope')
      await page.getByLabel('Sites').fill('https://acme-saas.localhost\nhttps://api.acme-saas.localhost\nhttps://auth.acme-saas.localhost')
      await page.getByRole('button', { name: 'Create project', exact: true }).click()
      await page.waitForURL(/\/projects\/[a-f0-9-]+/, { timeout: 15_000 })
      const projectMatch = /\/projects\/([a-f0-9-]+)/.exec(page.url())
      assert.ok(projectMatch?.[1], `Expected project URL, got ${page.url()}`)
      projectId = projectMatch[1]

      // 2. Start a new run with the default Supervised Scan goal (lands in review/waiting)
      mountOpenProjectSource(kovo.dataDir, page)
      await page.getByRole('button', { name: 'New run', exact: true }).click()
      const dialog = page.getByRole('dialog')
      await dialog.waitFor({ state: 'visible', timeout: 10_000 })
      await dialog.getByRole('button', { name: 'Start run', exact: true }).click()
      await page.waitForURL(/\/runs\/[a-f0-9-]+/, { timeout: 15_000 })
      const runMatch = /\/runs\/([a-f0-9-]+)/.exec(page.url())
      assert.ok(runMatch?.[1], `Expected run URL, got ${page.url()}`)
      runId = runMatch[1]

      // 3. Seed 27 realistic candidate hosts directly into the waiting review run & save the 24 first-party ones as scope
      const candidates = build27Candidates()
      const defaultScope = candidates.filter(c => !c.thirdParty).map(c => c.origin)
      withSqlite(kovo.dataDir, db => {
        db.prepare('UPDATE projects SET default_scope = ? WHERE id = ?').run(JSON.stringify(defaultScope), projectId)
        db.prepare(
          `UPDATE runs
             SET phase = 'review',
                 status = 'waiting',
                 scope_revision = 0,
                 candidates = ?,
                 approved = '[]',
                 capability_tier = 3,
                 approval_policy = 'auto_review'
           WHERE id = ?`,
        ).run(JSON.stringify(candidates), runId)
      })
    })

    after(async () => {
      if (context) await context.close().catch(() => {})
      if (browser) await browser.close().catch(() => {})
      if (kovo) await kovo.stop().catch(() => {})
    })

    it('renders concise header without default goal wall of text and pins Approve & start above the fold across 1280x720, 1024x640, and 1440x900', async t => {
      if (skipReason || !page || !kovo || !browser || !context) {
        t.skip(skipReason ?? 'Browser setup unavailable')
        return
      }
      const origin = kovo.origin
      const sharedBrowser = browser

      const captureDir = process.env.KOVO_CAPTURE_CONSENT_SHOTS_DIR
      if (captureDir) mkdirSync(captureDir, { recursive: true })

      const viewports = [
        { width: 1280, height: 720, shotName: 'consent-after-1280x720.png' },
        { width: 1440, height: 900, shotName: 'consent-after-1440x900.png' },
        { width: 1024, height: 640, shotName: null },
      ] as const

      const checkViewport = async (page: Page, vp: (typeof viewports)[number]) => {
        await page.setViewportSize({ width: vp.width, height: vp.height })
        await page.goto(`${origin}/runs/${runId}`, { waitUntil: 'networkidle' })
        await page.getByRole('heading', { name: 'Start the scan', level: 1 }).waitFor({ state: 'visible', timeout: 10_000 })

        // 1. Header copy: crisp "Review scope" + concise dynamic subtitle; NO default goal wall of text
        const subtitle = await page.getByTestId('consent-subtitle').innerText()
        assert.equal(subtitle.trim(), '24 hosts ready · Nothing has been sent yet')
        const consentText = await page.getByTestId('consent-scroll-container').innerText()
        assert.equal(
          consentText.includes('Run safe active checks, auth/access-control probes'),
          false,
          `Default goal wall of text must NOT render in consent view (${vp.width}x${vp.height})`,
        )
        assert.equal(
          consentText.includes('Subdomain discovery found 27 candidate hosts for'),
          false,
          `Legacy 42-word verbose subtitle must NOT render (${vp.width}x${vp.height})`,
        )
        assert.equal(
          await page.getByTestId('consent-custom-goal-chip').count(),
          0,
          'Custom goal chip must NOT render when using a built-in scan mode default goal',
        )

        // 2. Sticky bottom bar + Approve & start MUST be fully inside viewport without scrolling
        const stickyBar = page.getByTestId('consent-sticky-bar')
        const approveBtn = page.getByRole('button', { name: /^Approve & start/ })
        const cancelLink = stickyBar.getByRole('link', { name: 'Cancel', exact: true })
        await stickyBar.waitFor({ state: 'visible', timeout: 5_000 })
        await approveBtn.waitFor({ state: 'visible', timeout: 5_000 })
        await cancelLink.waitFor({ state: 'visible', timeout: 5_000 })

        const barBox = await stickyBar.boundingBox()
        const btnBox = await approveBtn.boundingBox()
        const cancelBox = await cancelLink.boundingBox()
        assert.ok(barBox && btnBox && cancelBox, `Expected bounding boxes at ${vp.width}x${vp.height}`)

        assert.ok(barBox.y >= 0, `Sticky bar top (${barBox.y}) must be >= 0 at ${vp.width}x${vp.height}`)
        assert.ok(
          barBox.y + barBox.height <= vp.height + 1,
          `Sticky bar bottom (${barBox.y + barBox.height}) must fit inside viewport height ${vp.height}`,
        )
        assert.ok(btnBox.y >= 0 && btnBox.y + btnBox.height <= vp.height + 1, `Approve & start must be fully visible above the fold at ${vp.width}x${vp.height}`)
        assert.ok(btnBox.x >= 0 && btnBox.x + btnBox.width <= vp.width + 1, `Approve & start must not clip horizontally at ${vp.width}x${vp.height}`)
        assert.ok(cancelBox.x + cancelBox.width < btnBox.x, `Cancel and Approve & start must not overlap at ${vp.width}x${vp.height}`)

        // Verify sticky bar CSS position & summary
        const barPosition = await stickyBar.evaluate(el => getComputedStyle(el).position)
        assert.equal(barPosition, 'sticky', 'Bottom action bar must use position: sticky')
        const summaryText = await page.getByTestId('consent-bar-summary').innerText()
        assert.equal(summaryText.trim(), '24 hosts · Supervised')

        // 3. Host list is height-bounded (<= 42vh + padding tolerance)
        const hostListBox = await page.getByTestId('scope-host-list').boundingBox()
        assert.ok(hostListBox, 'Expected scrollable host list')
        assert.equal(await page.getByTestId('scope-host-list').locator('span').count(), 24, 'every recommended host is listed')
        assert.equal(await page.getByTestId('consent-scroll-container').locator('input, select').count(), 0, 'nothing to edit before the start')
        assert.ok(
          hostListBox.height <= Math.ceil(vp.height * 0.42) + 2,
          `Host list height (${hostListBox.height}px) must stay within 42vh (${Math.ceil(vp.height * 0.42)}px)`,
        )

        if (captureDir && vp.shotName) {
          await page.screenshot({ path: join(captureDir, vp.shotName), fullPage: false })
        }
      }

      // The viewport checks only read, so each runs in its own authenticated browser context at the same time.
      const authState = await context.storageState()
      const isolated = await Promise.all(
        viewports.map(async vp => {
          const vpContext = await sharedBrowser.newContext({ viewport: { width: vp.width, height: vp.height }, storageState: authState })
          const vpPage = await vpContext.newPage()
          vpPage.on('pageerror', err => {
            pageErrors.push(err instanceof Error ? err.message : String(err))
          })
          return { vpContext, vpPage }
        }),
      )
      try {
        await Promise.all(viewports.map((vp, i) => checkViewport(isolated[i]!.vpPage, vp)))
      } finally {
        await Promise.all(isolated.map(({ vpContext }) => vpContext.close().catch(() => {})))
      }

      // 4. Custom non-default goal renders ONLY as a compact muted 1-line truncated chip
      const longCustomGoal = 'Audit tenant isolation across billing APIs, webhook signing endpoints, and admin impersonation flows before the Q4 enterprise launch.'
      withSqlite(kovo.dataDir, db => {
        db.prepare('UPDATE runs SET goal = ? WHERE id = ?').run(longCustomGoal, runId)
      })
      await page.goto(`${kovo.origin}/runs/${runId}`, { waitUntil: 'networkidle' })
      const chip = page.getByTestId('consent-custom-goal-chip')
      await chip.waitFor({ state: 'visible', timeout: 10_000 })
      const chipBox = await chip.boundingBox()
      assert.ok(chipBox && chipBox.height <= 30, `Custom goal chip must remain single-line (<=30px tall), got ${chipBox?.height}px`)
      assert.equal(await chip.getAttribute('title'), longCustomGoal)

      // Sticky bar still fits cleanly above the fold even with the custom goal chip present
      const btnBoxWithChip = await page.getByRole('button', { name: /^Approve & start/ }).boundingBox()
      assert.ok(btnBoxWithChip && btnBoxWithChip.y + btnBoxWithChip.height <= 721, 'Approve & start must remain above the fold with custom goal chip')

      assert.deepEqual(pageErrors, [], `Unexpected browser pageerror(s): ${pageErrors.join('; ')}`)
    })

    // Runs after the consent checks above: it moves the same run past scope review so the board shows.
    it('board keeps reader position on live posts ("N new" pill); live goal ticks never clobber an in-progress goal edit', async t => {
      if (skipReason || !page || !kovo || !browser || !context) {
        t.skip(skipReason ?? 'Browser setup unavailable')
        return
      }
      const origin = kovo.origin
      const base = Date.now() - 3_600_000
      withSqlite(kovo.dataDir, db => {
        db.prepare("UPDATE runs SET phase = 'investigation', status = 'paused' WHERE id = ?").run(runId)
        const insert = db.prepare(
          `INSERT INTO board_messages (id, run_id, seq, author_handle, author_role, kind, mentions, body,
             ref_fact_ids, ref_exchange_ids, ref_finding_ids, ref_step_id, ref_approval_id, reply_to_seq,
             scope_revision, goal_revision, source_origins, tainted, created_at)
           VALUES (?, ?, ?, 'coordinator', 'coordinator', 'status', '[]', ?, '[]', '[]', '[]', NULL, NULL, NULL, 0, 0, '[]', 0, ?)`,
        )
        for (let seq = 1; seq <= 40; seq++) {
          insert.run(`board-seed-${seq}`, runId, seq, `Status update ${seq}: mapped another slice of the surface.`, base + seq * 1000)
        }
      })

      const authState = await context.storageState()
      const contexts = await Promise.all(
        [0, 1].map(() => browser!.newContext({ viewport: { width: 1280, height: 720 }, storageState: authState })),
      )
      try {
        const [reader, other] = await Promise.all(contexts.map(c => c.newPage()))
        for (const p of [reader, other]) p.on('pageerror', err => { pageErrors.push(err instanceof Error ? err.message : String(err)) })
        const openBoard = async (p: Page) => {
          await p.goto(`${origin}/runs/${runId}`, { waitUntil: 'networkidle' })
          const timeline = p.getByTestId('board-timeline')
          if (!(await timeline.isVisible())) await p.keyboard.press('c')
          await timeline.waitFor({ state: 'visible', timeout: 10_000 })
        }
        const gapToBottom = (p: Page) => p.getByTestId('board-scroller').evaluate(el => el.scrollHeight - el.scrollTop - el.clientHeight)
        const postFrom = async (p: Page, text: string) => {
          const composer = p.getByLabel('Ask about this run')
          await composer.fill(text)
          await composer.press('Control+Enter')
        }
        await Promise.all([openBoard(reader), openBoard(other)])

        // First paint follows the tail.
        assert.ok((await gapToBottom(reader)) <= 48, 'Board must open pinned to the newest post')

        // Reader scrolls up; a live post from elsewhere must NOT yank them down — a pill counts it instead.
        await reader.getByTestId('board-scroller').evaluate(el => { el.scrollTop = 0 })
        await reader.waitForFunction(() => document.querySelector('[data-testid="board-scroller"]')!.scrollTop === 0)
        await postFrom(other, 'Please prioritise the billing API next.')
        const pill = reader.getByTestId('board-new-pill')
        await pill.waitFor({ state: 'visible', timeout: 15_000 })
        const pillText = (await pill.innerText()).split(/\s+/).join(' ').trim()
        assert.ok(Number.parseInt(pillText, 10) >= 1 && pillText.endsWith(' new ↓'), `Unexpected pill copy: ${pillText}`)
        const readerTop = await reader.getByTestId('board-scroller').evaluate(el => el.scrollTop)
        assert.equal(readerTop, 0, 'Live posts must not move an unpinned reader')
        const pillGeometry = await pill.evaluate(el => {
          const r = el.getBoundingClientRect()
          const host = el.parentElement!.getBoundingClientRect()
          return {
            inside: r.left >= host.left && r.right <= host.right && r.bottom <= host.bottom && r.top >= host.top,
            clipped: el.scrollHeight > el.clientHeight + 2 || el.scrollWidth > el.clientWidth + 2,
            inViewport: r.bottom <= window.innerHeight && r.right <= window.innerWidth,
          }
        })
        assert.deepEqual(
          pillGeometry,
          { inside: true, clipped: false, inViewport: true },
          'New-posts pill must sit inside the timeline, unclipped',
        )
        const captureDir = process.env.KOVO_CAPTURE_CONSENT_SHOTS_DIR
        const setTheme = (t: string) => {
          document.documentElement.dataset.appearance = t
          document.documentElement.dataset.theme = t
        }
        if (captureDir) {
          for (const theme of ['light', 'dark'] as const) {
            await reader.evaluate(setTheme, theme)
            await reader.waitForTimeout(500) // let color transitions settle before capturing
            await reader.screenshot({ path: join(captureDir, `board-new-pill-${theme}-1280x720.png`), fullPage: false })
          }
          await reader.evaluate(setTheme, 'light')
        }
        await pill.click()
        await reader.waitForFunction(() => {
          const el = document.querySelector('[data-testid="board-scroller"]')!
          return el.scrollHeight - el.scrollTop - el.clientHeight <= 48
        })
        assert.equal(await pill.count(), 0, 'Pill must clear once the reader is back at the bottom')

        // The reader's own message always jumps to the bottom, even when scrolled up.
        await reader.getByTestId('board-scroller').evaluate(el => { el.scrollTop = 0 })
        await reader.waitForFunction(() => document.querySelector('[data-testid="board-scroller"]')!.scrollTop === 0)
        await postFrom(reader, 'Also check the export endpoint.')
        await reader.waitForFunction(() => {
          const el = document.querySelector('[data-testid="board-scroller"]')!
          return el.scrollHeight - el.scrollTop - el.clientHeight <= 48
        })

        // Waiting run: a live goal revision from elsewhere must not clobber the reader's in-progress edit.
        withSqlite(kovo.dataDir, db => {
          db.prepare("UPDATE runs SET status = 'waiting' WHERE id = ?").run(runId)
        })
        await Promise.all([openBoard(reader), openBoard(other)])
        await reader.getByRole('button', { name: 'Edit goal' }).click()
        const editor = reader.getByTestId('board-goal-editor')
        const revisionBefore = (await editor.innerText()).match(/Revision (\d+)/)?.[1]
        assert.ok(revisionBefore, 'Goal editor must show the current revision')
        const readerGoal = reader.getByLabel('Edit goal')
        await readerGoal.fill('Reader draft: focus on tenant isolation in billing')
        await other.getByRole('button', { name: 'Edit goal' }).click()
        await other.getByLabel('Edit goal').fill('Concurrent goal from another tab')
        await other.getByRole('button', { name: 'Save goal' }).click()
        await reader.waitForFunction(
          before => !document.querySelector('[data-testid="board-goal-editor"]')!.textContent!.includes(`Revision ${before}`),
          revisionBefore,
          { timeout: 15_000 },
        )
        assert.equal(
          await readerGoal.inputValue(),
          'Reader draft: focus on tenant isolation in billing',
          'Live goal ticks must not clobber the focused goal draft',
        )
      } finally {
        await Promise.all(contexts.map(c => c.close().catch(() => {})))
      }
      assert.deepEqual(pageErrors, [], `Unexpected browser pageerror(s): ${pageErrors.join('; ')}`)
    })
  })
})
