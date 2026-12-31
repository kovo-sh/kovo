/**
 * Project tabs say only what Kovo does, checked on the built bundle with a real store:
 * - Guardrails: which scan modes read the write rules, POST-only rules, no runtime telemetry controls, and a note that
 *   starting the lab does not create test accounts;
 * - Sources: manual upload takes OpenAPI documents only;
 * - Inventory and Test Accounts: no access-record import and no "Crawl" badge.
 *
 * Set `KOVO_CAPTURE_PROJECT_TABS_DIR=<dir>` to capture 1280×720 / 1440×900 light + dark screenshots.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, before, describe, it } from 'node:test'
import type { Browser, BrowserContext, Page } from '@playwright/test'
import { createProjectPersona } from '../../src/server/boundary/custody/vault.ts'
import { Store } from '../../src/server/store.ts'
import { installHydrationLatch, waitHydratedAndSettled } from '../helpers/hydration-latch.ts'
import { spawnKovoServer } from '../helpers/kovo-server.ts'
import type { KovoServerProcess } from '../helpers/kovo-server.ts'
import { withEnv } from '../helpers/with-env.ts'
import { assertLayoutGates, settleUi } from './_gates.ts'
import { ensureUiBuilt, launchBesideBoot, resolveSharedChromium } from './shared-browser-fixture.ts'

const ORIGIN = 'https://app-a.example.test'
const LAB_ORIGIN = 'http://127.0.0.1:8080'
const CAPTURE_DIR = process.env.KOVO_CAPTURE_PROJECT_TABS_DIR
const VIEWPORTS = [
  { width: 1280, height: 720 },
  { width: 1440, height: 900 },
] as const

interface Projects {
  /** Public project with a POST rule, an old PUT rule, one test account and one stored GraphQL spec. */
  full: string
  /** Public project without rules or specs. */
  empty: string
  /** Local Lab project whose stored config still has the retired telemetry fields. */
  lab: string
}

interface Booted {
  server: KovoServerProcess
  dataDir: string
  secret: string
  projects: Projects
}

function seed(dataDir: string): Projects {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const store = new Store(dataDir)
  try {
    const { id: full } = store.createProject({
      requestId: randomUUID(),
      name: 'app-a',
      seeds: [ORIGIN],
      environment: 'public',
      sandboxWriteAllowlist: [
        { origin: ORIGIN, method: 'POST', pathPattern: '/api/search' },
        { origin: ORIGIN, method: 'PUT', pathPattern: '/api/old' },
      ],
    })
    createProjectPersona(store, {
      requestId: randomUUID(),
      projectId: full,
      handle: 'member_a',
      roleLabel: 'Member',
      privilege: 'member',
      tenantRef: 'tenant-a',
      originAllowlist: [ORIGIN],
      authKind: 'cookie',
      secret: `session=${randomUUID()}`,
      canaryMarkers: [],
    })
    store.importProjectSpec({
      requestId: randomUUID(),
      projectId: full,
      name: 'schema.graphql',
      kind: 'graphql',
      content: 'type Query { ping: String }',
    })
    const { id: empty } = store.createProject({
      requestId: randomUUID(),
      name: 'app-b',
      seeds: [ORIGIN],
      environment: 'public',
    })
    const { id: lab } = store.createProject({
      requestId: randomUUID(),
      name: 'app-a lab',
      seeds: [LAB_ORIGIN],
      environment: 'local-lab',
      labConfig: { enabled: true, healthPath: '/', iastEnabled: true, iastRuntime: 'python' },
    })
    return { full, empty, lab }
  } finally {
    store.close()
  }
}

async function bootKovo(): Promise<Booted> {
  const dataDir = await mkdtemp(join(tmpdir(), 'kovo-project-tabs-ui-'))
  try {
    const projects = seed(dataDir)
    const server = await spawnKovoServer({
      dataDir,
      env: { KOVO_OFFLINE: '1', KOVO_PUBLIC_ORIGIN: '', KOVO_ALLOW_LOCAL_LAB: '1' },
    })
    return { server, dataDir, secret: await server.readBootstrapSecret(), projects }
  } catch (error) {
    await rm(dataDir, { recursive: true, force: true })
    throw error
  }
}

async function dispose(b: Booted): Promise<void> {
  await b.server.stop()
  await rm(b.dataDir, { recursive: true, force: true })
}

function readRow<T>(dataDir: string, sql: string, id: string): T {
  const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
  try {
    db.exec('PRAGMA busy_timeout = 5000;')
    return db.prepare(sql).get(id) as T
  } finally {
    db.close()
  }
}

describe('Project tabs match what Kovo does', { timeout: 120_000 }, () => {
  let skipReason: string | null = null
  let booted: Booted | undefined
  let browser: Browser | undefined
  let context: BrowserContext | undefined

  before(async () => {
    const chromium = await resolveSharedChromium()
    if (!chromium) {
      skipReason = 'Playwright or Chromium binary unavailable in this environment'
      return
    }
    ensureUiBuilt()
    const launched = await launchBesideBoot(chromium, bootKovo, dispose)
    browser = launched.browser
    booted = launched.booted
    context = await browser.newContext({ viewport: { width: 1280, height: 720 } })
    context.setDefaultTimeout(10_000)
    await installHydrationLatch(context)
    const page = await context.newPage()
    await page.goto(`${booted.server.origin}/?bootstrap=${encodeURIComponent(booted.secret)}`)
    await page.getByRole('heading', { name: 'Projects', level: 1 }).waitFor()
    await page.close()
  })

  after(async () => {
    await context?.close()
    await browser?.close()
    if (booted) await dispose(booted)
  })

  async function openTab(project: keyof Projects, tab: string): Promise<Page> {
    const page = await context!.newPage()
    await page.goto(`${booted!.server.origin}/projects/${booted!.projects[project]}?tab=${tab}`)
    await waitHydratedAndSettled(page)
    return page
  }

  /** Layout gates at both viewports, plus light and dark screenshots when capturing. */
  async function checkLayout(page: Page, name: string): Promise<void> {
    for (const viewport of VIEWPORTS) {
      await page.setViewportSize(viewport)
      await settleUi(page)
      await assertLayoutGates(page, { label: `${name} ${viewport.width}` })
      if (!CAPTURE_DIR) continue
      mkdirSync(CAPTURE_DIR, { recursive: true })
      for (const mode of ['light', 'dark'] as const) {
        await page.evaluate(
          next => document.documentElement.setAttribute('data-appearance', next),
          mode,
        )
        await settleUi(page)
        await page.screenshot({
          path: join(CAPTURE_DIR, `${name}-${viewport.width}-${mode}.png`),
          animations: 'disabled',
        })
      }
      await page.evaluate(() => document.documentElement.setAttribute('data-appearance', 'light'))
    }
  }

  it('write rules name the scan modes they apply to and offer POST only', async t => {
    if (skipReason) return t.skip(skipReason)
    const page = await openTab('full', 'guardrails')
    const region = page.getByRole('region', { name: 'Approved write rules' })
    const scope = await region.locator('[data-slot=write-rule-scope]').innerText()
    assert.match(scope, /only to Passive runs with test accounts/)
    assert.match(scope, /Supervised and Autonomous runs ignore them/)

    const oldRule = region.locator('div.border-b').filter({ hasText: '/api/old' })
    await oldRule.getByText('No effect: only POST rules are used').waitFor()
    assert.equal(await oldRule.getByRole('button', { name: /^Edit rule/ }).count(), 0)
    assert.equal(await oldRule.getByRole('button', { name: 'Remove' }).count(), 1)
    const postRule = region.locator('div.border-b').filter({ hasText: '/api/search' })
    assert.equal(await postRule.getByText('No effect').count(), 0)

    await region.getByRole('button', { name: 'Add rule' }).click()
    const methods = region.locator('select option')
    assert.deepEqual(await methods.allInnerTexts(), ['POST'])
    await postRule.getByRole('button', { name: /^Edit rule/ }).click()
    assert.deepEqual(await methods.allInnerTexts(), ['POST'])
    await checkLayout(page, 'guardrails-rules')

    await region.locator('input[name="allowPathPattern"]').fill('/api/new')
    await region.getByRole('button', { name: 'Save rule' }).click()
    await region.getByText('Approved write rules updated.').waitFor()
    const { rules } = readRow<{ rules: string }>(
      booted!.dataDir,
      'SELECT sandbox_write_allowlist AS rules FROM projects WHERE id = ?',
      booted!.projects.full,
    )
    const added = (JSON.parse(rules) as { method: string; pathPattern: string }[]).find(
      rule => rule.pathPattern === '/api/new',
    )
    assert.equal(added?.method, 'POST')
    await page.close()
  })

  it('the empty write-rule list does not claim that every scan is blocked', async t => {
    if (skipReason) return t.skip(skipReason)
    const page = await openTab('empty', 'guardrails')
    await page.getByText('No write rules yet').waitFor()
    await page.getByText(/Autonomous runs do not need a rule/).waitFor()
    assert.equal(await page.getByText(/blocked by default/).count(), 0)
    await checkLayout(page, 'guardrails-empty')
    await page.close()
  })

  it('lab settings drop runtime telemetry and explain account seeding', async t => {
    if (skipReason) return t.skip(skipReason)
    const page = await openTab('lab', 'guardrails')
    await page
      .getByText(/Without a rule, Passive runs with test accounts can send POST writes/)
      .waitFor()
    const lab = page.getByRole('region', { name: 'Local lab runner' })
    await lab.getByText(/Starting the lab does not create test accounts/).waitFor()
    assert.equal(await lab.locator('code', { hasText: 'kovo seed apply' }).count(), 1)
    assert.equal(await lab.getByText(/telemetry|Target runtime/i).count(), 0)
    await lab.scrollIntoViewIfNeeded()
    await checkLayout(page, 'guardrails-lab')

    await lab.getByRole('button', { name: 'Save lab settings' }).click()
    await lab.getByText('Lab runner settings saved.').waitFor()
    const { config } = readRow<{ config: string }>(
      booted!.dataDir,
      'SELECT lab_config AS config FROM projects WHERE id = ?',
      booted!.projects.lab,
    )
    const saved = JSON.parse(config) as Record<string, unknown>
    assert.equal(saved.enabled, true)
    assert.equal('iastEnabled' in saved, false)
    assert.equal('iastRuntime' in saved, false)
    await page.close()
  })

  it('manual upload takes OpenAPI documents only', async t => {
    if (skipReason) return t.skip(skipReason)
    const page = await openTab('empty', 'sources')
    await checkLayout(page, 'sources-empty')
    await page.getByRole('button', { name: 'Upload OpenAPI document' }).click()
    const form = page.locator('form').filter({ has: page.locator('textarea[name="content"]') })
    await form.waitFor()
    assert.equal(await form.locator('select').count(), 0)
    assert.equal(
      await form.locator('input[type="file"]').getAttribute('accept'),
      '.json,.yaml,.yml',
    )
    const tabText = await page.getByRole('region', { name: 'Source repositories' }).innerText()
    assert.doesNotMatch(tabText, /lockfile|dependenc|route map/i)
    await checkLayout(page, 'sources-upload')

    await form.locator('input[name="name"]').fill('openapi.json')
    await form
      .locator('textarea[name="content"]')
      .fill(JSON.stringify({ openapi: '3.1.0', info: { title: 'app-b', version: '1' }, paths: {} }))
    await form.getByRole('button', { name: 'Import spec' }).click()
    await page.getByText('Imported spec "openapi.json" (openapi).').waitFor()
    await page.close()
  })

  it('a stored GraphQL spec keeps its kind in the editor, marked as unused', async t => {
    if (skipReason) return t.skip(skipReason)
    const page = await openTab('full', 'sources')
    await page.getByRole('button', { name: 'View / Edit' }).click()
    const kind = page.getByRole('dialog').locator('select[name="kind"]')
    await kind.waitFor()
    assert.equal(await kind.inputValue(), 'graphql')
    assert.deepEqual(await kind.locator('option').allInnerTexts(), [
      'OpenAPI / Swagger',
      'GraphQL schema (not used by scans)',
    ])
    await checkLayout(page, 'sources-edit')
    await page.close()
  })

  it('inventory has no access-record import and test accounts have no Crawl badge', async t => {
    if (skipReason) return t.skip(skipReason)
    const inventory = await openTab('full', 'inventory')
    const dns = inventory.getByRole('button', { name: 'Import DNS export' })
    await dns.waitFor()
    assert.equal(await inventory.getByText(/access records|access policy/i).count(), 0)
    await checkLayout(inventory, 'inventory')
    await dns.click()
    assert.equal(await dns.getAttribute('aria-expanded'), 'true')
    await dns.click()
    assert.equal(await dns.getAttribute('aria-expanded'), 'false')
    await inventory.close()

    const personas = await openTab('full', 'personas')
    await personas.locator('[data-persona-tenant="tenant-a"]').waitFor()
    assert.equal(await personas.getByText('Crawl', { exact: true }).count(), 0)
    await checkLayout(personas, 'personas')
    await personas.close()
  })
})
