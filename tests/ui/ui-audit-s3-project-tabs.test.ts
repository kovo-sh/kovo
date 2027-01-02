/**
 * Project tabs say only what Kovo does, checked on the built bundle with a real store:
 * - Local Lab: no runtime telemetry controls, and a note that starting the lab does not create test accounts;
 * - the retired environment, inventory and write-rule controls stay gone;
 * - Sources: manual upload takes OpenAPI documents only;
 * - Test Accounts: no "Crawl" badge.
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
import { isLabProject } from '../../src/domain/project-inputs.ts'
import { createProjectPersona } from '../../src/server/boundary/custody/vault.ts'
import { Store } from '../../src/server/store.ts'
import { installHydrationLatch, waitHydratedAndSettled } from '../helpers/hydration-latch.ts'
import { spawnKovoServer } from '../helpers/kovo-server.ts'
import type { KovoServerProcess } from '../helpers/kovo-server.ts'
import { mountSourceRepo } from '../helpers/source-repo.ts'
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
  /** Older public project with one test account and one stored GraphQL spec. */
  full: string
  /** Older public project without specs. */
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
    })
    const { id: lab } = store.createProject({
      requestId: randomUUID(),
      name: 'app-a lab',
      seeds: [LAB_ORIGIN],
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

  it('retired tabs, write rules, schedules and environment badges are gone', async t => {
    if (skipReason) return t.skip(skipReason)
    for (const project of ['full', 'lab'] as const) {
      // A link to a retired tab opens the overview.
      const page = await openTab(project, 'inventory')
      assert.deepEqual(
        (await page.getByRole('tab').allInnerTexts()).map(text => text.split('\n')[0]),
        ['Overview', 'Runs', 'Test Accounts', 'Source & Specs', 'Local Lab'],
      )
      assert.equal(
        await page.locator('#project-tab-overview').getAttribute('aria-selected'),
        'true',
      )
      const overview = await page.getByRole('tabpanel').innerText()
      assert.doesNotMatch(overview, /schedule|write rule|inventory|local lab/i)
      assert.equal(await page.locator('main > header').getByText('Local Lab').count(), 0)
      await checkLayout(page, `overview-${project}`)
      await page.close()
    }
  })

  it('a project without source code cannot start a run, and says where to link it', async t => {
    if (skipReason) return t.skip(skipReason)
    const page = await openTab('lab', 'overview')
    await page.getByText('Link the app’s source code to start a scan').waitFor()
    await page.locator('main header').getByRole('button', { name: 'New run' }).click()
    const dialog = page.getByRole('dialog')
    const notice = dialog.locator('[data-slot=source-required]')
    await notice.waitFor()
    assert.equal(await dialog.getByRole('button', { name: 'Start run' }).isDisabled(), true)
    await checkLayout(page, 'new-run-no-source')

    await notice.getByRole('link', { name: 'Link source code' }).click()
    await page.waitForURL(url => url.searchParams.get('tab') === 'sources')
    await page.close()

    const runs = await openTab('lab', 'runs')
    await runs
      .getByRole('region', { name: 'Project runs' })
      .getByRole('link', { name: 'Link source code' })
      .waitFor()
    await checkLayout(runs, 'runs-no-source')

    mountSourceRepo(booted!.dataDir, booted!.projects.lab)
    await runs.evaluate(() => window.dispatchEvent(new Event('focus')))
    await runs
      .getByRole('region', { name: 'Project runs' })
      .getByRole('button', { name: 'New run' })
      .waitFor()
    await runs.close()
  })

  it('an older public project becomes a lab project when its sites change, and a rename leaves it alone', async t => {
    if (skipReason) return t.skip(skipReason)
    const page = await openTab('empty', 'overview')
    const stored = () => {
      const { name, seeds } = readRow<{ name: string; seeds: string }>(
        booted!.dataDir,
        'SELECT name, seeds FROM projects WHERE id = ?',
        booted!.projects.empty,
      )
      return { name, seeds, isLab: isLabProject({ seeds: JSON.parse(seeds) as string[] }) }
    }
    const edit = async () => {
      await page.getByRole('button', { name: 'Project actions' }).click()
      await page.getByRole('menuitem', { name: 'Edit project' }).click()
      const dialog = page.getByRole('dialog')
      await dialog.waitFor()
      return dialog
    }
    const rename = await edit()
    assert.equal(await rename.locator('select').count(), 0)
    await rename.locator('input[name=name]').fill('app-b renamed')
    await rename.getByRole('button', { name: 'Save changes' }).click()
    await rename.waitFor({ state: 'hidden' })
    assert.deepEqual(stored(), {
      ...{ name: 'app-b renamed', seeds: JSON.stringify([ORIGIN]), isLab: false },
    })

    const move = await edit()
    await move.getByRole('button', { name: 'Edit as text' }).click()
    await move.locator('textarea[name=seeds]').fill(LAB_ORIGIN)
    await move.getByRole('button', { name: 'Save changes' }).click()
    await move.waitFor({ state: 'hidden' })
    assert.deepEqual(stored(), {
      ...{ name: 'app-b renamed', seeds: JSON.stringify([LAB_ORIGIN]), isLab: true },
    })
    await page.close()
  })

  it('lab settings drop runtime telemetry and explain account seeding', async t => {
    if (skipReason) return t.skip(skipReason)
    const page = await openTab('lab', 'lab')
    const lab = page.getByRole('region', { name: 'Local lab runner' })
    await lab.getByText(/Starting the lab does not create test accounts/).waitFor()
    assert.equal(await lab.locator('code', { hasText: 'kovo seed apply' }).count(), 1)
    assert.equal(await lab.getByText(/telemetry|Target runtime/i).count(), 0)
    await lab.scrollIntoViewIfNeeded()
    await checkLayout(page, 'lab')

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

  it('test accounts have no Crawl badge', async t => {
    if (skipReason) return t.skip(skipReason)
    const personas = await openTab('full', 'personas')
    await personas.locator('[data-persona-tenant="tenant-a"]').waitFor()
    assert.equal(await personas.getByText('Crawl', { exact: true }).count(), 0)
    await checkLayout(personas, 'personas')
    await personas.close()
  })
})
