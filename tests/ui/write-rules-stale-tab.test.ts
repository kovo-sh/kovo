/**
 * Two tabs editing one project's approved write rules, against the built bundle and a real store: a tab that loaded
 * the list before a rule was revoked must not bring that approval back, and must not drop a rule the other tab added.
 *
 * Set `KOVO_CAPTURE_WRITE_RULES_SHOTS_DIR=<dir>` to capture 1280×720 / 1440×900 light + dark screenshots.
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
import { installHydrationLatch, waitHydratedAndSettled } from '../helpers/hydration-latch.ts'
import { spawnKovoServer } from '../helpers/kovo-server.ts'
import type { KovoServerProcess } from '../helpers/kovo-server.ts'
import { assertLayoutGates, settleUi } from './_gates.ts'
import { ensureUiBuilt, launchBesideBoot, resolveSharedChromium } from './shared-browser-fixture.ts'

const ORIGIN = 'https://staging.example.test'
const CAPTURE_DIR = process.env.KOVO_CAPTURE_WRITE_RULES_SHOTS_DIR
const VIEWPORTS = [
  { width: 1280, height: 720 },
  { width: 1440, height: 900 },
] as const

interface Booted {
  server: KovoServerProcess
  dataDir: string
  secret: string
}

async function bootKovo(): Promise<Booted> {
  const dataDir = await mkdtemp(join(tmpdir(), 'kovo-write-rules-ui-'))
  try {
    const server = await spawnKovoServer({
      dataDir,
      env: { KOVO_OFFLINE: '1', KOVO_PUBLIC_ORIGIN: '' },
    })
    return { server, dataDir, secret: await server.readBootstrapSecret() }
  } catch (error) {
    await rm(dataDir, { recursive: true, force: true })
    throw error
  }
}

async function dispose(b: Booted): Promise<void> {
  await b.server.stop()
  await rm(b.dataDir, { recursive: true, force: true })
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

function seedProject(dataDir: string, paths: readonly string[]): string {
  const id = randomUUID()
  const rules = paths.map(pathPattern => ({ origin: ORIGIN, method: 'POST', pathPattern }))
  withSqlite(dataDir, db => {
    const ws = db.prepare('SELECT id FROM workspaces LIMIT 1').get() as { id: string }
    db.prepare(
      `INSERT INTO projects (id, workspace_id, tenant_id, name, environment, seeds, default_scope,
         sandbox_write_allowlist, created_at) VALUES (?, ?, 'default', 'Write rules', 'public', ?, ?, ?, ?)`,
    ).run(
      id,
      ws.id,
      JSON.stringify([ORIGIN]),
      JSON.stringify([ORIGIN]),
      JSON.stringify(rules),
      Date.now(),
    )
  })
  return id
}

function storedPaths(dataDir: string, projectId: string): string[] {
  const row = withSqlite(dataDir, db =>
    db.prepare('SELECT sandbox_write_allowlist AS rules FROM projects WHERE id = ?').get(projectId),
  ) as { rules: string }
  return (JSON.parse(row.rules) as Array<{ pathPattern: string }>).map(rule => rule.pathPattern)
}

const ruleRow = (tab: Page, path: string) =>
  tab
    .getByRole('region', { name: 'Approved write rules' })
    .locator('div.border-b')
    .filter({ has: tab.locator('code', { hasText: path }) })

async function removeRule(tab: Page, path: string): Promise<void> {
  await ruleRow(tab, path).getByRole('button', { name: 'Remove' }).click()
}

async function addRule(tab: Page, path: string): Promise<void> {
  await tab.getByRole('button', { name: 'Add rule' }).click()
  await tab.locator('input[name="allowPathPattern"]').fill(path)
  await tab.getByRole('button', { name: 'Save rule' }).click()
  await tab.getByText('Approved write rules updated.').waitFor()
}

async function captureConflict(tab: Page, name: string): Promise<void> {
  for (const viewport of VIEWPORTS) {
    await tab.setViewportSize(viewport)
    await settleUi(tab)
    await assertLayoutGates(tab, {
      label: `${name} ${viewport.width}`,
      cta: tab.getByRole('button', { name: 'Add rule' }),
    })
    if (!CAPTURE_DIR) continue
    mkdirSync(CAPTURE_DIR, { recursive: true })
    for (const mode of ['light', 'dark'] as const) {
      await tab.evaluate(
        next => document.documentElement.setAttribute('data-appearance', next),
        mode,
      )
      await settleUi(tab)
      await tab.screenshot({
        path: join(CAPTURE_DIR, `${name}-${viewport.width}-${mode}.png`),
        animations: 'disabled',
      })
    }
    await tab.evaluate(() => document.documentElement.setAttribute('data-appearance', 'light'))
  }
}

describe('Approved write rules: two tabs', { timeout: 90_000 }, () => {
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

  async function openTab(projectId: string): Promise<Page> {
    const tab = await context!.newPage()
    await tab.goto(`${booted!.server.origin}/projects/${projectId}?tab=guardrails`)
    await tab.getByRole('heading', { name: 'Approved write rules' }).waitFor()
    await waitHydratedAndSettled(tab)
    return tab
  }

  it('adding a rule in a stale tab does not restore a rule revoked in another tab', async t => {
    if (skipReason) return t.skip(skipReason)
    const projectId = seedProject(booted!.dataDir, ['/api/r1', '/api/r2'])
    const stale = await openTab(projectId)
    const current = await openTab(projectId)

    await removeRule(current, '/api/r2')
    await current.getByText('Removed write rule.').waitFor()
    assert.deepEqual(storedPaths(booted!.dataDir, projectId), ['/api/r1'])

    await addRule(stale, '/api/r3')
    assert.deepEqual(storedPaths(booted!.dataDir, projectId), ['/api/r1', '/api/r3'])
  })

  it('removing a rule in a stale tab keeps a rule added in another tab', async t => {
    if (skipReason) return t.skip(skipReason)
    const projectId = seedProject(booted!.dataDir, ['/api/r1', '/api/r2'])
    const stale = await openTab(projectId)
    const current = await openTab(projectId)

    await addRule(current, '/api/r3')
    await removeRule(stale, '/api/r1')
    await stale.getByText('Removed write rule.').waitFor()
    assert.deepEqual(storedPaths(booted!.dataDir, projectId), ['/api/r2', '/api/r3'])
  })

  it('editing or removing a revoked rule in a stale tab fails and asks for a reload', async t => {
    if (skipReason) return t.skip(skipReason)
    const projectId = seedProject(booted!.dataDir, ['/api/r1', '/api/r2'])
    const editing = await openTab(projectId)
    const removing = await openTab(projectId)
    const current = await openTab(projectId)
    await removeRule(current, '/api/r1')
    await current.getByText('Removed write rule.').waitFor()

    await ruleRow(editing, '/api/r1')
      .getByRole('button', { name: /^Edit rule/ })
      .click()
    await editing.locator('input[name="editAllowPathPattern"]').fill('/api/r1-new')
    await editing.getByRole('button', { name: 'Save', exact: true }).click()
    await editing
      .getByRole('alert')
      .filter({ hasText: /reload/i })
      .waitFor()
    await captureConflict(editing, 'edit-conflict')

    await removeRule(removing, '/api/r1')
    await removing
      .getByRole('alert')
      .filter({ hasText: /reload/i })
      .waitFor()
    await captureConflict(removing, 'remove-conflict')
    assert.deepEqual(storedPaths(booted!.dataDir, projectId), ['/api/r2'])
  })

  it('an open edit stays on its rule when an earlier rule is removed', async t => {
    if (skipReason) return t.skip(skipReason)
    const projectId = seedProject(booted!.dataDir, ['/api/r1', '/api/r2', '/api/r3'])
    const tab = await openTab(projectId)
    await ruleRow(tab, '/api/r2')
      .getByRole('button', { name: /^Edit rule/ })
      .click()
    await tab.locator('input[name="editAllowPathPattern"]').fill('/api/r2-new')
    await removeRule(tab, '/api/r1')
    await tab.getByText('Removed write rule.').waitFor()
    assert.equal(
      await tab.locator('input[name="editAllowPathPattern"]').inputValue(),
      '/api/r2-new',
    )
    await tab.getByRole('button', { name: 'Save', exact: true }).click()
    await tab.getByText('Updated write rule.').waitFor()
    assert.deepEqual(storedPaths(booted!.dataDir, projectId), ['/api/r2-new', '/api/r3'])
  })
})
