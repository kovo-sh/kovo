/**
 * PROVIDER-KEYS (a) dashboard: API keys are managed per provider, not per model.
 *
 * Against the freshly built bundle served by a hermetic `scripts/serve.ts` and a loopback mock model provider:
 * - the first model adds its provider inline (endpoint + protocol + key);
 * - a second model picks that provider and is saved WITHOUT any key field (both rows share one provider);
 * - the default (OpenRouter) setup reuses a saved OpenRouter provider instead of asking for its key;
 * - Rotate key replaces the one key for every model on the provider; Remove is disabled while models use it and
 *   removes an unused provider after confirmation;
 * - a rejected key shows once on the provider, while each model row only points at it;
 * - adding a provider checks its key: a rejected key is saved but the row shows "Key rejected" after reload;
 * - key inputs are not password fields, so browsers do not offer to save the key as a site password;
 * - no key is ever echoed into the DOM.
 *
 * Set `KOVO_CAPTURE_PROVIDER_KEYS_SHOTS_DIR=<dir>` to capture 1280×720 / 1440×900 light + dark screenshots.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdirSync, readFileSync } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import { createServer } from 'node:http'
import type { Server } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, before, describe, it } from 'node:test'
import type { Browser, BrowserContext, Locator, Page } from '@playwright/test'
import { installHydrationLatch, waitHydratedAndSettled } from '../helpers/hydration-latch.ts'
import { spawnKovoServer } from '../helpers/kovo-server.ts'
import type { KovoServerProcess } from '../helpers/kovo-server.ts'
import { assertLayoutGates, settleUi } from './_gates.ts'
import { ensureUiBuilt, launchBesideBoot, resolveSharedChromium } from './shared-browser-fixture.ts'

const KEY_A = `sk-provider-a-${randomUUID().replace(/-/g, '')}`
const KEY_B = `sk-provider-b-${randomUUID().replace(/-/g, '')}`
const CAPTURE_DIR = process.env.KOVO_CAPTURE_PROVIDER_KEYS_SHOTS_DIR

/** Opt-in screenshot (light + dark) for visual QA. */
async function capture(p: Page, name: string): Promise<void> {
  if (!CAPTURE_DIR) return
  mkdirSync(CAPTURE_DIR, { recursive: true })
  for (const mode of ['light', 'dark'] as const) {
    await p.evaluate(next => document.documentElement.setAttribute('data-appearance', next), mode)
    await settleUi(p)
    await p.screenshot({
      path: join(CAPTURE_DIR, `provider-keys-${name}-${mode}.png`),
      animations: 'disabled',
    })
  }
  await p.evaluate(() => document.documentElement.setAttribute('data-appearance', 'light'))
}

const KEY_SPARE = `sk-provider-spare-${randomUUID().replace(/-/g, '')}`

/** Minimal Responses-API SSE stream returning one tool call (the save-time connection check). */
function responsesSseToolCall(): string {
  const item = { id: 'fc_1', type: 'function_call', call_id: 'call_1', name: 'kovo_connection' }
  const args = JSON.stringify({ status: 'ready' })
  const done = { ...item, status: 'completed', arguments: args }
  const events = [
    { type: 'response.created', response: { id: 'resp_1', status: 'in_progress', output: [] } },
    {
      type: 'response.output_item.added',
      output_index: 0,
      item: { ...item, status: 'in_progress', arguments: '' },
    },
    {
      type: 'response.function_call_arguments.delta',
      output_index: 0,
      item_id: 'fc_1',
      delta: args,
    },
    {
      type: 'response.function_call_arguments.done',
      output_index: 0,
      item_id: 'fc_1',
      name: item.name,
      arguments: args,
    },
    { type: 'response.output_item.done', output_index: 0, item: done },
    {
      type: 'response.completed',
      response: {
        id: 'resp_1',
        status: 'completed',
        output: [done],
        usage: { input_tokens: 10, output_tokens: 5, total_tokens: 15 },
      },
    },
  ]
  return `${events.map(ev => `data: ${JSON.stringify(ev)}\n\n`).join('')}data: [DONE]\n\n`
}

/** Loopback mock provider: accepts KEY_A / KEY_B and records the bearer of every request. */
async function startMockProvider(): Promise<{ origin: string; server: Server; bearers: string[] }> {
  const bearers: string[] = []
  const server = createServer((req, res) => {
    void (async () => {
      for await (const _chunk of req) {
        /* drain */
      }
      const bearer = String(req.headers.authorization ?? '').replace(/^Bearer /, '')
      bearers.push(bearer)
      if (bearer !== KEY_A && bearer !== KEY_B) {
        res
          .writeHead(401, { 'content-type': 'application/json' })
          .end(JSON.stringify({ error: { message: 'Invalid mock API key' } }))
        return
      }
      res
        .writeHead(200, { 'content-type': 'text/event-stream; charset=utf-8' })
        .end(responsesSseToolCall())
    })().catch(() => {
      if (!res.headersSent) res.writeHead(500)
      res.end()
    })
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const addr = server.address()
  if (!addr || typeof addr === 'string') throw new Error('Could not bind the mock model provider.')
  return { origin: `http://127.0.0.1:${addr.port}`, server, bearers }
}

interface Booted {
  server: KovoServerProcess
  dataDir: string
  secret: string
}

async function bootKovo(): Promise<Booted> {
  const dataDir = await mkdtemp(join(tmpdir(), 'kovo-provider-keys-ui-'))
  try {
    const server = await spawnKovoServer({
      dataDir,
      env: { KOVO_ALLOW_LOCAL_MODEL: '1', KOVO_OFFLINE: '', KOVO_PUBLIC_ORIGIN: '' },
    })
    const secret = await server.readBootstrapSecret()
    return { server, dataDir, secret }
  } catch (error) {
    await rm(dataDir, { recursive: true, force: true })
    throw error
  }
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

type ProviderRow = { id: string; name: string; endpoint: string; credentialId: string }
const providerRows = (dataDir: string) =>
  withSqlite(
    dataDir,
    db =>
      db
        .prepare(
          'SELECT id, name, endpoint, credential_id AS credentialId FROM model_providers ORDER BY name',
        )
        .all() as ProviderRow[],
  )
const profileRows = (dataDir: string) =>
  withSqlite(
    dataDir,
    db =>
      db
        .prepare('SELECT id, name, provider_id AS providerId FROM model_profiles ORDER BY name')
        .all() as Array<{
        id: string
        name: string
        providerId: string
      }>,
  )

describe('Settings: API keys per provider (PROVIDER-KEYS a)', { timeout: 180_000 }, () => {
  let skipReason: string | null = null
  let booted: Booted | undefined
  let mock: Awaited<ReturnType<typeof startMockProvider>> | undefined
  let browser: Browser | undefined
  let context: BrowserContext | undefined
  let page: Page | undefined
  const pageErrors: string[] = []

  before(async () => {
    const chromium = await resolveSharedChromium()
    if (!chromium) {
      skipReason = 'Playwright or Chromium binary unavailable in this environment'
      return
    }
    ensureUiBuilt()
    mock = await startMockProvider()
    const launched = await launchBesideBoot(chromium, bootKovo, async b => {
      await b.server.stop()
      await rm(b.dataDir, { recursive: true, force: true })
    })
    browser = launched.browser
    booted = launched.booted
    context = await browser.newContext({ viewport: { width: 1280, height: 720 } })
    await installHydrationLatch(context)
    page = await context.newPage()
    page.on('pageerror', err => pageErrors.push(err instanceof Error ? err.message : String(err)))
    await page.goto(`${booted.server.origin}/?bootstrap=${encodeURIComponent(booted.secret)}`, {
      waitUntil: 'domcontentloaded',
    })
    await page
      .getByRole('heading', { name: 'Projects', level: 1 })
      .waitFor({ state: 'visible', timeout: 15_000 })
  })

  after(async () => {
    if (context) await context.close().catch(() => {})
    if (browser) await browser.close().catch(() => {})
    if (booted) {
      await booted.server.stop().catch(() => {})
      await rm(booted.dataDir, { recursive: true, force: true })
    }
    if (mock) {
      mock.server.closeAllConnections()
      await new Promise<void>(done => mock!.server.close(() => done()))
    }
  })

  async function openSettings(p: Page): Promise<void> {
    await p.goto(`${booted!.server.origin}/settings`, { waitUntil: 'domcontentloaded' })
    await p
      .getByRole('heading', { name: 'Providers', level: 2 })
      .waitFor({ state: 'visible', timeout: 15_000 })
    await waitHydratedAndSettled(p)
  }

  async function assertNoKeyInDom(p: Page): Promise<void> {
    const html = await p.content()
    for (const key of [KEY_A, KEY_B, KEY_SPARE])
      assert.equal(html.includes(key), false, 'a stored API key reached the DOM')
  }

  /** Browsers offer to save any `type="password"` field as a site password; key inputs opt out. */
  async function assertNotAPasswordField(input: Locator): Promise<void> {
    assert.equal(await input.getAttribute('type'), 'text')
    assert.equal(await input.getAttribute('autocomplete'), 'off')
    assert.equal(await input.getAttribute('data-1p-ignore'), 'true')
    assert.equal(await input.getAttribute('data-lpignore'), 'true')
    assert.equal(
      await input.evaluate(el => getComputedStyle(el).getPropertyValue('-webkit-text-security')),
      'disc',
      'the key stays masked',
    )
  }

  it('adds a model with an inline provider, then a second model on that provider without any key', async t => {
    if (skipReason || !page || !booted || !mock)
      return t.skip(skipReason ?? 'browser setup unavailable')
    await openSettings(page)
    await page.getByText('No providers yet.', { exact: false }).waitFor({ state: 'visible' })

    // 1st model: Custom provider → "Add a new provider…" (the only choice) with endpoint + key.
    await page.getByRole('button', { name: 'Add model profile' }).first().click()
    let sheet = page.getByRole('dialog').filter({ hasText: 'Add model profile' })
    await sheet.waitFor({ state: 'visible', timeout: 10_000 })
    await sheet.getByRole('radio', { name: /Custom provider/ }).click()
    const picker = sheet.getByTestId('model-provider-select')
    assert.deepEqual(await picker.locator('option').allTextContents(), ['Add a new provider…'])
    await sheet.locator('input[name="name"]').fill('Model one')
    await sheet.locator('input[name="endpoint"]').fill(`${mock.origin}/api/v1`)
    await assertNotAPasswordField(sheet.locator('input[name="key"]'))
    await sheet.locator('input[name="key"]').fill(KEY_A)
    await sheet.getByRole('button', { name: 'Save model', exact: true }).click()
    await sheet.waitFor({ state: 'hidden', timeout: 20_000 })

    const providersTable = page.getByRole('table', { name: 'Model providers' })
    await providersTable.waitFor({ state: 'visible', timeout: 10_000 })
    assert.equal(await providersTable.locator('tbody tr').count(), 1)
    await providersTable.getByText('Key saved').waitFor({ state: 'visible' })
    await providersTable.getByText('Model one').waitFor({ state: 'visible' })

    // 2nd model: pick the saved provider; the sheet shows no endpoint, protocol or key field.
    await page.getByRole('button', { name: 'Add model profile' }).first().click()
    sheet = page.getByRole('dialog').filter({ hasText: 'Add model profile' })
    await sheet.waitFor({ state: 'visible', timeout: 10_000 })
    await sheet.getByRole('radio', { name: /Custom provider/ }).click()
    const [provider] = providerRows(booted.dataDir)
    assert.ok(provider)
    await sheet.getByTestId('model-provider-select').selectOption(provider.id)
    await sheet.getByTestId('model-provider-summary').waitFor({ state: 'visible' })
    for (const field of ['key', 'endpoint', 'protocol']) {
      assert.equal(
        await sheet.locator(`[name="${field}"]`).count(),
        0,
        `no ${field} field for a saved provider`,
      )
    }
    await capture(page, 'sheet-saved-provider')
    await sheet.locator('input[name="name"]').fill('Model two')
    await sheet.locator('input[name="model"]').fill('vendor/model-two')
    const callsBefore = mock.bearers.length
    await sheet.getByRole('button', { name: 'Save model', exact: true }).click()
    await sheet.waitFor({ state: 'hidden', timeout: 20_000 })

    const profiles = profileRows(booted.dataDir)
    assert.deepEqual(
      profiles.map(p => p.name),
      ['Model one', 'Model two'],
    )
    assert.ok(
      profiles.every(p => p.providerId === provider.id),
      'both models share the one provider',
    )
    assert.equal(providerRows(booted.dataDir).length, 1)
    assert.ok(
      mock.bearers.slice(callsBefore).includes(KEY_A),
      'the 2nd model was checked with the stored provider key',
    )
    await providersTable.getByText('Model one, Model two').waitFor({ state: 'visible' })
    await assertNoKeyInDom(page)
  })

  it('rotates the provider key for every model; Remove stays disabled while models use it', async t => {
    if (skipReason || !page || !booted) return t.skip(skipReason ?? 'browser setup unavailable')
    await openSettings(page)
    const row = page.getByRole('table', { name: 'Model providers' }).locator('tbody tr').first()
    const remove = row.getByRole('button', { name: /^Remove / })
    assert.equal(
      await remove.isDisabled(),
      true,
      'Remove is disabled while models use the provider',
    )
    assert.match(String(await remove.getAttribute('title')), /Used by Model one, Model two/)

    await row.getByRole('button', { name: 'Rotate key' }).click()
    const dialog = page.getByRole('dialog').filter({ hasText: 'Rotate API key' })
    await dialog.waitFor({ state: 'visible' })
    await dialog.getByText('2 models', { exact: false }).waitFor({ state: 'visible' })
    await capture(page, 'rotate-dialog')
    const keyInput = dialog.locator('input[name="key"]')
    await assertNotAPasswordField(keyInput)
    assert.equal(await keyInput.inputValue(), '', 'the stored key is never prefilled')
    await keyInput.fill(KEY_B)
    await dialog.getByRole('button', { name: 'Rotate key' }).click()
    await dialog.waitFor({ state: 'hidden', timeout: 10_000 })
    await page
      .getByText('API key rotated for 2 models.', { exact: false })
      .waitFor({ state: 'visible' })

    const [provider] = providerRows(booted.dataDir)
    assert.ok(provider)
    assert.equal(
      readFileSync(join(booted.dataDir, 'credentials', provider.credentialId), 'utf8').trim(),
      KEY_B,
    )
    await assertNoKeyInDom(page)
  })

  it('the default setup reuses a saved OpenRouter provider key; an unused provider can be added and removed', async t => {
    if (skipReason || !page || !booted) return t.skip(skipReason ?? 'browser setup unavailable')
    // A saved OpenRouter provider (display only: nothing in this case calls it).
    const openRouterId = randomUUID()
    withSqlite(booted.dataDir, db => {
      const ws = db.prepare('SELECT id FROM workspaces LIMIT 1').get() as { id: string }
      db.prepare(`INSERT INTO model_providers (id, workspace_id, name, endpoint, protocol, credential_id, updated_at)
        VALUES (?, ?, 'OpenRouter', 'https://openrouter.ai/api/v1', 'responses', ?, ?)`).run(
        openRouterId,
        ws.id,
        `model-${randomUUID()}`,
        Date.now(),
      )
    })
    await openSettings(page)
    await page.getByRole('button', { name: 'Add model profile' }).first().click()
    const sheet = page.getByRole('dialog').filter({ hasText: 'Add model profile' })
    await sheet.waitFor({ state: 'visible', timeout: 10_000 })
    assert.equal(
      await sheet.getByRole('radio', { name: /Default provider/ }).getAttribute('aria-checked'),
      'true',
    )
    await sheet.getByTestId('model-provider-summary').waitFor({ state: 'visible' })
    assert.equal(
      await sheet.locator('input[name="key"]').count(),
      0,
      'no key asked for the saved OpenRouter provider',
    )
    assert.equal(await sheet.locator('input[name="providerId"]').inputValue(), openRouterId)
    await capture(page, 'sheet-default-reuse')
    await sheet.getByRole('button', { name: 'Use a different API key' }).click()
    await sheet.locator('input[name="key"]').waitFor({ state: 'visible' })
    await sheet
      .getByText('Replaces the saved key of OpenRouter', { exact: false })
      .waitFor({ state: 'visible' })
    await page.keyboard.press('Escape')
    await sheet.waitFor({ state: 'hidden', timeout: 5_000 })

    // Add an unused provider, then remove it after confirmation.
    await page.getByRole('button', { name: 'Add provider' }).click()
    const add = page.getByRole('dialog').filter({ hasText: 'Add provider' })
    await add.waitFor({ state: 'visible' })
    await add.locator('input[name="name"]').fill('Spare provider')
    await add.locator('input[name="endpoint"]').fill('https://spare.example/v1')
    await add.locator('select[name="protocol"]').selectOption('chat-completions')
    await add.locator('input[name="key"]').fill(KEY_SPARE)
    await add.getByRole('button', { name: 'Save provider' }).click()
    await add.waitFor({ state: 'hidden', timeout: 10_000 })
    const table = page.getByRole('table', { name: 'Model providers' })
    const spare = table.locator('tbody tr').filter({ hasText: 'Spare provider' })
    await spare.waitFor({ state: 'visible' })
    await spare.getByText('No models').waitFor({ state: 'visible' })
    await assertNoKeyInDom(page)

    await spare.getByRole('button', { name: 'Remove Spare provider' }).click()
    const confirm = page.getByRole('alertdialog')
    await confirm.waitFor({ state: 'visible' })
    await confirm.getByRole('button', { name: 'Remove provider' }).click()
    await confirm.waitFor({ state: 'hidden', timeout: 10_000 })
    await page.getByText('Spare provider removed.').waitFor({ state: 'visible' })
    assert.deepEqual(
      providerRows(booted.dataDir)
        .map(p => p.name)
        .includes('Spare provider'),
      false,
    )
  })

  it('adding a provider with a bad key saves it and shows Key rejected on the row after reload', async t => {
    if (skipReason || !page || !booted || !mock)
      return t.skip(skipReason ?? 'browser setup unavailable')
    await openSettings(page)
    await page.getByRole('button', { name: 'Add provider' }).click()
    const add = page.getByRole('dialog').filter({ hasText: 'Add provider' })
    await add.waitFor({ state: 'visible' })
    await add.locator('input[name="name"]').fill('Bad key provider')
    await add.locator('input[name="endpoint"]').fill(`${mock.origin}/api/v1`)
    await assertNotAPasswordField(add.locator('input[name="key"]'))
    await add.locator('input[name="key"]').fill(KEY_SPARE)
    await add.getByRole('button', { name: 'Save provider' }).click()
    await add.waitFor({ state: 'hidden', timeout: 10_000 })
    await page
      .getByText('The key was saved, but the provider rejected it', { exact: false })
      .waitFor({ state: 'visible' })
    assert.ok(mock.bearers.includes(KEY_SPARE), 'the new key was checked with the provider')

    await openSettings(page)
    const row = page
      .getByRole('table', { name: 'Model providers' })
      .locator('tbody tr')
      .filter({ hasText: 'Bad key provider' })
    await row.getByText('Key rejected').waitFor({ state: 'visible' })
    await row
      .getByText('The provider rejected the API key. (HTTP 401)')
      .waitFor({ state: 'visible' })
    await assertNoKeyInDom(page)

    await row.getByRole('button', { name: 'Remove Bad key provider' }).click()
    const confirm = page.getByRole('alertdialog')
    await confirm.waitFor({ state: 'visible' })
    await confirm.getByRole('button', { name: 'Remove provider' }).click()
    await confirm.waitFor({ state: 'hidden', timeout: 10_000 })
  })

  it('a rejected key shows once on the provider; model rows only point at it', async t => {
    if (skipReason || !page || !booted || !context)
      return t.skip(skipReason ?? 'browser setup unavailable')
    const keyError = 'HTTP 401: provider rejected the API key'
    withSqlite(booted.dataDir, db => {
      db.prepare(
        `UPDATE model_providers SET key_health = 'rejected', key_error = ?, key_health_at = ? WHERE endpoint LIKE 'http://127.0.0.1:%'`,
      ).run(keyError, Date.now())
      db.prepare('UPDATE model_profiles SET last_error = ?').run(keyError)
    })
    for (const viewport of [
      { width: 1280, height: 720 },
      { width: 1440, height: 900 },
    ]) {
      await page.setViewportSize(viewport)
      await openSettings(page)
      const providerRow = page
        .getByRole('table', { name: 'Model providers' })
        .locator('tbody tr')
        .filter({ hasText: 'Model one' })
      await providerRow.getByText('Key rejected').waitFor({ state: 'visible' })
      await providerRow.getByText(keyError).waitFor({ state: 'visible' })
      const models = page.getByRole('table', { name: 'Configured model profiles' })
      assert.equal(
        await models.getByText(keyError).count(),
        0,
        'the key error is not repeated on each model',
      )
      assert.equal(await models.locator('[data-slot=profile-provider-key]').count(), 2)
      await assertLayoutGates(page, {
        cta: page.getByRole('button', { name: 'Add model profile' }).first(),
        label: `settings ${viewport.width}`,
      })
      await page.getByRole('heading', { name: 'Providers', level: 2 }).scrollIntoViewIfNeeded()
      await capture(page, `settings-${viewport.width}`)
    }
    assert.deepEqual(pageErrors, [], 'no uncaught page errors')
  })
})
