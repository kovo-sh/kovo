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
 * - "Create a key with OpenRouter" makes and saves a key from the add dialog and the model sheet, against a stand-in for
 *   openrouter.ai: said no, closed tab, came back twice; the key is in no answer to the browser and no log;
 * - DeepInfra, Fireworks, Together and Parasail, against a stand-in for all, take a name and a key and nothing else; the sheet shows
 *   the price of the place the model runs in, offers the United States where the provider has it, and says who is not tested;
 * - the model sheet says how many hosts the choices of prompt storage and region leave, and the table shows them;
 * - key inputs are not password fields, so browsers do not offer to save the key as a site password;
 * - no key is ever echoed into the DOM.
 *
 * Set `KOVO_CAPTURE_PROVIDER_KEYS_SHOTS_DIR=<dir>` to capture 1280×720 / 1440×900 light + dark screenshots.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import { createServer } from 'node:http'
import type { Server } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, before, describe, it } from 'node:test'
import type { Browser, BrowserContext, Locator, Page } from '@playwright/test'
import { DEFAULT_PROVIDER } from '../../src/domain.ts'
import { installHydrationLatch, waitHydratedAndSettled } from '../helpers/hydration-latch.ts'
import { spawnKovoServer } from '../helpers/kovo-server.ts'
import type { KovoServerProcess } from '../helpers/kovo-server.ts'
import { startNamedProviderStandIn } from '../helpers/named-provider-stand-in.ts'
import { startOpenRouterStandIn, type OpenRouterStandIn } from '../helpers/openrouter-stand-in.ts'
import { assertLayoutGates, settleUi } from './_gates.ts'
import { ensureUiBuilt, launchBesideBoot, resolveSharedChromium } from './shared-browser-fixture.ts'

const { serverFnId } = await import(
  new URL('../../packages/cli/src/wire.mjs', import.meta.url).href
)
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

const KEY_NAMED = `named-${randomUUID().replace(/-/g, '')}`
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

const KEY_MADE = `sk-or-v1-made-${randomUUID().replace(/-/g, '')}`

/** OpenRouter's own page, as far as the user sees it: yes or no. */
function openRouterPage(standIn: OpenRouterStandIn, authUrl: string): string {
  const link = (url: string, text: string) =>
    `<p><a href="${url.replaceAll('&', '&amp;')}">${text}</a></p>`
  return (
    '<!doctype html><title>OpenRouter</title>' +
    link(standIn.approve(authUrl), 'Authorize') +
    link(standIn.refuse(authUrl), 'Cancel')
  )
}

async function bootKovo(openRouterPort: number, namedProvidersPort: number): Promise<Booted> {
  const dataDir = await mkdtemp(join(tmpdir(), 'kovo-provider-keys-ui-'))
  try {
    const server = await spawnKovoServer({
      dataDir,
      env: {
        KOVO_ALLOW_LOCAL_MODEL: '1',
        KOVO_OFFLINE: '',
        KOVO_PUBLIC_ORIGIN: '',
        KOVO_TEST_OPENROUTER_PORT: String(openRouterPort),
        KOVO_TEST_NAMED_PROVIDERS_PORT: String(namedProvidersPort),
      },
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
  let openRouter: OpenRouterStandIn | undefined
  let namedProviders: Awaited<ReturnType<typeof startNamedProviderStandIn>> | undefined
  let browser: Browser | undefined
  let context: BrowserContext | undefined
  let page: Page | undefined
  const pageErrors: string[] = []
  /** Every text answer the browser got, read as it came. */
  const answers: Array<Promise<string>> = []

  before(async () => {
    const chromium = await resolveSharedChromium()
    if (!chromium) {
      skipReason = 'Playwright or Chromium binary unavailable in this environment'
      return
    }
    ensureUiBuilt()
    mock = await startMockProvider()
    const host = (tag: string, name: string, prompt: string, storesPrompts = false) => ({
      tag,
      name,
      prompt,
      completion: '0.0000012',
      storesPrompts,
    })
    openRouter = await startOpenRouterStandIn({
      key: KEY_MADE,
      model: DEFAULT_PROVIDER.model,
      hosts: [
        host('host-a', 'Host A', '0.0000003'),
        host('host-b/fp8/us', 'Host B', '0.00000015'),
        host('host-c/us', 'Host C', '0.00000005', true),
      ],
      modelReply: responsesSseToolCall(),
    })
    const { port } = openRouter
    namedProviders = await startNamedProviderStandIn({})
    const { port: namedPort } = namedProviders
    const launched = await launchBesideBoot(
      chromium,
      () => bootKovo(port, namedPort),
      async b => {
        await b.server.stop()
        await rm(b.dataDir, { recursive: true, force: true })
      },
    )
    browser = launched.browser
    booted = launched.booted
    context = await browser.newContext({ viewport: { width: 1280, height: 720 } })
    await installHydrationLatch(context)
    const standIn = openRouter
    await context.route('https://openrouter.ai/**', route =>
      route.fulfill({
        contentType: 'text/html',
        body: openRouterPage(standIn, route.request().url()),
      }),
    )
    context.on('response', response => answers.push(response.text().catch(() => '')))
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
    await openRouter?.close()
    await namedProviders?.close()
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
    for (const key of [KEY_A, KEY_B, KEY_SPARE, KEY_MADE, KEY_NAMED])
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

  it('rotates the provider key for every model, also one a power cut emptied; Remove stays disabled while models use it', async t => {
    if (skipReason || !page || !booted) return t.skip(skipReason ?? 'browser setup unavailable')
    const [emptied] = providerRows(booted.dataDir)
    assert.ok(emptied)
    writeFileSync(join(booted.dataDir, 'credentials', emptied.credentialId), '')
    const row = page.getByRole('table', { name: 'Model providers' }).locator('tbody tr').first()
    for (const [width, height] of [
      [1440, 900],
      [1280, 720],
    ] as const) {
      await page.setViewportSize({ width, height })
      await openSettings(page)
      await row.getByText('Key missing').waitFor({ state: 'visible' })
      await row
        .getByText('Enter it again in Settings', { exact: false })
        .waitFor({ state: 'visible' })
      await capture(page, `key-missing-${width}`)
    }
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
    await row.getByText('Key saved').waitFor({ state: 'visible' })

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
    await add.locator('select[name="known"]').selectOption({ label: 'Another address…' })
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
    await add.locator('select[name="known"]').selectOption({ label: 'Another address…' })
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

  /** Clicks the button and returns OpenRouter's page in its new tab. */
  async function openSignIn(p: Page, from: Locator): Promise<Page> {
    const opened = p.waitForEvent('popup')
    await from.getByRole('button', { name: /^Create a key with OpenRouter/ }).click()
    const tab = await opened
    await tab.getByRole('link', { name: 'Authorize' }).waitFor({ state: 'visible' })
    return tab
  }

  const keyOnDisk = (providerId: string) => {
    const { credentialId } = providerRows(booted!.dataDir).find(row => row.id === providerId)!
    return readFileSync(join(booted!.dataDir, 'credentials', credentialId), 'utf8').trim()
  }

  it('creates a key with OpenRouter: said no, closed the tab, said yes, came back twice', async t => {
    if (skipReason || !page || !booted || !openRouter)
      return t.skip(skipReason ?? 'browser setup unavailable')
    withSqlite(booted.dataDir, db =>
      db.prepare(`DELETE FROM model_providers WHERE endpoint LIKE 'https://openrouter.ai/%'`).run(),
    )
    await openSettings(page)
    await page.getByRole('button', { name: 'Add provider' }).click()
    const add = page.getByRole('dialog').filter({ hasText: 'Add provider' })
    await add.waitFor({ state: 'visible' })
    assert.deepEqual(await add.locator('select[name="known"] option').allTextContents(), [
      'OpenRouter',
      'DeepInfra',
      'Fireworks',
      'Together',
      'Parasail',
      'Another address…',
    ])
    const untested = add.getByTestId('known-provider-untested')
    assert.equal(await untested.count(), 0, 'OpenRouter is tested')
    assert.equal(await add.locator('input[name="endpoint"]').count(), 0, 'no address to type')
    await capture(page, 'add-openrouter')

    const refused = await openSignIn(page, add)
    await refused.getByRole('link', { name: 'Cancel' }).click()
    await refused.getByRole('heading', { name: 'No key was made' }).waitFor()
    await refused.close()
    await add.getByRole('alert').filter({ hasText: 'without a key' }).waitFor()

    const closed = await openSignIn(page, add)
    await closed.close()
    const opened = page.waitForEvent('popup')
    await add.getByRole('link', { name: 'Open it again' }).click()
    const tab = await opened
    await tab.getByRole('link', { name: 'Authorize' }).click()
    await tab.getByRole('heading', { name: 'Kovo has your OpenRouter key' }).waitFor()
    assert.equal(new URL(tab.url()).hostname, 'localhost', 'the dashboard itself is on 127.0.0.1')
    await capture(tab, 'returned')
    await tab.reload()
    await tab.getByRole('heading', { name: 'Kovo has your OpenRouter key' }).waitFor()
    await tab.close()

    await add.waitFor({ state: 'hidden', timeout: 15_000 })
    await page.getByText('Provider OpenRouter added.', { exact: false }).waitFor()
    const saved = providerRows(booted.dataDir).filter(row => row.name === 'OpenRouter')
    assert.equal(saved.length, 1)
    assert.equal(keyOnDisk(saved[0]!.id), KEY_MADE)
    assert.deepEqual(openRouter.exchanges, [200], 'the code was exchanged once')
    await assertNoKeyInDom(page)
  })

  it('model sheet: a new key from OpenRouter, and who may run the model', async t => {
    if (skipReason || !page || !booted || !openRouter)
      return t.skip(skipReason ?? 'browser setup unavailable')
    const [provider] = providerRows(booted.dataDir).filter(row => row.name === 'OpenRouter')
    assert.ok(provider)
    writeFileSync(join(booted.dataDir, 'credentials', provider.credentialId), KEY_SPARE)
    await openSettings(page)
    await page.getByRole('button', { name: 'Add model profile' }).first().click()
    const sheet = page.getByRole('dialog').filter({ hasText: 'Add model profile' })
    await sheet.waitFor({ state: 'visible', timeout: 10_000 })
    await sheet.getByRole('button', { name: 'Use a different API key' }).click()
    await capture(page, 'sheet-new-key')
    const listAddress = `**/${serverFnId('listProviders', 'src/actions.ts')}*`
    await page.route(listAddress, route => route.abort())
    const tab = await openSignIn(page, sheet)
    await tab.getByRole('link', { name: 'Authorize' }).click()
    await tab.getByRole('heading', { name: 'Kovo has your OpenRouter key' }).waitFor()
    await tab.close()
    // The key is saved by now, and the page cannot read the list of providers.
    await sheet
      .getByRole('alert')
      .filter({ hasText: 'The key is saved, but Kovo could not' })
      .waitFor()
    const create = sheet.getByRole('button', { name: /^Create a key with OpenRouter/ })
    assert.equal(await create.isDisabled(), true, 'nobody makes a second key')
    for (const [width, height] of [
      [1440, 900],
      [1280, 720],
    ] as const) {
      await page.setViewportSize({ width, height })
      const overflow = await sheet.evaluate(el => el.scrollWidth - el.clientWidth)
      assert.ok(overflow <= 1, `the sheet fits ${width}px (${overflow}px over)`)
      await capture(page, `sheet-list-not-read-${width}`)
    }
    const exchanged = openRouter.exchanges.length
    await page.unroute(listAddress)
    await sheet.getByRole('button', { name: 'Read the list again' }).click()
    await sheet.getByText('OpenRouter made a key and Kovo saved it.', { exact: false }).waitFor()
    assert.equal(openRouter.exchanges.length, exchanged, 'only the reading was tried again')
    await sheet.getByTestId('model-provider-summary').waitFor()
    assert.equal(keyOnDisk(provider.id), KEY_MADE, 'it replaced the key of the saved provider')

    const left = sheet.getByTestId('hosts-left')
    const region = sheet.getByLabel('Where the model runs')
    const stores = sheet.getByRole('checkbox', { name: 'Hosts that store prompts' })
    const says = (text: string) => left.filter({ hasText: text }).waitFor({ timeout: 5_000 })
    await says('2 hosts left · $0.15 to $0.30 in, $1.20 out per 1M tokens')
    assert.equal(await stores.getAttribute('aria-checked'), 'false')
    await region.selectOption({ label: 'European Union' })
    await says('No host is left')
    await capture(page, 'sheet-no-host')
    await region.selectOption({ label: 'United States' })
    await says('1 host left')
    await stores.focus()
    await page.keyboard.press('Space')
    await sheet.getByTestId('stores-prompts-meaning').waitFor()
    await says('2 hosts left')

    for (const [width, height, name] of [
      [1280, 720, 'sheet-hosts'],
      [1440, 900, 'sheet-hosts-1440'],
      [390, 844, 'sheet-hosts-phone'],
    ] as const) {
      await page.setViewportSize({ width, height })
      await left.scrollIntoViewIfNeeded()
      const overflow = await sheet.evaluate(el => el.scrollWidth - el.clientWidth)
      assert.ok(overflow <= 1, `the sheet fits ${width}px (${overflow}px over)`)
      const save = await sheet.getByRole('button', { name: 'Save model' }).boundingBox()
      assert.ok(save && save.y + save.height <= height + 1 && save.x + save.width <= width + 1)
      const customize = await sheet.getByRole('button', { name: /^Customize/ }).boundingBox()
      assert.ok(customize && customize.height >= 24, 'a tall sheet scrolls, it squeezes nothing')
      await capture(page, name)
    }
    await page.setViewportSize({ width: 1280, height: 720 })

    await sheet.getByRole('button', { name: 'Save model', exact: true }).click()
    await sheet.waitFor({ state: 'hidden', timeout: 20_000 })
    const notes = page.getByTestId('profile-host-choice')
    await notes.first().waitFor()
    assert.deepEqual(await notes.allTextContents(), [
      'Hosts may store prompts',
      'United States only',
    ])
    await capture(page, 'table-hosts')
    // Editing shows what is stored, and the profile goes: the next case counts the models left.
    const row = page
      .locator('tr[data-profile-id]')
      .filter({ has: page.getByTestId('profile-host-choice') })
    await row.getByRole('button', { name: 'Edit' }).click()
    const edit = page.getByRole('dialog').filter({ hasText: 'Edit profile' })
    await edit.getByTestId('hosts-left').filter({ hasText: '2 hosts left' }).waitFor()
    assert.equal(await edit.getByLabel('Where the model runs').inputValue(), 'us')
    await page.keyboard.press('Escape')
    await edit.waitFor({ state: 'hidden' })
    await row.getByRole('button', { name: 'Delete' }).click()
    await page.getByRole('alertdialog').getByRole('button', { name: 'Delete profile' }).click()
    await row.waitFor({ state: 'detached' })
  })

  it('DeepInfra, Fireworks, Together and Parasail: a name and a key, the price of the place, the United States', async t => {
    if (skipReason || !page || !booted || !namedProviders)
      return t.skip(skipReason ?? 'browser setup unavailable')
    const { calls } = namedProviders
    await openSettings(page)
    await page.getByRole('button', { name: 'Add provider' }).click()
    const add = page.getByRole('dialog').filter({ hasText: 'Add provider' })
    await add.waitFor({ state: 'visible' })
    const fits = async (dialog: Locator, width: number, height: number) => {
      const overflow = await dialog.evaluate(el => el.scrollWidth - el.clientWidth)
      assert.ok(overflow <= 1, `the dialog fits ${width}px (${overflow}px over)`)
      const cutOff = await dialog
        .getByTestId('known-provider-summary')
        .locator('[data-slot="badge-label"]')
        .evaluateAll(els =>
          els.filter(el => el.scrollWidth > el.clientWidth).map(el => el.textContent),
        )
      assert.deepEqual(cutOff, [], `names are shown whole at ${width}px`)
      const save = await dialog
        .getByRole('button', { name: /^Save (model|provider)$/ })
        .boundingBox()
      assert.ok(save && save.y + save.height <= height + 1 && save.x + save.width <= width + 1)
    }
    const sizes = [
      [1280, 720, ''],
      [1440, 900, '-1440'],
      [390, 844, '-phone'],
    ] as const
    for (const [name, keysUrl, price] of [
      ['Fireworks', 'https://app.fireworks.ai/settings/users/api-keys', '$0.30 in, $0.006 cached'],
      ['Together', 'https://api.together.ai/settings/api-keys', '$0.30 in, $0.006 cached'],
      ['Parasail', 'https://platform.parasail.io/api-keys', '$0.30 in, $0.006 cached, $1.20 out'],
      [
        'DeepInfra',
        'https://deepinfra.com/dash/api_keys',
        '$0.098 in, $0.00294 cached, $0.294 out',
      ],
    ] as const) {
      await add.locator('select[name="known"]').selectOption({ label: name })
      await add.getByTestId('known-provider-price').filter({ hasText: price }).waitFor()
      const keys = add.getByRole('link', { name: `Your ${name} keys` })
      assert.equal(await keys.getAttribute('href'), keysUrl)
      await add.getByRole('link', { name: `${name} on prompt storage` }).waitFor()
      assert.equal(await add.locator('input').count(), 1, 'only the key is asked for')
      const charges = await add.getByTestId('known-provider-card-charges').allTextContents()
      assert.equal(charges.length, name === 'Parasail' ? 1 : 0)
      for (const text of charges) assert.match(text, /25 dollars at once\. When 5 dollars are left/)
      const untested = add.getByTestId('known-provider-untested')
      assert.equal(
        await untested.textContent(),
        'Not fully tested with this provider yet. If something does not work, please report it.',
      )
      const report = untested.getByRole('link', { name: 'report it' })
      assert.equal(await report.getAttribute('href'), 'https://github.com/kovo-sh/kovo/issues')
      for (const [width, height, size] of sizes) {
        await page.setViewportSize({ width, height })
        await fits(add, width, height)
        await capture(page, `add-${name.toLowerCase()}${size}`)
      }
    }
    await page.setViewportSize({ width: 1280, height: 720 })
    await add.locator('input[name="key"]').fill(KEY_NAMED)
    await add.getByRole('button', { name: 'Save provider' }).click()
    await add.waitFor({ state: 'hidden', timeout: 10_000 })
    await page
      .getByText('Provider DeepInfra added. The provider accepted the key.')
      .waitFor({ state: 'visible' })
    assert.deepEqual(
      calls.splice(0).map(({ route }) => route),
      ['GET /v1/openai/models', 'POST /v1/openai/chat/completions'],
    )

    await page.getByRole('button', { name: 'Add model profile' }).first().click()
    const sheet = page.getByRole('dialog').filter({ hasText: 'Add model profile' })
    await sheet.waitFor({ state: 'visible', timeout: 10_000 })
    const known = sheet.locator('select[name="known"]')
    const region = sheet.getByLabel('Where the model runs')
    await known.selectOption({ label: 'DeepInfra' })
    await sheet.getByTestId('model-provider-summary').waitFor()
    assert.equal(await region.count(), 0, 'DeepInfra has no choice of region, so none is shown')
    await known.selectOption({ label: 'Parasail' })
    await sheet.getByText('api.parasail.io/v1').waitFor()
    assert.equal(await region.count(), 0, 'nor has Parasail')
    await known.selectOption({ label: 'Together' })
    await region.selectOption({ label: 'United States' })
    await sheet.getByText('us-api.together.ai/v1').waitFor()
    await sheet.getByTestId('known-provider-price').filter({ hasText: '$0.375 in' }).waitFor()
    await sheet.getByTestId('known-provider-untested').waitFor()
    await capture(page, 'sheet-together-us')
    await known.selectOption({ label: 'Fireworks' })
    assert.deepEqual(await region.locator('option').allTextContents(), [
      'Anywhere',
      'United States',
    ])
    const inputPrice = sheet.locator('input[name="inputCostPerMtok"]')
    assert.equal(await inputPrice.inputValue(), '0.3')
    await region.selectOption({ label: 'United States' })
    await sheet.getByText('us.api.fireworks.ai/inference/v1').waitFor()
    await sheet.getByTestId('known-provider-price').filter({ hasText: '$0.45 in' }).waitFor()
    assert.equal(await inputPrice.inputValue(), '0.45')
    for (const [width, height, size] of sizes) {
      await page.setViewportSize({ width, height })
      await fits(sheet, width, height)
      await capture(page, `sheet-fireworks-us${size}`)
    }
    await page.setViewportSize({ width: 1280, height: 720 })
    await sheet.locator('input[name="key"]').fill(KEY_NAMED)
    await sheet.getByRole('button', { name: 'Save model', exact: true }).click()
    await sheet.waitFor({ state: 'hidden', timeout: 20_000 })
    assert.equal(calls[0]?.host, 'us.api.fireworks.ai')
    const row = page
      .locator('tr[data-profile-id]')
      .filter({ hasText: 'Fireworks DeepSeek V4.1 Flash' })
    await row.getByText('United States only').waitFor()

    // Editing: back to anywhere takes the lower price along.
    await row.getByRole('button', { name: 'Edit' }).click()
    const edit = page.getByRole('dialog').filter({ hasText: 'Edit profile' })
    await edit.getByLabel('Where the model runs').selectOption({ label: 'Anywhere' })
    const outputPrice = edit.locator('input[name="outputCostPerMtok"]')
    assert.equal(await outputPrice.inputValue(), '1.2')

    // Another provider, picked or typed: the prices of the previous one go, a typed one stays.
    const cachedPrice = edit.locator('input[name="cachedInputCostPerMtok"]')
    const picker = edit.getByTestId('model-provider-select')
    const stored = await picker.inputValue()
    const storedModel = await edit.locator('input[name="model"]').inputValue()
    assert.notEqual(await cachedPrice.inputValue(), '')
    await picker.selectOption({ label: 'DeepInfra · api.deepinfra.com/v1/openai' })
    assert.equal(await outputPrice.inputValue(), '', 'DeepInfra lists no price for this model ID')
    await edit.locator('input[name="model"]').fill('deepseek-ai/DeepSeek-V4.1-Flash-1017')
    assert.equal(await outputPrice.inputValue(), '0.294')
    await outputPrice.fill('7')
    await picker.selectOption({ label: 'Add a new provider…' })
    await edit.locator('input[name="endpoint"]').fill('https://api.together.ai/v1')
    assert.equal(await cachedPrice.inputValue(), '0.0075', 'the profile runs in the US')
    assert.equal(await outputPrice.inputValue(), '7', 'a typed price is never replaced')
    await edit.locator('input[name="endpoint"]').fill('https://api.example.test/v1')
    assert.equal(await cachedPrice.inputValue(), '')
    await picker.selectOption(stored)
    await edit.locator('input[name="model"]').fill(storedModel)
    assert.notEqual(await cachedPrice.inputValue(), '', 'back where it was, its own prices return')
    await page.keyboard.press('Escape')
    await edit.waitFor({ state: 'hidden' })
    await assertNoKeyInDom(page)
    // The next cases count the models and providers left.
    await row.getByRole('button', { name: 'Delete' }).click()
    await page.getByRole('alertdialog').getByRole('button', { name: 'Delete profile' }).click()
    await row.waitFor({ state: 'detached' })
  })

  it('the key made with OpenRouter was in no answer to the browser and no log', async t => {
    if (skipReason || !booted) return t.skip(skipReason ?? 'browser setup unavailable')
    const texts = await Promise.all(answers)
    assert.ok(texts.some(text => text.includes('Kovo has your OpenRouter key')))
    assert.equal(texts.filter(text => text.includes(KEY_MADE)).length, 0)
    assert.equal(booted.server.output().includes(KEY_MADE), false)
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

  it('a click on Edit works when the page wakes up a minute later in another time zone', async t => {
    if (skipReason || !browser || !booted || !context)
      return t.skip(skipReason ?? 'browser setup unavailable')
    // One label counts minutes; the other is a date that is already the next day in the browser's zone (UTC+14).
    withSqlite(booted.dataDir, db => {
      const set = db.prepare('UPDATE model_profiles SET updated_at = ? WHERE name = ?')
      set.run(Date.now() - 5 * 60_000, 'Model one')
      set.run(Date.UTC(2026, 5, 10, 12), 'Model two')
    })
    const late = await browser.newContext({
      viewport: { width: 1280, height: 720 },
      timezoneId: 'Pacific/Kiritimati',
      storageState: await context.storageState(),
    })
    try {
      await installHydrationLatch(late)
      const p = await late.newPage()
      const errors: string[] = []
      p.on('pageerror', err => errors.push(err.message))
      p.on('console', msg => {
        if (msg.type() === 'error') errors.push(msg.text())
      })
      await p.clock.install({ time: Date.now() + 60_000 })
      // Hold the scripts until the test has the button the server drew.
      const drawn = Promise.withResolvers<void>()
      await p.route('**/assets/*.js', async route => {
        await drawn.promise
        await route.continue()
      })
      await p.goto(`${booted.server.origin}/settings`, { waitUntil: 'commit' })
      const row = p.getByRole('row').filter({ hasText: 'Model one' }).filter({ hasText: 'Updated' })
      await row.getByText('Updated 5 minutes ago').waitFor({ state: 'visible' })
      const edit = await row.getByRole('button', { name: /^Edit/ }).elementHandle()
      drawn.resolve()
      await waitHydratedAndSettled(p)
      assert.deepEqual(
        errors.filter(e => /418|hydrat/i.test(e)),
        [],
      )
      await edit!.click()
      await p
        .getByRole('dialog')
        .filter({ hasText: 'Edit profile · Model one' })
        .waitFor({ state: 'visible' })
    } finally {
      await late.close()
    }
  })
})
