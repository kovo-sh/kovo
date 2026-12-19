/**
 * N-persona typed access list (Test accounts tab).
 *
 * Drives the freshly built bundle served by a hermetic `scripts/serve.ts` (temp KOVO_DATA_DIR seeded
 * through the real Store API + vault) with six personas: five typed non-English accounts across three
 * tenants and one untyped `support_admin_free`. Checks, at 1280×720 and 1440×900 in light and dark:
 * - every persona row renders with its typed tier and tenant badge; the untyped account shows
 *   "Untyped" plus the gap hint and never "Elevated" (label/handle text never elevates);
 * - the access summary strip, the persona list, and the edit modal have zero horizontal overflow, no
 *   clipped text, and no `null` / `undefined` copy; the Save CTA sits inside the 1280×720 viewport;
 * - typing `support_admin_free` as Admin with a tenant flips its row to "Elevated" with no gap, and the
 *   value persists across a reload and a fresh browser context;
 * - no credential value ever reaches the DOM or a response body.
 *
 * Set `KOVO_UI_SHOTS_DIR=<dir>` to write visual-QA screenshots (list-1280-light.png, …, modal-1440-dark.png).
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdirSync } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import type { Browser, BrowserContext, Locator, Page } from '@playwright/test'
import { HARDENED_NODE_FLAGS, spawnKovoServer } from '../helpers/kovo-server.ts'
import type { KovoServerProcess } from '../helpers/kovo-server.ts'
import { assertLayoutGates } from './_gates.ts'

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
  for (const modName of ['@playwright/test', 'playwright-core'] as const) {
    let pw: PlaywrightModule | null = null
    try {
      const loaded = (await import(modName)) as Partial<PlaywrightModule>
      if (loaded.chromium && typeof loaded.chromium.launch === 'function')
        pw = loaded as PlaywrightModule
    } catch {
      continue
    }
    if (!pw) continue
    let bundled = ''
    try {
      bundled = pw.chromium.executablePath()
    } catch {
      bundled = ''
    }
    if (bundled && existsSync(bundled)) return { pw, executablePath: bundled }
    const system = SYSTEM_CHROMIUM.find(candidate => existsSync(candidate))
    if (system) return { pw, executablePath: system }
  }
  return null
}

interface KovoServer {
  origin: string
  cookies: { name: string; value: string }[]
  stop(): Promise<void>
}

async function startKovo(dataDir: string): Promise<KovoServer> {
  let server: KovoServerProcess
  try {
    server = await spawnKovoServer({
      dataDir,
      nodeArgs: [...HARDENED_NODE_FLAGS],
      env: { KOVO_OFFLINE: '', KOVO_PUBLIC_ORIGIN: '' },
    })
  } catch (error) {
    await rm(dataDir, { recursive: true, force: true })
    throw error
  }
  const stop = async () => {
    await server.stop()
    await rm(dataDir, { recursive: true, force: true })
  }
  const secret = await server.readBootstrapSecret().catch(() => '')
  if (!secret) {
    await stop()
    throw new Error('bootstrap secret was not written')
  }
  const res = await fetch(`${server.origin}/?bootstrap=${encodeURIComponent(secret)}`, {
    redirect: 'manual',
  })
  const cookies = res.headers.getSetCookie().map(raw => {
    const [pair] = raw.split(';')
    const eq = pair!.indexOf('=')
    return { name: pair!.slice(0, eq).trim(), value: pair!.slice(eq + 1).trim() }
  })
  assert.ok(cookies.length > 0, 'bootstrap must set a session cookie')
  return { origin: server.origin, cookies, stop }
}

/** Seeded credential token: every persona secret embeds it, so it may never surface in the DOM or a response. */
const SECRET_TOKEN = `qa-seeded-${randomUUID()}`

type Privilege = 'viewer' | 'member' | 'admin' | 'owner'
interface SeedPersona {
  handle: string
  roleLabel: string
  privilege: Privilege | null
  tenantRef: string | null
  /** Expected `[data-persona-tier]` badge. */
  tier: string
}

const UNTYPED_HANDLE = 'support_admin_free'
const EDITED_TENANT = 'ベータ'

/** N > 3 personas: five typed non-English accounts across three tenants, plus one untyped account. */
const PERSONAS: readonly SeedPersona[] = [
  {
    handle: 'lectora_es',
    roleLabel: 'Lectora de facturación',
    privilege: 'viewer',
    tenantRef: 'acmé',
    tier: 'Viewer',
  },
  {
    handle: 'mitglied_de',
    roleLabel: 'Mitglied der Buchhaltung',
    privilege: 'member',
    tenantRef: 'acmé',
    tier: 'Member',
  },
  {
    handle: 'proprietaire_fr',
    roleLabel: "Propriétaire de l'espace",
    privilege: 'owner',
    tenantRef: 'acmé',
    tier: 'Elevated',
  },
  {
    handle: 'kanrisha_ja',
    roleLabel: '管理者アカウント',
    privilege: 'admin',
    tenantRef: 'ベータ',
    tier: 'Elevated',
  },
  {
    handle: 'vladelets_ru',
    roleLabel: 'Владелец пространства',
    privilege: 'owner',
    tenantRef: 'гамма',
    tier: 'Elevated',
  },
  {
    // Label and handle both say "admin": neither may elevate an untyped account.
    handle: UNTYPED_HANDLE,
    roleLabel: 'Support admin (free plan)',
    privilege: null,
    tenantRef: null,
    tier: 'Untyped',
  },
]

interface SeedIds {
  /** Read-only geometry project (all viewport/theme contexts render it concurrently). */
  matrix: string
  /** Save-flow project: the untyped persona is typed and persisted here. */
  flow: string
}

async function seedWorkspace(dataDir: string): Promise<SeedIds> {
  const { Store } = await import('../../src/server/store.ts')
  const { createProjectPersona } = await import('../../src/server/boundary/custody/vault.ts')
  const s = new Store(dataDir)
  const mk = (name: string) =>
    s.createProject({
      requestId: randomUUID(),
      name,
      seeds: ['https://app.example.com'],
      environment: 'public',
      includeSubdomains: false,
    } as never)
  try {
    const matrix = mk('Typed access matrix geometry')
    const flow = mk('Typed access matrix save flow')
    for (const projectId of [matrix.id, flow.id]) {
      for (const p of PERSONAS) {
        createProjectPersona(s, {
          requestId: randomUUID(),
          projectId,
          handle: p.handle,
          roleLabel: p.roleLabel,
          ...(p.privilege ? { privilege: p.privilege } : {}),
          ...(p.tenantRef ? { tenantRef: p.tenantRef } : {}),
          originAllowlist: ['https://app.example.com'],
          authKind: 'cookie',
          secret: `session=${SECRET_TOKEN}-${p.handle}`,
          canaryMarkers: [],
        } as never)
      }
    }
    return { matrix: matrix.id, flow: flow.id }
  } finally {
    s.close()
  }
}

type Theme = 'light' | 'dark'
interface Viewport {
  width: number
  height: number
  label: string
}
const VIEWPORTS: readonly Viewport[] = [
  { width: 1280, height: 720, label: '1280' },
  { width: 1440, height: 900, label: '1440' },
]
const THEMES: readonly Theme[] = ['light', 'dark']
const SHOT_DIR = process.env.KOVO_UI_SHOTS_DIR?.trim() || ''

const SUMMARY = '[data-slot=persona-access-summary]'
const LIST = 'section[aria-label="Test accounts"] div.border-t'
const ROWS = `${LIST} > div.border-b`
const NULLISH = /\bnull\b|\bundefined\b/

async function newContext(
  browser: Browser,
  server: KovoServer,
  vp: Viewport,
  theme: Theme,
): Promise<BrowserContext> {
  const ctx = await browser.newContext({
    viewport: { width: vp.width, height: vp.height },
    colorScheme: theme,
  })
  const url = new URL(server.origin)
  await ctx.addCookies(server.cookies.map(c => ({ ...c, domain: url.hostname, path: '/' })))
  await ctx.addInitScript(t => {
    try {
      localStorage.setItem('kovo-appearance', t)
    } catch {
      /* storage unavailable: theme falls back to colorScheme */
    }
  }, theme)
  return ctx
}

async function shot(page: Page, name: string): Promise<void> {
  if (!SHOT_DIR) return
  mkdirSync(SHOT_DIR, { recursive: true })
  await delay(220) // let enter transitions settle
  await page.screenshot({ path: join(SHOT_DIR, `${name}.png`) })
}

async function waitForList(page: Page): Promise<void> {
  await page.locator(SUMMARY).waitFor({ state: 'visible', timeout: 15_000 })
  await page.waitForLoadState('networkidle').catch(() => {})
  await page.evaluate(() => document.fonts?.ready).catch(() => {})
}

async function openPersonas(page: Page, server: KovoServer, projectId: string): Promise<void> {
  await page.goto(`${server.origin}/projects/${projectId}?tab=personas`, {
    waitUntil: 'domcontentloaded',
  })
  await waitForList(page)
}

function personaRow(page: Page, handle: string): Locator {
  return page.locator(ROWS).filter({ has: page.locator(`strong[title="${handle}"]`) })
}

/** Elements matching `selector` whose content overflows horizontally. */
async function horizontalOverflow(page: Page, selector: string): Promise<string[]> {
  return page.$$eval(selector, els =>
    els
      .filter(el => el.getClientRects().length > 0 && el.scrollWidth > el.clientWidth + 1)
      .map(
        el =>
          `${el.getAttribute('data-slot') ?? el.tagName.toLowerCase()} "${(el.textContent ?? '').trim().slice(0, 30)}" ${el.scrollWidth}>${el.clientWidth}`,
      ),
  )
}

/** Elements whose text is clipped vertically. */
async function clippedBoxes(page: Page, selector: string): Promise<string[]> {
  return page.$$eval(selector, els =>
    els
      .filter(el => el.getClientRects().length > 0 && el.scrollHeight > el.clientHeight + 2)
      .map(
        el =>
          `${el.getAttribute('data-slot') ?? el.tagName.toLowerCase()} "${(el.textContent ?? '').trim().slice(0, 30)}"`,
      ),
  )
}

/** Badges / buttons inside each `selector` root whose boxes intersect a sibling control. */
async function overlappingControls(page: Page, selector: string): Promise<string[]> {
  return page.$$eval(selector, roots =>
    roots.flatMap(root => {
      const boxes = [...root.querySelectorAll('button, [data-slot=badge]')]
        .filter(el => el.getClientRects().length > 0)
        .map(el => ({
          text: (el.textContent ?? '').trim().slice(0, 20),
          r: el.getBoundingClientRect(),
        }))
      const hits: string[] = []
      for (let i = 0; i < boxes.length; i += 1) {
        for (let j = i + 1; j < boxes.length; j += 1) {
          const a = boxes[i]!.r
          const b = boxes[j]!.r
          const overlap =
            a.left < b.right - 1 &&
            b.left < a.right - 1 &&
            a.top < b.bottom - 1 &&
            b.top < a.bottom - 1
          if (overlap) hits.push(`${boxes[i]!.text} x ${boxes[j]!.text}`)
        }
      }
      return hits
    }),
  )
}

async function domHtml(page: Page): Promise<string> {
  return page.evaluate(() => document.documentElement.outerHTML)
}

/** Every seeded persona row renders its expected tier, tenant, and gap hint. */
async function assertRows(
  page: Page,
  ctx: string,
  expected: readonly SeedPersona[],
): Promise<void> {
  assert.equal(await page.locator(ROWS).count(), expected.length, `${ctx}: one row per persona`)
  for (const p of expected) {
    const row = personaRow(page, p.handle)
    assert.equal(await row.count(), 1, `${ctx}: ${p.handle} row`)
    await row.scrollIntoViewIfNeeded()
    assert.ok(await row.isVisible(), `${ctx}: ${p.handle} row visible`)
    assert.match(
      await row.innerText(),
      new RegExp(escapeRe(p.roleLabel)),
      `${ctx}: ${p.handle} label`,
    )
    const tier = row.locator('[data-persona-tier]')
    assert.equal(await tier.getAttribute('data-persona-tier'), p.tier, `${ctx}: ${p.handle} tier`)
    assert.equal((await tier.innerText()).trim(), p.tier, `${ctx}: ${p.handle} tier text`)
    const tenant = row.locator('[data-persona-tenant]')
    assert.equal(
      (await tenant.innerText()).trim(),
      p.tenantRef ?? 'No tenant',
      `${ctx}: ${p.handle} tenant`,
    )
    const gap = row.locator('[data-slot=persona-access-gap]')
    if (p.tier === 'Untyped') {
      assert.equal(await gap.count(), 1, `${ctx}: ${p.handle} gap hint`)
      assert.match(await gap.innerText(), /Set a privilege tier/, `${ctx}: ${p.handle} gap copy`)
      assert.doesNotMatch(await row.innerText(), /Elevated/, `${ctx}: untyped never Elevated`)
    } else {
      assert.equal(await gap.count(), 0, `${ctx}: ${p.handle} has no gap`)
    }
  }
}

function escapeRe(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

/** Summary + list geometry: no horizontal overflow, no clipping, no overlapping badges, no nullish copy. */
async function assertListGeometry(page: Page, ctx: string): Promise<void> {
  assert.deepEqual(
    await horizontalOverflow(page, `${SUMMARY}, ${SUMMARY} *`),
    [],
    `${ctx}: summary overflow`,
  )
  assert.deepEqual(
    await horizontalOverflow(page, `${LIST}, ${ROWS}, ${ROWS} > div, ${ROWS} [data-slot=badge]`),
    [],
    `${ctx}: persona list overflow`,
  )
  assert.deepEqual(
    await clippedBoxes(
      page,
      `${SUMMARY} [data-slot=badge], ${ROWS} [data-slot=badge], ${ROWS} button`,
    ),
    [],
    `${ctx}: clipped text`,
  )
  assert.deepEqual(await overlappingControls(page, ROWS), [], `${ctx}: row controls overlap`)
  assert.doesNotMatch(await page.locator(SUMMARY).innerText(), NULLISH, `${ctx}: summary copy`)
  assert.doesNotMatch(await page.locator(LIST).innerText(), NULLISH, `${ctx}: list copy`)
  await assertLayoutGates(page, { label: ctx })
}

async function assertReadiness(page: Page, ctx: string): Promise<void> {
  for (const key of ['cross_privilege', 'cross_tenant']) {
    const badge = page.locator(`${SUMMARY} [data-readiness=${key}]`)
    assert.equal(await badge.count(), 1, `${ctx}: ${key} readiness badge`)
    assert.equal(await badge.getAttribute('data-ready'), 'true', `${ctx}: ${key} ready`)
    assert.match(await badge.innerText(), /: ready$/, `${ctx}: ${key} copy`)
  }
}

/** Open Edit on `handle` and wait for step 1 of the modal. */
async function openEdit(page: Page, handle: string): Promise<Locator> {
  await personaRow(page, handle).getByRole('button', { name: 'Edit', exact: true }).click()
  const modal = page.locator('[data-slot=dialog-content]')
  await modal.waitFor({ state: 'visible' })
  await modal.getByLabel('Privilege tier').waitFor({ state: 'visible' })
  return modal
}

/** Step 1 → step 3 keeping the saved auth method; returns the Save CTA. */
async function advanceToSave(modal: Locator): Promise<Locator> {
  await modal.getByRole('button', { name: /Continue/ }).click()
  await modal.getByRole('radiogroup', { name: 'Authentication mode' }).waitFor({ state: 'visible' })
  await modal.getByRole('button', { name: /Continue/ }).click()
  const save = modal.getByRole('button', { name: /Save changes/ })
  await save.waitFor({ state: 'visible' })
  return save
}

async function assertModalGeometry(page: Page, ctx: string): Promise<void> {
  assert.deepEqual(
    await horizontalOverflow(
      page,
      '[data-slot=dialog-content], [data-slot=dialog-body], [data-slot=dialog-content] [data-slot=persona-form] *',
    ),
    [],
    `${ctx}: modal overflow`,
  )
  assert.deepEqual(
    await clippedBoxes(page, '[data-slot=dialog-content] button'),
    [],
    `${ctx}: modal clipping`,
  )
}

describe('N-persona typed access list (Playwright)', { timeout: 600_000 }, () => {
  let skipReason: string | null = null
  let browser: Browser | undefined
  let server: KovoServer | undefined
  let ids: SeedIds | undefined
  const pageErrors: string[] = []

  before(async () => {
    const pwEnv = await loadPlaywright()
    if (!pwEnv) {
      skipReason = 'Playwright/Chromium unavailable'
      return
    }
    if (!existsSync(resolve('build/server/server.js')))
      execFileSync('npm', ['run', 'build'], { stdio: 'pipe' })
    const dataDir = await mkdtemp(join(tmpdir(), 'kovo-ui-persona-access-'))
    ids = await seedWorkspace(dataDir)
    ;[server, browser] = await Promise.all([
      startKovo(dataDir),
      pwEnv.pw.chromium.launch({
        headless: true,
        executablePath: pwEnv.executablePath,
        args: ['--no-sandbox'],
      }),
    ])
  })

  after(async () => {
    await browser?.close().catch(() => {})
    await server?.stop().catch(() => {})
  })

  async function withPage<T>(
    vp: Viewport,
    theme: Theme,
    fn: (page: Page, bodies: string[]) => Promise<T>,
  ): Promise<T> {
    const ctx = await newContext(browser!, server!, vp, theme)
    const page = await ctx.newPage()
    const bodies: string[] = []
    page.on('pageerror', err => pageErrors.push(`${vp.label}/${theme}: ${err.message}`))
    page.on('response', res => {
      if (!res.url().startsWith(server!.origin)) return
      bodies.push('')
      const slot = bodies.length - 1
      res.text().then(
        body => (bodies[slot] = body),
        () => {},
      )
    })
    try {
      return await fn(page, bodies)
    } finally {
      await ctx.close()
    }
  }

  async function assertNoSecretLeak(page: Page, bodies: string[], ctx: string): Promise<void> {
    assert.ok(!(await domHtml(page)).includes(SECRET_TOKEN), `${ctx}: credential in DOM`)
    await delay(100)
    assert.ok(
      !bodies.some(body => body.includes(SECRET_TOKEN)),
      `${ctx}: credential in a response body`,
    )
  }

  it('list + edit modal geometry for N > 3 typed personas at 1280×720 / 1440×900 in light and dark', async t => {
    if (skipReason) return t.skip(skipReason)
    await Promise.all(
      VIEWPORTS.flatMap(vp =>
        THEMES.map(theme =>
          withPage(vp, theme, async (page, bodies) => {
            const ctx = `${vp.label}/${theme}`
            await openPersonas(page, server!, ids!.matrix)
            assert.equal(
              (await page.locator(`${SUMMARY} > span`).first().innerText()).trim(),
              '5 of 6 typed · 3 tenants',
              `${ctx}: summary`,
            )
            await assertReadiness(page, ctx)
            await assertRows(page, ctx, PERSONAS)
            await page.evaluate(() => window.scrollTo(0, 0))
            await assertListGeometry(page, ctx)
            await shot(page, `list-${vp.label}-${theme}`)

            const modal = await openEdit(page, UNTYPED_HANDLE)
            const tierSelect = modal.getByLabel('Privilege tier')
            assert.equal(await tierSelect.inputValue(), '', `${ctx}: untyped persona has no tier`)
            assert.equal(
              (await tierSelect.locator('option[value=""]').innerText()).trim(),
              'Untyped',
              `${ctx}: empty option copy`,
            )
            assert.equal(await modal.locator('input[name=tenantRef]').inputValue(), '')
            await assertModalGeometry(page, `${ctx} step 1`)
            await assertLayoutGates(page, { label: `${ctx} edit modal step 1` })
            await shot(page, `modal-${vp.label}-${theme}`)

            const save = await advanceToSave(modal)
            await assertModalGeometry(page, `${ctx} step 3`)
            await assertLayoutGates(page, {
              label: `${ctx} edit modal step 3`,
              ...(vp.width === 1280 ? { cta: save } : {}),
            })
            if (vp.width === 1280) {
              const box = await save.boundingBox()
              assert.ok(
                box &&
                  box.y >= 0 &&
                  box.x >= 0 &&
                  box.y + box.height <= vp.height &&
                  box.x + box.width <= vp.width,
                `${ctx}: Save CTA inside the viewport`,
              )
            }
            await shot(page, `modal-save-${vp.label}-${theme}`)
            await page.keyboard.press('Escape')
            await modal.waitFor({ state: 'hidden' })
            await assertNoSecretLeak(page, bodies, ctx)
          }),
        ),
      ),
    )
    assert.deepEqual(pageErrors, [])
  })

  it('typing support_admin_free as Admin with a tenant flips it to Elevated and persists across reload', async t => {
    if (skipReason) return t.skip(skipReason)
    const typed = PERSONAS.map(p =>
      p.handle === UNTYPED_HANDLE
        ? { ...p, privilege: 'admin' as const, tenantRef: EDITED_TENANT, tier: 'Elevated' }
        : p,
    )
    await withPage(VIEWPORTS[0]!, 'light', async (page, bodies) => {
      await openPersonas(page, server!, ids!.flow)
      const modal = await openEdit(page, UNTYPED_HANDLE)
      await modal.getByLabel('Privilege tier').selectOption('admin')
      await modal.locator('input[name=tenantRef]').fill(EDITED_TENANT)
      const save = await advanceToSave(modal)
      await save.click()
      await modal.waitFor({ state: 'hidden', timeout: 15_000 })

      const row = personaRow(page, UNTYPED_HANDLE)
      await row
        .locator('[data-persona-tier=Elevated]')
        .waitFor({ state: 'visible', timeout: 10_000 })
      assert.equal(await row.locator('[data-slot=persona-access-gap]').count(), 0)
      await assertRows(page, 'after save', typed)

      await page.reload({ waitUntil: 'domcontentloaded' })
      await waitForList(page)
      await assertRows(page, 'after reload', typed)
      assert.equal(
        (await page.locator(`${SUMMARY} > span`).first().innerText()).trim(),
        '6 of 6 typed · 3 tenants',
      )
      await assertReadiness(page, 'after reload')
      await page.evaluate(() => window.scrollTo(0, 0))
      await assertListGeometry(page, 'after reload')
      await shot(page, 'list-after-save-1280-light')

      // The saved tier reopens in the edit modal.
      const reopened = await openEdit(page, UNTYPED_HANDLE)
      assert.equal(await reopened.getByLabel('Privilege tier').inputValue(), 'admin')
      assert.equal(await reopened.locator('input[name=tenantRef]').inputValue(), EDITED_TENANT)
      await page.keyboard.press('Escape')
      await reopened.waitFor({ state: 'hidden' })
      await assertNoSecretLeak(page, bodies, 'save flow')
    })

    // A fresh browser context (no client state) sees the persisted tier too.
    await withPage(VIEWPORTS[1]!, 'dark', async (page, bodies) => {
      await openPersonas(page, server!, ids!.flow)
      await assertRows(page, 'fresh context', typed)
      await page.evaluate(() => window.scrollTo(0, 0))
      await assertListGeometry(page, 'fresh context')
      await shot(page, 'list-after-save-1440-dark')
      await assertNoSecretLeak(page, bodies, 'fresh context')
    })
    assert.deepEqual(pageErrors, [])
  })
})
