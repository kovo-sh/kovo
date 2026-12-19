/**
 * Real-Chromium E2E + visual/geometry QA for Settings → Code Auditor backend (Dual-Role Code Auditor, AGENTS.md →
 * "UI visual & geometry QA gate"):
 *   - both backends (same-as-primary / separate profile) persist through the RPC and survive a reload; there is no
 *     host CLI bridge option;
 *   - an in-progress edit survives a background revalidation that also changes the saved value underneath it;
 *   - a legacy saved `cli_bridge` value surfaces as an invalid-setting error the operator can repair by saving;
 *   - zero horizontal overflow, no clipped cards/buttons, no overlapping controls, Save visible in a 1280×720 viewport;
 *   - screenshots at 1280×720 + 1440×900, light + dark (`$KOVO_UI_SCREENSHOT_DIR`, else `.kovo-scratch/`).
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, before, describe, it } from 'node:test'
import type { Browser, Locator, Page } from '@playwright/test'
import { spawnKovoServer, type KovoServerProcess } from '../helpers/kovo-server.ts'
import { seedEnabledModelProfile } from '../helpers/seed-model-profile.ts'

const SYSTEM_CHROMIUM = [
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
  '/usr/bin/google-chrome',
  '/usr/bin/google-chrome-stable',
]
const SHOT_DIR =
  process.env.KOVO_UI_SCREENSHOT_DIR?.trim() || resolve('.kovo-scratch/dual-role-auditor-ui')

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
    try {
      const pw = (await import(modName)) as Partial<PlaywrightModule>
      if (!pw.chromium) continue
      let bundled = ''
      try {
        bundled = pw.chromium.executablePath()
      } catch {
        /* use a system binary */
      }
      const executablePath = [bundled, ...SYSTEM_CHROMIUM].find(p => p && existsSync(p))
      if (executablePath) return { pw: pw as PlaywrightModule, executablePath }
    } catch {
      // try the next package
    }
  }
  return null
}

async function setTheme(page: Page, theme: 'light' | 'dark') {
  await page.evaluate(t => {
    localStorage.setItem('kovo-appearance', t)
    document.documentElement.dataset.appearance = t
    document.documentElement.dataset.theme = t
  }, theme)
  await page.waitForTimeout(450) // let color transitions settle before geometry/screenshots
}

/** Zero horizontal overflow, no clipped cards/buttons/text, no overlapping sibling controls. */
async function assertGeometry(root: Locator, label: string) {
  const report = await root.evaluate(el => {
    const visible = (n: Element) => n.getClientRects().length > 0
    const controls = [...el.querySelectorAll('button, input, select')].filter(visible)
    const boxes = controls.map(c => c.getBoundingClientRect())
    const overlaps: string[] = []
    for (let i = 0; i < boxes.length; i += 1) {
      for (let j = i + 1; j < boxes.length; j += 1) {
        const a = boxes[i]!,
          b = boxes[j]!
        if (controls[i]!.contains(controls[j]!) || controls[j]!.contains(controls[i]!)) continue
        if (
          a.left < b.right - 1 &&
          b.left < a.right - 1 &&
          a.top < b.bottom - 1 &&
          b.top < a.bottom - 1
        ) {
          overlaps.push(`${controls[i]!.textContent} × ${controls[j]!.textContent}`)
        }
      }
    }
    const boxed = [
      ...el.querySelectorAll('button, [data-slot="card"], [data-slot="badge"], p, label > span'),
    ].filter(visible)
    return {
      overflowX: el.scrollWidth - el.clientWidth,
      clipped: boxed
        .filter(b => b.scrollHeight > b.clientHeight + 2 || b.scrollWidth > b.clientWidth + 2)
        .map(b => `${b.tagName.toLowerCase()}:${(b.textContent ?? '').slice(0, 40)}`),
      overlaps,
      docOverflowX: document.documentElement.scrollWidth - document.documentElement.clientWidth,
    }
  })
  assert.ok(report.overflowX <= 0, `${label}: horizontal overflow ${report.overflowX}px`)
  assert.ok(
    report.docOverflowX <= 0,
    `${label}: document horizontal overflow ${report.docOverflowX}px`,
  )
  assert.deepEqual(report.clipped, [], `${label}: clipped cards/buttons/text`)
  assert.deepEqual(report.overlaps, [], `${label}: overlapping controls`)
}

async function assertInViewport(page: Page, target: Locator, label: string) {
  const box = await target.boundingBox()
  const vp = page.viewportSize()!
  assert.ok(box, `${label}: not rendered`)
  assert.ok(
    box.y >= 0 && box.y + box.height <= vp.height && box.x >= 0 && box.x + box.width <= vp.width,
    `${label}: outside the ${vp.width}×${vp.height} viewport`,
  )
}

function readSetting(dataDir: string): string | null {
  const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'), { readOnly: true })
  try {
    const row = db
      .prepare("SELECT value FROM store_settings WHERE key = 'code_auditor_backend'")
      .get() as { value?: string } | undefined
    return row?.value ?? null
  } finally {
    db.close()
  }
}

function writeSetting(dataDir: string, value: unknown) {
  const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
  try {
    db.exec('PRAGMA busy_timeout = 5000;')
    db.prepare(`INSERT INTO store_settings (key, value, updated_at) VALUES ('code_auditor_backend', ?, ?)
      ON CONFLICT(key) DO UPDATE SET value = excluded.value`).run(JSON.stringify(value), Date.now())
  } finally {
    db.close()
  }
}

describe('Settings → Code Auditor backend — real Chromium', { timeout: 180_000 }, () => {
  let skip: string | null = null
  let browser: Browser | undefined
  let server: KovoServerProcess | undefined
  let dataDir = ''
  const pageErrors: string[] = []

  before(async () => {
    const env = await loadPlaywright()
    if (!env) {
      skip = 'Playwright or Chromium unavailable'
      return
    }
    if (!existsSync(resolve('build/server/server.js')))
      execFileSync('npm', ['run', 'build'], { stdio: 'pipe' })
    browser = await env.pw.chromium.launch({
      headless: true,
      executablePath: env.executablePath,
      args: ['--no-sandbox'],
    })
  })

  after(async () => {
    await browser?.close().catch(() => {})
    await server?.stop().catch(() => {})
    if (dataDir) await rm(dataDir, { recursive: true, force: true })
  })

  it('persists both backends, keeps edits across revalidation, repairs a legacy value, and lays out cleanly', async t => {
    if (skip || !browser) return t.skip(skip ?? 'no browser')
    dataDir = await mkdtemp(join(tmpdir(), 'kovo-e2e-auditor-'))
    await seedEnabledModelProfile(dataDir, { name: 'Primary fixture' })
    const auditorId = await seedEnabledModelProfile(dataDir, { name: 'Auditor fixture' })
    server = await spawnKovoServer({
      dataDir,
      env: {
        KOVO_ALLOW_LOCAL_MODEL: '1',
        KOVO_OFFLINE: '',
        KOVO_PUBLIC_ORIGIN: '',
        NODE_ENV: 'test',
      },
    })
    const bootstrap = await server.readBootstrapSecret()
    assert.ok(bootstrap, 'Kovo wrote a bootstrap secret')

    const context = await browser.newContext({ viewport: { width: 1280, height: 720 } })
    const page = await context.newPage()
    page.on('pageerror', err => pageErrors.push(err.message))
    await page.goto(`${server.origin}/?bootstrap=${encodeURIComponent(bootstrap)}`, {
      waitUntil: 'domcontentloaded',
    })
    await page.getByRole('heading', { name: 'Projects', level: 1 }).waitFor({ timeout: 15_000 })

    const card = page.getByTestId('code-auditor-backend')
    const savedMode = page.getByTestId('code-auditor-saved-mode')
    const saveBtn = page.getByTestId('code-auditor-save')
    const status = page.getByTestId('code-auditor-save-status')
    const openSettings = async () => {
      await page.goto(`${server!.origin}/settings`, { waitUntil: 'domcontentloaded' })
      await card.waitFor({ timeout: 15_000 })
    }
    const saveAndWait = async (label: string) => {
      await saveBtn.click()
      await page.waitForFunction(
        () =>
          document.querySelector('[data-testid="code-auditor-save-status"]')?.textContent ===
          'Saved',
      )
      assert.equal((await savedMode.innerText()).trim(), label)
    }
    const checked = (testId: string) => page.getByTestId(testId).getAttribute('aria-checked')

    // 1. Default: same as primary, nothing stored, nothing to save.
    await openSettings()
    assert.equal((await savedMode.innerText()).trim(), 'Same as primary')
    assert.equal(await checked('code-auditor-mode-default'), 'true')
    assert.equal(await saveBtn.isDisabled(), true)
    assert.equal(readSetting(dataDir), null)

    // 2. Separate API model profile + `all` escalation persists through the RPC and a reload.
    await page.getByTestId('code-auditor-mode-profile').click()
    assert.equal(await saveBtn.isDisabled(), true, 'a profile must be chosen first')
    await page.getByTestId('code-auditor-profile-select').selectOption(auditorId)
    await page.getByTestId('code-auditor-escalation-all').click()
    await saveAndWait('Separate profile')
    assert.deepEqual(JSON.parse(readSetting(dataDir)!), {
      kind: 'profile',
      profileId: auditorId,
      escalation: 'all',
    })
    await openSettings()
    assert.equal(await checked('code-auditor-mode-profile'), 'true')
    assert.equal(await page.getByTestId('code-auditor-profile-select').inputValue(), auditorId)
    assert.equal(await checked('code-auditor-escalation-all'), 'true')

    // 3. The deleted host CLI bridge backend is not offered.
    assert.equal(await page.getByTestId('code-auditor-mode-cli_bridge').count(), 0)
    assert.equal(await card.getByRole('radio').count(), 4, '2 backend modes + 2 escalations')

    // 4. Visual + geometry QA in the tallest state (profile fields + escalation picker), 4 screenshots.
    mkdirSync(SHOT_DIR, { recursive: true })
    for (const [w, h, theme] of [
      [1280, 720, 'light'],
      [1280, 720, 'dark'],
      [1440, 900, 'light'],
      [1440, 900, 'dark'],
    ] as const) {
      await page.setViewportSize({ width: w, height: h })
      await setTheme(page, theme)
      await card.evaluate(el => {
        el.scrollIntoView({ block: 'start' })
        el.closest('.overflow-auto')?.scrollBy(0, -56)
      })
      await assertGeometry(card, `profile ${w}×${h} ${theme}`)
      await assertInViewport(page, saveBtn, `Save CTA ${w}×${h} ${theme}`)
      const file = join(SHOT_DIR, `dual-role-auditor-ui-${w}-${theme}.png`)
      await page.screenshot({ path: file })
      assert.ok(existsSync(file), `screenshot written: ${file}`)
    }
    await setTheme(page, 'light')
    await page.setViewportSize({ width: 1280, height: 720 })

    // 5. Controlled-input stability: an in-progress edit survives a revalidation that moves the saved value underneath.
    await page.getByTestId('code-auditor-escalation-selective').click()
    writeSetting(dataDir, { kind: 'default' })
    const primaryRow = page.locator('tr', { hasText: 'Primary fixture' })
    await primaryRow.getByRole('button', { name: 'Disable' }).click() // pool action → loader revalidation
    await primaryRow.getByRole('button', { name: 'Enable' }).waitFor({ timeout: 10_000 })
    await page.waitForFunction(
      () =>
        document.querySelector('[data-testid="code-auditor-saved-mode"]')?.textContent ===
        'Same as primary',
    )
    assert.equal(await checked('code-auditor-mode-profile'), 'true')
    assert.equal(await checked('code-auditor-escalation-selective'), 'true')
    assert.equal(await page.getByTestId('code-auditor-profile-select').inputValue(), auditorId)
    assert.equal((await status.innerText()).trim(), 'Changed elsewhere · your edits are kept')
    await primaryRow.getByRole('button', { name: 'Enable' }).click()
    await primaryRow.getByRole('button', { name: 'Disable' }).waitFor({ timeout: 10_000 })

    // 6. A legacy saved `cli_bridge` value is invalid: a fixed error, and saving Default repairs it.
    writeSetting(dataDir, {
      kind: 'cli_bridge',
      provider: 'codex',
      model: '',
      bridgeAddr: 'http://127.0.0.1:7777',
      escalation: 'selective',
    })
    await openSettings()
    await card
      .getByRole('alert')
      .filter({ hasText: 'The saved Code Auditor backend is invalid' })
      .waitFor({ timeout: 10_000 })
    assert.equal(await savedMode.count(), 0)
    assert.equal(await checked('code-auditor-mode-default'), 'true')
    assert.equal(await saveBtn.isDisabled(), false, 'an unreadable saved value is repairable')
    await saveBtn.click()
    await savedMode.waitFor({ timeout: 10_000 })
    assert.equal((await savedMode.innerText()).trim(), 'Same as primary')
    assert.deepEqual(JSON.parse(readSetting(dataDir)!), { kind: 'default' })

    // 7. The repaired default survives a reload.
    await openSettings()
    assert.equal(await checked('code-auditor-mode-default'), 'true')
    await assertGeometry(card, 'default 1280×720 light')
    assert.deepEqual(pageErrors, [], 'no client errors')
  })
})
