/**
 * UI audit, settings and home page: the model sheet warns about Anthropic profiles and names the local-model switch,
 * role names say what each role does, the GitHub section no longer offers Enterprise Server, and the Projects page
 * lists repositories that failed to sync while a project was created.
 *
 * The browser journeys run the built app on a real server. GitHub's REST API is answered by a `fetch` mock this file
 * installs when preloaded into that server, and a `git` on PATH maps app-a to a local repository and refuses app-b.
 * Set `KOVO_UI_AUDIT_S4_SHOT_DIR=<dir>` to capture screenshots.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { chmodSync, mkdirSync, writeFileSync } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { Browser, Locator, Page } from '@playwright/test'
import { failedRepoLines } from '../../src/components/project/github-sync-outcome.ts'
import { assertTier2AttorneyNotAnthropic } from '../../src/server/core/config/schema.ts'
import { namesAnthropicModel } from '../../src/shared/anthropic-model.ts'
import { HARDENED_NODE_FLAGS, spawnKovoServer } from '../helpers/kovo-server.ts'
import type { KovoServerProcess } from '../helpers/kovo-server.ts'
import { settle } from '../helpers/ui-settle.ts'
import { ensureUiBuilt, launchBesideBoot, resolveSharedChromium } from './shared-browser-fixture.ts'

const GITHUB_MOCK_ENV = 'KOVO_UI_AUDIT_S4_GITHUB_MOCK'
const SHOT_DIR = process.env.KOVO_UI_AUDIT_S4_SHOT_DIR?.trim() || ''
const TOKEN = `github_pat_fixture_${'v'.repeat(24)}`
const SYNCED = 'example-org/app-a'
const REFUSED = 'example-org/app-b'

function installGithubFetchMock(): void {
  const original = globalThis.fetch
  globalThis.fetch = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const url = new URL(input instanceof Request ? input.url : input)
    if (url.hostname !== 'api.github.com') return original(input, init)
    const json = (body: unknown, status = 200) => Response.json(body, { status })
    if (url.pathname === '/user') return json({ login: 'example-user' })
    if (url.pathname === '/user/repos') {
      const repos = [SYNCED, REFUSED].map(full_name => ({
        ...{ full_name, private: true, default_branch: 'main', description: null },
        updated_at: '2026-11-20T00:00:00.000Z',
      }))
      return json(Number(url.searchParams.get('page') ?? '1') > 1 ? [] : repos)
    }
    if (url.pathname === `/repos/${SYNCED}` || url.pathname === `/repos/${REFUSED}`)
      return json({ size: 1 })
    return json({ message: 'Not Found' }, 404)
  }) as typeof fetch
}

/** A local app-a repository, and a `git` that clones it for its github.com URL and refuses app-b. Returns its folder. */
function writeGitShim(root: string): string {
  const git = execFileSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).trim()
  const source = join(root, 'app-a')
  const run = (...args: string[]) => execFileSync(git, args, { cwd: root, stdio: 'pipe' })
  run('init', '-q', '-b', 'main', source)
  writeFileSync(join(source, 'README.md'), 'app-a\n')
  run('-C', source, 'add', '.')
  run(
    '-C',
    source,
    '-c',
    'user.name=t',
    '-c',
    'user.email=t@example.com',
    'commit',
    '-q',
    '-m',
    'init',
  )
  const bin = join(root, 'bin')
  mkdirSync(bin)
  const shim = join(bin, 'git')
  writeFileSync(
    shim,
    `#!/bin/bash
args=()
for a in "$@"; do
  case "$a" in
    https://github.com/${REFUSED}.git) echo "fatal: repository not found" >&2; exit 128 ;;
    https://github.com/${SYNCED}.git) export GIT_ALLOW_PROTOCOL=file; a="file://${source}" ;;
  esac
  args+=("$a")
done
exec "${git}" "\${args[@]}"
`,
  )
  chmodSync(shim, 0o755)
  return bin
}

interface Booted {
  server: KovoServerProcess
  cookies: { name: string; value: string }[]
}

async function boot(root: string): Promise<Booted> {
  const server = await spawnKovoServer({
    dataDir: join(root, 'data'),
    nodeArgs: [...HARDENED_NODE_FLAGS, '--import', fileURLToPath(import.meta.url)],
    env: {
      ...{
        KOVO_OFFLINE: '',
        KOVO_PUBLIC_ORIGIN: '',
        KOVO_ALLOW_FIXTURE_GITHUB_PAT: '',
        KOVO_GITHUB_CLIENT_ID: '',
      },
      ...{ [GITHUB_MOCK_ENV]: '1', PATH: `${writeGitShim(root)}:${process.env.PATH ?? ''}` },
    },
  })
  const secret = await server.readBootstrapSecret()
  const res = await fetch(`${server.origin}/?bootstrap=${encodeURIComponent(secret)}`, {
    redirect: 'manual',
  })
  const cookies = res.headers.getSetCookie().map(raw => {
    const pair = raw.split(';')[0] ?? ''
    return { name: pair.slice(0, pair.indexOf('=')), value: pair.slice(pair.indexOf('=') + 1) }
  })
  return { server, cookies }
}

/** No sideways overflow or clipped text on the element, and it lies fully inside the viewport. */
async function assertFits(page: Page, target: Locator): Promise<void> {
  await target.scrollIntoViewIfNeeded()
  const m = await target.evaluate(el => {
    const r = el.getBoundingClientRect()
    return {
      overflowX: el.scrollWidth - el.clientWidth,
      overflowY: el.scrollHeight - el.clientHeight,
      inside: r.left >= 0 && r.top >= 0 && r.right <= innerWidth && r.bottom <= innerHeight,
      pageOverflowX: document.documentElement.scrollWidth - document.documentElement.clientWidth,
    }
  })
  assert.ok(
    m.overflowX <= 0 && m.overflowY <= 2 && m.inside && m.pageOverflowX <= 0,
    JSON.stringify(m),
  )
}

/** Checks the target at both review sizes in light and dark, and captures each when a screenshot folder is set. */
async function review(page: Page, target: Locator, name: string): Promise<void> {
  for (const [width, height] of [
    [1280, 720],
    [1440, 900],
  ] as const) {
    await page.setViewportSize({ width, height })
    for (const theme of ['light', 'dark'] as const) {
      await page.evaluate(next => {
        document.documentElement.setAttribute('data-appearance', next)
        document.documentElement.setAttribute('data-theme', next)
      }, theme)
      await settle(page)
      await assertFits(page, target)
      if (!SHOT_DIR) continue
      mkdirSync(SHOT_DIR, { recursive: true })
      await page.screenshot({ path: join(SHOT_DIR, `${name}-${width}-${theme}.png`) })
    }
  }
}

if (process.env[GITHUB_MOCK_ENV] === '1') installGithubFetchMock()
else {
  describe('UI audit: settings and home helpers', () => {
    it('lists only the repositories that did not sync, with the reason when the server gave one', () => {
      const result = {
        repos: [{ fullName: 'example-org/app-a' }],
        warnings: [
          'example-org/app-b: sync failed: repository not found',
          'example-org/app-a: 1 file was too large',
          'example-org/app-bc: sync failed: timed out',
        ],
      }
      const requested = ['example-org/app-a', 'example-org/app-b', 'example-org/app-c']
      assert.deepEqual(failedRepoLines(requested, result), [
        'example-org/app-b: sync failed: repository not found',
        'example-org/app-c',
      ])
      assert.deepEqual(failedRepoLines(['example-org/app-a'], result), [])
    })

    it('warns about exactly the identifiers the Tier 2 review refuses', () => {
      for (const id of ['Claude-Model-X', 'vendor/sonnet-x', 'https://api.anthropic.com/v1']) {
        assert.equal(namesAnthropicModel(id), true, id)
        assert.throws(
          () => assertTier2AttorneyNotAnthropic('profile p', id),
          /TIER2_ATTORNEY_ANTHROPIC_FORBIDDEN/,
        )
      }
      for (const id of ['deepseek/deepseek-v4.1-flash-1017', 'https://openrouter.ai/api/v1']) {
        assert.equal(namesAnthropicModel(id), false, id)
        assert.doesNotThrow(() => assertTier2AttorneyNotAnthropic('profile p', id))
      }
    })
  })

  describe('UI audit: settings and home in the browser', { timeout: 150_000 }, () => {
    let root = ''
    let browser: Browser | undefined
    let booted: Booted | undefined

    before(async () => {
      const chromium = await resolveSharedChromium()
      if (!chromium) return
      ensureUiBuilt()
      root = await mkdtemp(join(tmpdir(), 'kovo-ui-audit-s4-'))
      ;({ browser, booted } = await launchBesideBoot(
        chromium,
        () => boot(root),
        b => b.server.stop(),
      ))
    })

    after(async () => {
      await browser?.close()
      await booted?.server.stop()
      if (root) await rm(root, { recursive: true, force: true })
    })

    async function open(path: string): Promise<Page> {
      const context = await browser!.newContext({ viewport: { width: 1280, height: 720 } })
      await context.addCookies(booted!.cookies.map(c => ({ ...c, url: booted!.server.origin })))
      const page = await context.newPage()
      await page.goto(`${booted!.server.origin}${path}`, { waitUntil: 'networkidle' })
      return page
    }

    it('model sheet: names the local-model switch, clear roles, and warns only for Anthropic models', async t => {
      if (!browser) return t.skip('Playwright or Chromium unavailable')
      const page = await open('/settings')
      await page
        .getByRole('button', { name: /^(Add model|Add profile|Add model profile)$/ })
        .first()
        .click()
      const sheet = page.getByRole('dialog').filter({ hasText: 'Add model profile' })
      await sheet.getByRole('radio', { name: /Custom provider/ }).click()

      assert.match(
        await sheet.getByTestId('local-model-hint').innerText(),
        /KOVO_ALLOW_LOCAL_MODEL=1/,
      )
      assert.deepEqual(
        await sheet
          .locator('select[name=roleAffinity] option')
          .allInnerTexts()
          .then(o => o.sort()),
        ['Any (all roles)', 'Chat and approval checks', 'Patch writing', 'Scan and review'],
      )

      const warning = sheet.getByTestId('anthropic-profile-warning')
      const model = sheet.locator('input[name=model]')
      const endpoint = sheet.locator('input[name=endpoint]')
      assert.equal(await warning.count(), 0)
      await model.fill('vendor/claude-model-x')
      await warning.waitFor()
      await review(page, warning, 'model-sheet-anthropic')
      await model.fill('vendor/model-a')
      await warning.waitFor({ state: 'detached' })
      await endpoint.fill('https://api.anthropic.com/v1')
      await warning.waitFor()
      await sheet.getByRole('radio', { name: /Default provider/ }).click()
      await warning.waitFor({ state: 'detached' })
      await page.context().close()
    })

    it('GitHub section: offers a custom app without Enterprise Server', async t => {
      if (!browser) return t.skip('Playwright or Chromium unavailable')
      const page = await open('/settings')
      await page.getByRole('button', { name: /Other ways to connect/ }).click()
      const section = page.locator('[data-slot=github-custom-app]')
      await section.waitFor()
      assert.match(await section.innerText(), /Custom GitHub App\./)
      assert.doesNotMatch(await page.locator('main').innerText(), /Enterprise/)
      await review(page, section, 'github-custom-app')
      await page.context().close()
    })

    it('new project: lists the repository that failed to sync and links to the project', async t => {
      if (!browser) return t.skip('Playwright or Chromium unavailable')
      const page = await open('/')
      await page.getByRole('button', { name: /token/i }).first().click()
      await page.locator('[data-slot=create-project-github] input[type=password]').fill(TOKEN)
      await page.locator('[data-slot=create-project-github] input[type=password]').press('Enter')
      await page.locator('[data-slot=create-project-github] input[type=search]').waitFor()
      for (const repo of ['app-a', 'app-b']) {
        const box = page
          .locator('[data-slot=create-project-github]')
          .getByRole('checkbox', { name: new RegExp(`${repo}$`) })
        if ((await box.getAttribute('aria-checked')) !== 'true') await box.click()
      }
      await page.getByLabel('Project name').fill('app-a')
      await page.getByLabel('Sites').fill('https://app-a.example.com')
      await page.getByRole('button', { name: 'Create & sync (2)' }).click()

      const banner = page.locator('[data-slot=partial-repo-sync-banner]')
      await banner.waitFor({ timeout: 30_000 })
      const text = await banner.innerText()
      assert.match(text, /app-a was created, but 1 of 2 repositories failed to sync\./)
      assert.match(text, /example-org\/app-b: sync failed: .*repository not found/)
      assert.doesNotMatch(text, /example-org\/app-a/)
      await review(page, banner, 'partial-repo-sync')

      await banner.getByRole('link', { name: 'Retry in Source & Specs' }).click()
      await page.waitForURL(/\/projects\/[a-f0-9-]+\?tab=sources$/)
      await page.context().close()
    })
  })
}
