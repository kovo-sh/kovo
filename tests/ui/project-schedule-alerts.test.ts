/** The project page's Schedule & Alerts panel in a real browser, on a real server, with a loopback stand-in for Slack. */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { existsSync } from 'node:fs'
import { mkdir, mkdtemp, rm } from 'node:fs/promises'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { it } from 'node:test'
import { chromium } from '@playwright/test'
import { spawnKovoServer } from '../helpers/kovo-server.ts'
import { licensedServer } from '../helpers/license-keys.ts'
import { assertLayoutGates, settleUi } from './_gates.ts'

const executablePath = [
  chromium.executablePath(),
  '/usr/bin/chromium',
  '/usr/bin/google-chrome',
].find(path => existsSync(path))
const screenshotDir = process.env.KOVO_SCHEDULE_SCREENSHOT_DIR?.trim() ?? ''

function seedProject(dataDir: string): string {
  const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
  try {
    db.exec('PRAGMA busy_timeout = 5000;')
    const ws = db.prepare('SELECT id FROM workspaces LIMIT 1').get() as { id: string }
    const projectId = randomUUID()
    const hosts = JSON.stringify(['https://app-a.example.com'])
    db.prepare(
      `INSERT INTO projects (id, workspace_id, tenant_id, name, environment, seeds, default_scope, lab_config,
         sandbox_write_allowlist, created_at) VALUES (?, ?, 'default', 'Acme Corp', 'public', ?, ?, NULL, '[]', ?)`,
    ).run(projectId, ws.id, hosts, hosts, Date.now())
    return projectId
  } finally {
    db.close()
  }
}

it(
  'saves a weekly schedule and a webhook, sends the test alert, and never shows the URL again',
  { timeout: 120_000, skip: executablePath ? false : 'Chromium is not installed' },
  async t => {
    if (!existsSync('build/server/server.js') || !existsSync('build/client')) {
      execFileSync('npm', ['run', 'build'], { stdio: 'pipe' })
    }
    const alerts: string[] = []
    const slack = createServer((req, res) => {
      let body = ''
      req.on('data', chunk => {
        body += String(chunk)
      })
      req.on('end', () => {
        alerts.push(body)
        res.end('ok')
      })
    })
    slack.listen(0, '127.0.0.1')
    await once(slack, 'listening')
    t.after(() => {
      slack.closeAllConnections()
      slack.close()
    })
    const webhookUrl = `http://127.0.0.1:${(slack.address() as AddressInfo).port}/services/hush-hush`

    const dataDir = await mkdtemp(join(tmpdir(), 'kovo-schedule-ui-'))
    t.after(() => rm(dataDir, { recursive: true, force: true }))
    // Scheduled scans and Slack alerts work only under a license that has them.
    const licensed = licensedServer(['scheduler', 'slack_alerts'])
    const server = await spawnKovoServer({
      dataDir,
      cwd: process.cwd(),
      nodeArgs: licensed.nodeArgs,
      env: {
        ...licensed.env,
        KOVO_OFFLINE: '1',
        KOVO_PUBLIC_ORIGIN: '',
        KOVO_TEST_ALLOW_LOOPBACK_SLACK_WEBHOOK: '1',
      },
    })
    t.after(() => server.stop())
    const browser = await chromium.launch({
      executablePath: executablePath!,
      args: ['--no-sandbox'],
    })
    t.after(() => browser.close())
    const page = await browser.newPage({ viewport: { width: 1280, height: 720 } })
    const pageErrors: string[] = []
    page.on('pageerror', error => void pageErrors.push(error.message))
    const secret = await server.readBootstrapSecret()
    await page.goto(`${server.origin}/?bootstrap=${encodeURIComponent(secret)}`)
    await page.getByRole('heading', { name: 'Projects', level: 1 }).waitFor()
    const projectId = seedProject(dataDir)

    await page.goto(`${server.origin}/projects/${projectId}`, { waitUntil: 'networkidle' })
    const panel = page.getByRole('region', { name: 'Schedule and alerts' })
    const button = (name: string) => panel.getByRole('button', { name, exact: true })
    assert.equal(await button('Send Test Alert').isDisabled(), true, 'no webhook saved yet')
    assert.equal(await button('Save').isDisabled(), true, 'nothing to save yet')

    await panel.getByRole('checkbox', { name: 'Run scans on a schedule' }).click()
    await panel.getByLabel('Repeat').selectOption('weekly')
    await panel.getByLabel('Day (UTC)').selectOption('Friday')
    await panel.getByLabel('Hour (UTC)').selectOption('04:00')
    await panel.getByLabel('Slack webhook URL').fill(webhookUrl)
    await button('Save').click()
    await panel.getByText('Schedule and alerts saved.').waitFor()
    assert.match(
      await panel.locator('[data-slot=schedule-next-run]').innerText(),
      /^Next scan \d{4}-\d\d-\d\d 04:00 UTC$/,
    )

    await button('Send Test Alert').click()
    await panel.getByText('Test alert delivered.').waitFor()
    assert.equal(alerts.length, 1)
    assert.ok(alerts[0]!.includes(`${server.origin}/projects/${projectId}`))
    await panel.getByText(/^Last alert delivered/).waitFor()

    await button('Run now').click()
    await panel
      .getByRole('alert')
      .getByText(/MODEL_REQUIRED/)
      .waitFor()

    const html = await (await page.reload({ waitUntil: 'networkidle' }))!.text()
    assert.ok(!html.includes('hush-hush') && !(await page.content()).includes('hush-hush'))
    assert.equal(await panel.getByLabel('Repeat').inputValue(), 'weekly')
    for (const theme of ['light', 'dark']) {
      await page.evaluate(value => localStorage.setItem('kovo-appearance', value), theme)
      await page.reload({ waitUntil: 'networkidle' })
      assert.equal(await page.locator('html').getAttribute('data-theme'), theme)
      for (const [width, height] of [
        [1280, 720],
        [1440, 900],
        [390, 844],
      ] as const) {
        await page.setViewportSize({ width, height })
        await panel.scrollIntoViewIfNeeded()
        await settleUi(page)
        await assertLayoutGates(page, { label: `${theme} ${width}x${height}` })
        if (screenshotDir) {
          await mkdir(screenshotDir, { recursive: true })
          await button('Save').scrollIntoViewIfNeeded()
          await page.screenshot({ path: join(screenshotDir, `${theme}-${width}.png`) })
        }
      }
    }
    assert.deepEqual(pageErrors, [])
  },
)
