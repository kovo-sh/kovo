/** The run viewer's "Known vulnerabilities" page in a real browser, from its tab to one request's saved bodies. */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync } from 'node:fs'
import type { AddressInfo } from 'node:net'
import { join, resolve } from 'node:path'
import test, { type TestContext } from 'node:test'
import type { Page } from '@playwright/test'
import { RunViewer } from '../../tools/run-viewer/server/app.ts'
import {
  answerKey,
  flaw,
  keysDirWith,
  LOAN,
  LOGIN,
  makeRun,
  plan,
  planned,
  scoredBy,
  tempDir,
} from '../helpers/known-vulns-run.ts'
import { assertLayoutGates, settleUi } from './_gates.ts'
import { resolveSharedChromium } from './shared-browser-fixture.ts'

const REPO_ROOT = resolve(import.meta.dirname, '../..')
const SHOTS_DIR = process.env.KOVO_UI_SHOTS_DIR ?? ''
const TOKEN = 'test-token-0123456789-0123456789-abcdef'

/** Builds the pages and serves them with one run and its answer keys; returns the address. */
async function serve(t: TestContext, dataDir: string, keysDir: string): Promise<string> {
  const pagesDir = tempDir(t)
  const vite = join(REPO_ROOT, 'node_modules/vite/bin/vite.js')
  const build = ['build', 'tools/run-viewer', '--outDir', pagesDir, '--emptyOutDir']
  execFileSync(process.execPath, [vite, ...build], { cwd: REPO_ROOT, stdio: 'pipe' })
  const viewer = new RunViewer({
    ...{ roots: [dataDir], auth: { kind: 'token', token: TOKEN }, pagesDir },
    ...{
      workRoot: tempDir(t),
      knownVulns: { keysDir, callers: { kind: 'anyone_in_a_unit_test' } },
    },
  })
  const server = await viewer.listen(0, '127.0.0.1')
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

async function signIn(page: Page, address: string): Promise<void> {
  await page.goto(address)
  await page.getByLabel('Access token').fill(TOKEN)
  await page.getByRole('button', { name: 'Sign in' }).click()
}

test('the page opens from its tab, and asks for a body only when one is clicked', async t => {
  const chromium = await resolveSharedChromium()
  if (!chromium) return t.skip('Chromium is not available')
  const run = makeRun(t)
  run.send(
    { id: 'x1', path: '/api/loans/1', body: `{"token":"${LOGIN}"}`, answer: '{"owner":"b"}' },
    { id: 'x2', path: '/api/loans/1/notes' },
  )
  run.proof({ targetExchangeId: 'x1', rejectedBy: 'made_up_code' })
  run.lead('l1', 'GET /api/loans/:id')
  const skipped = { kind: 'skipped', reason: 'own_object_disclosed', detail: null }
  run.review(plan(planned('l1', 'GET /api/loans/:id', skipped)))
  const belowFloorLow = { expected: 1, matched: 0, expectedIds: ['minor'], hitIds: [] }
  run.report(scoredBy(run.runId, ['user'], ['loan'], { belowFloorLow }))
  const solution = {
    solutionText: 'Check the owner.',
    solutionMatch: 'unique_route',
    parameter: 'loan_ref',
  }
  const codes = { vulnClass: 'cross_tenant_write', expectedCheck: 'made_up_check' }
  const cases = [
    { ...LOAN, ...solution, ...codes },
    flaw('user', 'GET', '/api/users/{id}', { parameter: 'user_ref' }),
    flaw('minor', 'GET', '/api/minor', { vulnClass: 'Intra-Tenant RBAC/BFLA', severity: 'low' }),
  ]
  const keysDir = keysDirWith(t, answerKey(cases, { keyDate: '2026-12-24', keyCommit: 'key-2' }))
  const base = await serve(t, run.dataDir, keysDir)
  const browser = await chromium.launch()
  t.after(() => browser.close())
  const page = await browser.newPage({ viewport: { width: 1280, height: 720 } })
  const asked: string[] = []
  page.on('request', request => {
    const path = new URL(request.url()).pathname
    if (path.includes('/known-vulnerabilities'))
      asked.push(path.split('/known-vulnerabilities')[1]!)
  })
  const checkLayout = async (name: string) => {
    for (const [width, height] of [
      [1440, 900],
      [1280, 720],
    ] as const)
      for (const colorScheme of ['light', 'dark'] as const) {
        await page.setViewportSize({ width, height })
        await page.emulateMedia({ colorScheme })
        await settleUi(page)
        const label = `${name}-${width}-${colorScheme}`
        await assertLayoutGates(page, { label })
        if (!SHOTS_DIR) continue
        mkdirSync(SHOTS_DIR, { recursive: true })
        await page.screenshot({ path: join(SHOTS_DIR, `${label}.png`) })
      }
  }

  await signIn(page, `${base}/runs/${run.runId}`)
  const tab = page.getByRole('link', { name: 'Known vulnerabilities' })
  await tab.waitFor()
  await settleUi(page)
  const problems: string[] = []
  page.on('pageerror', error => problems.push(String(error)))
  page.on('console', message => {
    if (message.type() === 'error' || message.type() === 'warning') problems.push(message.text())
  })
  assert.deepEqual(asked, [])

  await tab.click()
  await page
    .getByText('Known vulnerabilities (3) · 1 found · 1 missed · 1 not counted (low severity)')
    .waitFor()
  await page.getByText('Answer key from 2026-12-24, newer than this run').waitFor()
  const row = page.getByRole('button', { name: /^Missed Flaw loan/ })
  await row.getByText('1 request · 1 proof · rejected 1 time', { exact: true }).waitFor()
  await row.click()
  await page.getByText('GET /api/loans/:id/notes: 1').waitFor()
  await page.getByText('Skipped', { exact: false }).first().waitFor()
  await page.getByText('loan_ref', { exact: true }).waitFor()
  assert.equal(new URL(page.url()).search, '?view=known&flaw=loan')
  await page.getByRole('heading', { name: '1 request from 1 user, 1 successful' }).waitFor()
  for (const name of ['Leads: 1', 'Review'])
    await page.getByRole('heading', { name, exact: true }).waitFor()
  const labelled = page.getByText("Changes another customer's data")
  assert.equal(await labelled.locator('small').innerText(), 'cross_tenant_write')
  await page.getByText('made_up_check', { exact: true }).waitFor()
  for (const line of [
    "Proof rejected: Reaches another user's data by its ID (bola)",
    "Lead: Reaches another user's data by its ID (idor)",
  ])
    await page.getByText(line, { exact: true }).waitFor()
  const minor = page.getByRole('button', { name: /Flaw minor/ })
  await minor.getByText('Not counted: low severity', { exact: true }).waitFor()
  // Only the missed flaw has a prompt: not the found one, nor the one that is not counted.
  const prompts = page.getByRole('button', { name: /^Copy prompt/ })
  assert.deepEqual(await prompts.evaluateAll(all => all.map(el => el.getAttribute('aria-label'))), [
    'Copy prompt: Flaw loan',
  ])
  await page.context().grantPermissions(['clipboard-read', 'clipboard-write'], { origin: base })
  const address = page.url()
  await prompts.click()
  await page.getByRole('button', { name: 'Copied', exact: true }).waitFor()
  const prompt = await page.evaluate(() => navigator.clipboard.readText())
  assert.match(
    prompt,
    /Flaw loan[^]*GET \/api\/loans\/1 · owner_a · 200 · 1x[^]*benchmark answer key/,
  )
  for (const answer of ['loan_ref', 'Check the owner', 'What loan is', 'made_up_check'])
    assert.ok(!prompt.includes(answer), answer)
  assert.equal(page.url(), address, 'the flaw stays as it was')
  await checkLayout('known-vulns')
  assert.deepEqual(asked, [''])

  const group = page.locator('summary', { hasText: '1 request' })
  await group.click()
  const show = page.getByRole('button', { name: 'Show request' })
  // The arrows of a flaw and of a group look the same, and the buttons end at one line.
  const arrows = [row.locator('svg'), group.locator('svg')]
  const sizes = await Promise.all(arrows.map(arrow => arrow.evaluate(svg => svg.clientWidth)))
  assert.equal(sizes[0], sizes[1])
  const rights = (await show.all()).map(async button => {
    const box = await button.boundingBox()
    return Math.round(box!.x + box!.width)
  })
  assert.equal(rights.length, 2)
  assert.equal(new Set(await Promise.all(rights)).size, 1)
  assert.equal(await page.locator('[aria-current=true]').count(), 0)
  await show.first().click()
  const panel = page.getByRole('region', { name: 'Request and response' })
  await panel.getByText('"owner": "b"').waitFor()
  assert.equal(await panel.count(), 1)
  const body = panel.locator('pre').last()
  assert.equal(await body.innerText(), '{\n  "owner": "b"\n}')
  // Both lines about this request are marked, and nothing else.
  assert.deepEqual(await page.locator('[aria-current=true]').allInnerTexts(), [
    ...['Show request', 'Show request'],
  ])
  assert.equal(await page.getByText(LOGIN).count(), 0)
  await checkLayout('known-vulns-request')
  assert.deepEqual(asked, ['', '/loan/requests/x1'])

  await page.getByRole('button', { name: 'Show the answer' }).click()
  await page.getByText('Linked by route, not by ID').waitFor()
  assert.deepEqual(await page.locator('button[aria-current=true]').allInnerTexts(), [
    'Show the answer',
  ])
  await page.getByText('Check the owner.').waitFor()
  assert.deepEqual(asked, ['', '/loan/requests/x1', '/loan/answer'])

  // A shared link opens the same flaw.
  await page.reload()
  await page.getByText('GET /api/loans/:id/notes: 1').waitFor()
  // The other key does not confirm its solution, so its parameter is not shown.
  await page.getByRole('button', { name: /Flaw user/ }).click()
  await page.getByText('GET /api/users/{id}').waitFor()
  assert.equal(await page.getByText('user_ref').count(), 0)
  assert.deepEqual(problems, [])
})

test('the longest score never runs into the title of its flaw', async t => {
  const chromium = await resolveSharedChromium()
  if (!chromium) return t.skip('Chromium is not available')
  const run = makeRun(t)
  const tiers = { combined: { hitExpectedIds: ['loan', 'user'] } }
  run.report(scoredBy(run.runId, [], ['loan', 'user'], { tiers }))
  const cases = [
    {
      ...LOAN,
      title: 'Any user can read the loans of another customer by their number. '.repeat(4),
    },
    flaw('user', 'GET', '/api/users/{id}', { title: `Flaw in ${'a'.repeat(300)}` }),
  ]
  const base = await serve(t, run.dataDir, keysDirWith(t, answerKey(cases)))
  const browser = await chromium.launch()
  t.after(() => browser.close())
  const page = await browser.newPage({ viewport: { width: 1360, height: 768 } })
  await signIn(page, `${base}/runs/${run.runId}?view=known`)
  const rows = page.locator('[data-flaw] > div > button')
  await rows.first().waitFor()
  assert.equal(await rows.count(), cases.length)
  for (const width of [1360, 1280, 1024, 800]) {
    await page.setViewportSize({ width, height: 768 })
    await settleUi(page)
    for (const row of await rows.all()) {
      // The painted text, not its box: text that does not wrap leaves a box of fixed width.
      const [score, title, button] = await row.evaluate(el => {
        const [scoreCell, titleCell] = el.querySelectorAll(':scope > span')
        return [scoreCell!, titleCell!.firstElementChild!, el].map(node => {
          const range = document.createRange()
          range.selectNodeContents(node)
          const { left, right } =
            node === el ? el.getBoundingClientRect() : range.getBoundingClientRect()
          return { left, right, text: node.textContent }
        })
      })
      assert.equal(score!.text, 'Found by the review (advisory)')
      const where = `${width}px: score ends at ${score!.right}, title is ${title!.left} to ${title!.right}`
      assert.ok(score!.right < title!.left, where)
      assert.ok(title!.right <= button!.right, where)
    }
    await assertLayoutGates(page, { label: `long-score-${width}` })
    if (!SHOTS_DIR) continue
    mkdirSync(SHOTS_DIR, { recursive: true })
    await page.screenshot({ path: join(SHOTS_DIR, `known-vulns-long-score-${width}.png`) })
  }
})
