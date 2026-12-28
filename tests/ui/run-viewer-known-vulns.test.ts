/** The run viewer's "Known vulnerabilities" page in a real browser, from its tab to one request's saved bodies. */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync } from 'node:fs'
import type { AddressInfo } from 'node:net'
import { join, resolve } from 'node:path'
import test from 'node:test'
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

test('the page opens from its tab, and asks for a body only when one is clicked', async t => {
  const chromium = await resolveSharedChromium()
  if (!chromium) return t.skip('Chromium is not available')
  const pagesDir = tempDir(t)
  const vite = join(REPO_ROOT, 'node_modules/vite/bin/vite.js')
  const build = ['build', 'tools/run-viewer', '--outDir', pagesDir, '--emptyOutDir']
  execFileSync(process.execPath, [vite, ...build], { cwd: REPO_ROOT, stdio: 'pipe' })

  const run = makeRun(t)
  run.send(
    { id: 'x1', path: '/api/loans/1', body: `{"token":"${LOGIN}"}`, answer: '{"owner":"b"}' },
    { id: 'x2', path: '/api/loans/1/notes' },
  )
  run.proof({ targetExchangeId: 'x1', rejectedBy: 'made_up_code' })
  run.lead('l1', 'GET /api/loans/:id')
  const skipped = { kind: 'skipped', reason: 'own_object_disclosed', detail: null }
  run.review(plan(planned('l1', 'GET /api/loans/:id', skipped)))
  run.report(scoredBy(run.runId, ['user'], ['loan']))
  const solution = {
    solutionText: 'Check the owner.',
    solutionMatch: 'unique_route',
    parameter: 'loan_ref',
  }
  const cases = [
    { ...LOAN, ...solution },
    flaw('user', 'GET', '/api/users/{id}', { parameter: 'user_ref' }),
  ]
  const keysDir = keysDirWith(t, answerKey(cases, { keyDate: '2026-12-24', keyCommit: 'key-2' }))
  const viewer = new RunViewer({
    ...{ roots: [run.dataDir], auth: { kind: 'token', token: TOKEN }, pagesDir },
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
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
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
    for (const colorScheme of ['light', 'dark'] as const) {
      await page.emulateMedia({ colorScheme })
      await settleUi(page)
      await assertLayoutGates(page, { label: `${name} ${colorScheme}` })
      if (!SHOTS_DIR) continue
      mkdirSync(SHOTS_DIR, { recursive: true })
      await page.screenshot({ path: join(SHOTS_DIR, `${name}-${colorScheme}.png`) })
    }
  }

  await page.goto(`${base}/runs/${run.runId}`)
  await page.getByLabel('Access token').fill(TOKEN)
  await page.getByRole('button', { name: 'Sign in' }).click()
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
  await page.getByText('Known vulnerabilities (2) · 1 found · 1 missed').waitFor()
  await page.getByText('Answer key from 2026-12-24, newer than this run').waitFor()
  await page.getByRole('button', { name: /Flaw loan/ }).click()
  await page.getByText('GET /api/loans/:id/notes: 1').waitFor()
  await page.getByText('Skipped', { exact: false }).first().waitFor()
  await page.getByText('loan_ref', { exact: true }).waitFor()
  assert.equal(new URL(page.url()).search, '?view=known&flaw=loan')
  await checkLayout('known-vulns')
  assert.deepEqual(asked, [''])

  await page.getByText('Requests: 1', { exact: true }).last().click()
  await page.getByRole('button', { name: 'Show request' }).first().click()
  await page.getByText('{"owner":"b"}').waitFor()
  assert.equal(await page.getByText(LOGIN).count(), 0)
  await checkLayout('known-vulns-request')
  assert.deepEqual(asked, ['', '/loan/requests/x1'])

  await page.getByRole('button', { name: 'Show the answer' }).click()
  await page.getByText('Linked by route, not by ID').waitFor()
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
