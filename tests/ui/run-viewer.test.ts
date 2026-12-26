/** The run viewer's built pages in a real browser: Kovo's timeline components at the viewer's own addresses. */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test, { type TestContext } from 'node:test'
import { createProjectPersona } from '../../src/server/boundary/custody/vault.ts'
import { liveHostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import { openLoopTimeline } from '../../src/server/observability/loop-timeline.ts'
import { Store } from '../../src/server/store.ts'
import { RunViewer } from '../../tools/run-viewer/server/app.ts'
import { assertLayoutGates, settleUi } from './_gates.ts'
import { resolveSharedChromium } from './shared-browser-fixture.ts'

const REPO_ROOT = resolve(import.meta.dirname, '../..')
const SHOTS_DIR = process.env.KOVO_UI_SHOTS_DIR ?? ''
const TOKEN = 'test-token-0123456789-0123456789-abcdef'
const ORIGIN = 'https://app-a.example'

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-ui-run-viewer-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** One run whose Root ran a shell command that called the leads board. */
async function recordRun(dataDir: string): Promise<string> {
  const store = new Store(dataDir)
  const { id: projectId } = store.createProject({
    ...{ requestId: randomUUID(), name: 'app-a', seeds: [ORIGIN], environment: 'public' },
  })
  const persona = createProjectPersona(store, {
    ...{ requestId: randomUUID(), projectId, handle: 'owner_a', roleLabel: 'Owner' },
    ...{ originAllowlist: [ORIGIN], authKind: 'bearer', secret: 'planted-login-7f3a9c21e4b8d605' },
    canaryMarkers: [],
  })
  const { id: runId } = store.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'Check app-a', sourceMode: 'public' },
    ...{ capabilityTier: 2, approvedPersonaIds: [persona.id], budgetUsd: 1, budgetRequests: 0 },
    ...{ maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5 },
  })
  const loop = openLoopTimeline(store, runId, randomUUID(), liveHostRuntime)
  const root = loop.openAgent({
    ...{ kind: 'root', sessionId: 'root', signal: new AbortController().signal, scrub: String },
  })
  const call = { id: 'call_shell', function: { name: 'bash' } }
  root.beginTurn(1)
  await root.ask(1, async () => ({
    ...{ model: 'mock-model', finishReason: 'tool_calls', toolCalls: [call] },
    usage: { inputTokens: 900, cachedInputTokens: 0, outputTokens: 80, costUsd: 0.001 },
  }))
  await root.tool(call, async facts => {
    facts.describe(() => ({ kind: 'shell' }))
    const relayed = { builtin: 'kovo-board', argv: ['claim', '5'], stdin: undefined }
    await root.relayed({ ...relayed, save: () => null }, async own => {
      const move = { kind: 'claimed', seq: 5, route: 'GET /api/items/:id' } as const
      own.describe(() => ({ kind: 'leads_board', leads: [move] }))
      return { exitCode: 0, text: 'claimed #5' }
    })
    return { exitCode: 0, text: '' }
  })
  store.close()
  return runId
}

test('the viewer shows a run at its own addresses, with nothing on the console', async t => {
  const chromium = await resolveSharedChromium()
  if (!chromium) return t.skip('Chromium is not available')
  const pagesDir = tempDir(t)
  const vite = join(REPO_ROOT, 'node_modules/vite/bin/vite.js')
  const build = ['build', 'tools/run-viewer', '--outDir', pagesDir, '--emptyOutDir']
  execFileSync(process.execPath, [vite, ...build], { cwd: REPO_ROOT, stdio: 'pipe' })
  const dataDir = tempDir(t)
  const runId = await recordRun(dataDir)
  const viewer = new RunViewer({
    roots: [dataDir],
    auth: { kind: 'token', token: TOKEN },
    pagesDir,
    workRoot: tempDir(t),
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
  const problems: string[] = []
  page.on('console', message => {
    if (message.type() === 'error' || message.type() === 'warning') problems.push(message.text())
  })
  page.on('pageerror', error => problems.push(String(error)))
  // The policy report itself: a page can swallow the error, and the browser may word it differently.
  await page.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', event =>
      console.error(`policy: ${event.violatedDirective} ${event.sourceFile}`),
    )
  })
  const checkLayout = async (name: string) => {
    for (const [width, height] of [
      [1280, 720],
      [1440, 900],
    ] as const) {
      await page.setViewportSize({ width, height })
      for (const colorScheme of ['light', 'dark'] as const) {
        await page.emulateMedia({ colorScheme })
        await settleUi(page)
        await assertLayoutGates(page, { label: `${name} ${width} ${colorScheme}` })
        if (!SHOTS_DIR) continue
        mkdirSync(SHOTS_DIR, { recursive: true })
        await page.screenshot({ path: join(SHOTS_DIR, `${name}-${width}-${colorScheme}.png`) })
      }
    }
  }

  await page.goto(`${base}/`)
  await page.getByLabel('Access token').fill(TOKEN)
  // The sign-in page is itself a 401, which the browser reports.
  assert.equal(problems.length, 1, problems.join('\n'))
  assert.match(problems.splice(0)[0]!, /401/)
  await page.getByRole('button', { name: 'Sign in' }).click()

  await page.locator(`a[href="/runs/${runId}"]`).waitFor()
  await checkLayout('viewer-runs')
  assert.deepEqual(problems, [], 'the runs list')

  await page.locator(`a[href="/runs/${runId}"]`).click()
  await page.locator('[data-row]').first().waitFor()
  await page.goto(`${base}/runs/${runId}?open=continuous_loop&agent=root`)
  await page.locator('[data-turn]').first().waitFor()
  await checkLayout('viewer-run')
  assert.deepEqual(problems, [], 'the timeline and chat')

  await page.locator('a[data-step]').first().click()
  await page.getByRole('heading', { name: 'run a shell command' }).waitFor()
  assert.equal(new URL(page.url()).pathname, `/runs/${runId}`)
  assert.notEqual(new URL(page.url()).searchParams.get('step'), null)
  await checkLayout('viewer-step')
  const shell = page.url()
  // From one step's details to another's and back, still inside the viewer and still knowing the chat.
  await page.getByRole('link', { name: 'use the leads board' }).click()
  await page.getByRole('heading', { name: 'use the leads board' }).waitFor()
  assert.equal(new URL(page.url()).pathname, `/runs/${runId}`)
  assert.notEqual(new URL(page.url()).searchParams.get('step'), null)
  assert.equal(new URL(page.url()).searchParams.get('agent'), 'root')
  await page.getByRole('link', { name: 'run a shell command' }).click()
  await page.getByRole('heading', { name: 'run a shell command' }).waitFor()
  assert.equal(page.url(), shell)
  assert.deepEqual(problems, [], 'the step details')
})
