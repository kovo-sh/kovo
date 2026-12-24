/** The real Chromium, `vite build` bundle and `kovo inspect serve` CLI the `tests/ui/inspect-w*` suites drive. */
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import type { Browser, BrowserType, Page } from 'playwright-core'
import { spawnDisposable } from './disposable.ts'

const ROOT = join(import.meta.dirname, '..', '..')
const BUILD = join(ROOT, 'build')
const HARDENED = [
  '--disable-proto=delete',
  '--enable-experimental-regexp-engine-on-excessive-backtracks',
  '--regexp-backtracks-before-fallback=10000',
]
const SYSTEM_CHROMIUM = ['/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/google-chrome']

/**
 * The suite's own `playwright-core` Chromium (each `tests/ui` suite loads Playwright itself), or why it is unavailable
 * (the test then skips, like every UI suite).
 */
export async function launchChromium(chromium: BrowserType): Promise<Browser | string> {
  let bundled = ''
  try {
    bundled = chromium.executablePath()
  } catch {
    bundled = '' // no bundled browser: fall back to a system Chromium
  }
  const executablePath = [bundled, ...SYSTEM_CHROMIUM].find(p => p && existsSync(p))
  if (!executablePath) return 'Chromium unavailable'
  return chromium.launch({ headless: true, executablePath, args: ['--no-sandbox'] })
}

/** The real UI bundle, rebuilt when missing or when it predates the expected-vulnerability overlay. */
export function ensureFreshBuild(): void {
  const assets = join(BUILD, 'client', 'assets')
  const fresh =
    existsSync(join(BUILD, 'server', 'server.js')) &&
    existsSync(assets) &&
    readdirSync(assets).some(
      f =>
        f.endsWith('.js') && readFileSync(join(assets, f), 'utf8').includes('dev-graph-vuln-tally'),
    )
  if (!fresh) execFileSync('npm', ['run', 'build'], { cwd: ROOT, stdio: 'pipe' })
}

/** SHA-256 of every SQLite file under `dir` (recursive), keyed by relative path; a new `-wal` / `-shm` is a new key. */
export function sqliteTree(dir: string): Record<string, string> {
  const out: Record<string, string> = {}
  const walk = (d: string): void => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, e.name)
      if (e.isDirectory()) walk(p)
      else if (e.name.includes('.sqlite'))
        out[relative(dir, p)] = createHash('sha256').update(readFileSync(p)).digest('hex')
    }
  }
  walk(dir)
  return out
}

/** The real `kovo inspect serve` CLI over `dataDir` and the real UI bundle; resolves to its origin. */
export async function startInspectCli(
  t: { after(fn: () => void): void },
  dataDir: string,
  overlayArgs: readonly string[],
): Promise<string> {
  const args = [
    'scripts/cli.ts',
    'inspect',
    'serve',
    '--port',
    '0',
    '--data-dir',
    dataDir,
    '--ui-build',
    BUILD,
  ]
  const { child } = spawnDisposable(t, process.execPath, [...HARDENED, ...args, ...overlayArgs], {
    cwd: ROOT,
    env: { ...process.env, NODE_ENV: 'test', KOVO_ALLOW_UNHARDENED_NODE_FOR_TEST: '1' },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let out = ''
  child.stderr?.on('data', chunk => (out += chunk))
  return new Promise<string>((resolveUrl, rejectUrl) => {
    child.stdout?.on('data', chunk => {
      out += chunk
      const found = /listening on (http:\/\/127\.0\.0\.1:\d+) /.exec(out)
      if (found) resolveUrl(found[1]!)
    })
    child.once('close', code => rejectUrl(new Error(`inspect serve exited ${code}: ${out}`)))
  })
}

/** Open a run URL and wait until the page has hydrated and settled its one dev-mode capabilities probe. */
export async function openRun(page: Page, url: string): Promise<number> {
  const probed = page.waitForResponse(
    r => new URL(r.url()).pathname === '/api/inspect/capabilities',
  )
  await page.goto(url, { waitUntil: 'load' })
  return (await probed).status()
}

/** Open the workflow view and switch it from the default list to the graph; resolves once worker cards render. */
export async function openGraph(page: Page, url: string): Promise<void> {
  await openRun(page, url)
  const graph = page.getByRole('radio', { name: 'Graph' })
  await graph.click()
  await page.locator('[data-wf-kind="worker"]').first().waitFor()
}
