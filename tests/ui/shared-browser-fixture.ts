/**
 * Shared Playwright Chromium lifecycle for the UI suites: resolve Playwright + a Chromium binary once, launch ONE
 * headless browser per test file (callers open a fresh `browser.newContext()` per case for isolation), and overlap
 * that launch with the suite's server boot so the Chromium cold start never sits on the critical path.
 */
import { execFileSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { resolve } from 'node:path'
import type { Browser } from '@playwright/test'

const REPO_ROOT = resolve(import.meta.dirname, '../..')
const PLAYWRIGHT_PACKAGES = ['@playwright/test', 'playwright-core', 'playwright'] as const
const SYSTEM_CHROMIUM = [
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
  '/usr/bin/google-chrome',
  '/usr/bin/google-chrome-stable',
]

interface PlaywrightChromium {
  executablePath(): string
  launch(options: { headless: boolean; executablePath: string; args: string[] }): Promise<Browser>
}

/** A resolved Playwright + Chromium pair; `launch()` starts one headless browser. */
export interface SharedChromium {
  executablePath: string
  launch(): Promise<Browser>
}

function bundledPath(chromium: PlaywrightChromium): string {
  try {
    return chromium.executablePath()
  } catch {
    return '' // no bundled download for this package; fall back to a system binary
  }
}

/** Resolves Playwright and a Chromium binary (bundled first, then system); `null` means the suite must skip. */
export async function resolveSharedChromium(): Promise<SharedChromium | null> {
  for (const name of PLAYWRIGHT_PACKAGES) {
    let chromium: PlaywrightChromium | undefined
    try {
      chromium = ((await import(name)) as { chromium?: PlaywrightChromium }).chromium
    } catch {
      continue // package not installed; try the next name
    }
    if (typeof chromium?.launch !== 'function') continue
    const executablePath = [bundledPath(chromium), ...SYSTEM_CHROMIUM].find(p => p && existsSync(p))
    if (!executablePath) continue
    const pw = chromium
    return {
      executablePath,
      launch: () => pw.launch({ headless: true, executablePath, args: ['--no-sandbox'] }),
    }
  }
  return null
}

/** Builds the app once when `build/server/server.js` or `build/client` is missing. */
export function ensureUiBuilt(): void {
  if (
    existsSync(resolve(REPO_ROOT, 'build/server/server.js')) &&
    existsSync(resolve(REPO_ROOT, 'build/client'))
  )
    return
  execFileSync('npm', ['run', 'build'], { cwd: REPO_ROOT, stdio: 'pipe' })
}

/**
 * Launches the shared browser concurrently with `boot()`. If either side fails, the side that succeeded is torn down
 * (browser closed / `dispose(booted)` awaited) before the first error is rethrown, so no Chromium or server process
 * outlives a failed `before()` hook.
 */
export async function launchBesideBoot<T>(
  chromium: SharedChromium,
  boot: () => Promise<T>,
  dispose: (booted: T) => Promise<void>,
): Promise<{ browser: Browser; booted: T }> {
  const [launched, booted] = await Promise.allSettled([chromium.launch(), boot()])
  if (launched.status === 'fulfilled' && booted.status === 'fulfilled') {
    return { browser: launched.value, booted: booted.value }
  }
  if (launched.status === 'fulfilled') await launched.value.close().catch(() => undefined)
  if (booted.status === 'fulfilled') await dispose(booted.value).catch(() => undefined)
  throw launched.status === 'rejected' ? launched.reason : (booted as PromiseRejectedResult).reason
}
