/**
 * Execution-side `ScopedBrowser` lifecycle helpers.
 *
 * - `releaseScopedBrowserForRun` runs on every run disposal: it evicts that run's run-scoped browser caches
 *   (`ScopedBrowser.releaseRun`) without touching other runs or the shared Chromium process, so a long-lived server keeps
 *   its warm pool across runs.
 * - `closeOwnedScopedBrowser` runs once from `Execution.stop()`: when the engine created the pool itself,
 *   it terminates the pooled Chromium child process and the `EgressLoopbackProxy` listener so a CLI
 *   process can exit naturally after `status=complete` instead of hanging on open handles. A close that has not settled
 *   within `BROWSER_TEARDOWN_STEP_DEADLINE_MS` is given up and its Chromium killed; each end is a teardown event.
 *
 * Both are best-effort teardown: failures surface as a single bounded `process.emitWarning` and never
 * throw into run disposal or shutdown.
 */
import { disposeBounded } from '../boundary/browser/browser-resource-custody.ts'
import { BROWSER_TEARDOWN_STEP_DEADLINE_MS } from '../run-safety-budgets.ts'
import { startTeardownStep, type TeardownEmit } from './teardown-steps.ts'

/** Structural subset of `ScopedBrowser` used here (every member required: no silent skip). */
export interface ScopedBrowserLifecycle {
  releaseRun(runId: string): void
  close(): Promise<void>
  /** Kills every Chromium that outlived `close()` and returns their pids. */
  killChromium(): Promise<readonly number[]>
}

function warnTeardown(op: string, err: unknown): void {
  const message = (err instanceof Error ? err.message : String(err)).slice(0, 200)
  try { process.emitWarning(`ScopedBrowser ${op} failed during teardown: ${message}`, { code: 'KOVO_BROWSER_TEARDOWN' }) } catch { /* warning sink unavailable */ }
}

/** Evict only `runId`'s run-scoped browser caches (no browser bound: nothing to release). */
export function releaseScopedBrowserForRun(browser: ScopedBrowserLifecycle | null | undefined, runId: string): void {
  if (!browser) return
  try {
    browser.releaseRun(runId)
  } catch (err) {
    warnTeardown('releaseRun', err)
  }
}

/** Close the pooled Chromium process + loopback egress proxy, but only when the caller owns the browser. */
export async function closeOwnedScopedBrowser(
  browser: ScopedBrowserLifecycle | null | undefined,
  owns: boolean,
  emit: TeardownEmit,
): Promise<void> {
  if (!owns || !browser) return
  const end = startTeardownStep(emit, 'browser_close')
  const deadlineMs = BROWSER_TEARDOWN_STEP_DEADLINE_MS
  const close = await disposeBounded('ScopedBrowser', () => browser.close())
  let killedPids: readonly number[] = []
  try {
    killedPids = await browser.killChromium()
  } catch (err) {
    warnTeardown('killChromium', err)
    end({ state: 'failed', error: 'a Chromium that outlived its close could not be killed' })
    return
  }
  if (killedPids.length > 0) end({ state: 'force_killed', close, deadlineMs, killedPids })
  else if (close === 'timed_out') end({ state: 'abandoned', deadlineMs })
  else if (close === 'failed') end({ state: 'failed', error: 'see the KOVO_BROWSER_TEARDOWN_FAILED warning' })
  else end({ state: 'done' })
}
