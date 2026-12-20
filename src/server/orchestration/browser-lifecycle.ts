/**
 * Execution-side `ScopedBrowser` lifecycle helpers.
 *
 * - `releaseScopedBrowserForRun` runs on every run disposal: it evicts that run's run-scoped browser caches
 *   (`ScopedBrowser.releaseRun`) without touching other runs or the shared Chromium process, so a long-lived server keeps
 *   its warm pool across runs.
 * - `closeOwnedScopedBrowser` runs once from `Execution.stop()`: when the engine created the pool itself,
 *   it terminates the pooled Chromium child process and the `EgressLoopbackProxy` listener so a CLI
 *   process can exit naturally after `status=complete` instead of hanging on open handles.
 *
 * Both are best-effort teardown: failures surface as a single bounded `process.emitWarning` and never
 * throw into run disposal or shutdown.
 */
/** Structural subset of `ScopedBrowser` used here (both members required: no silent skip). */
export interface ScopedBrowserLifecycle {
  releaseRun(runId: string): void
  close(): Promise<void>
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
export async function closeOwnedScopedBrowser(browser: ScopedBrowserLifecycle | null | undefined, owns: boolean): Promise<void> {
  if (!owns || !browser) return
  try { await browser.close() } catch (err) { warnTeardown('close', err) }
}
