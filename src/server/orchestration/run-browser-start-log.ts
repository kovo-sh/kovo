/**
 * The run's durable record of a browser that could not start (`layer: orchestration`): one `browser.start_failed` event per
 * cause. The cause lies in the computer and a launch names no run, so every run being recorded gets it.
 */
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import { BROWSER_START_FAILED, type BrowserStartFailed } from '../boundary/browser/launch.ts'
import type { BrowserStartCause } from '../../shared/browser-starts.ts'

/** Record why no browser started until the answered function is called. */
export function recordRunBrowserStarts(
  event: (kind: string, message: string, detail: { readonly cause: BrowserStartCause }) => void,
): () => void {
  const recorded = new Set<BrowserStartCause>()
  const onFailed = (raw: unknown): void => {
    const { cause } = raw as BrowserStartFailed // the channel's one publisher
    if (recorded.has(cause)) return // each check tries to start one again
    try {
      event('browser.start_failed', 'Kovo could not start its browser.', { cause })
      recorded.add(cause)
    } catch (err) {
      // A throwing subscriber would end the process; the store may already be closed.
      const why = err instanceof Error ? err.message : String(err)
      console.warn(`[run-browser-start-log] browser.start_failed event dropped: ${why}`)
    }
  }
  subscribe(BROWSER_START_FAILED, onFailed)
  return () => void unsubscribe(BROWSER_START_FAILED, onFailed)
}
