/** Whether a run's browser could start, from the run's own events (`orchestration/run-browser-start-log.ts`). */
import {
  BROWSER_START_CAUSES,
  browserStartsOf,
  type BrowserStartCause,
  type RunBrowserStarts,
} from '../../../shared/browser-starts.ts'
import type { Store } from '../../store.ts'

export function runBrowserStarts(store: Store, runId: string): RunBrowserStarts {
  const causes = store
    .eventsOfKinds(runId, ['browser.start_failed'])
    .map(({ detail }): BrowserStartCause => {
      const said = (detail as Readonly<Record<string, unknown>>)['cause']
      const cause = BROWSER_START_CAUSES.find(known => known === said)
      if (cause === undefined)
        throw new Error(`Unknown cause of a failed browser start: ${JSON.stringify(said)}`)
      return cause
    })
  return browserStartsOf(new Set(causes))
}
