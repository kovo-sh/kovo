// How much of the app's route list a run requested: the one reader behind Surface, the endpoint list, the report and
// the headline. Pure functions, no React.
import { readRunCoverageSummary } from '../../shared/coverage-summary.ts'
import type { RunCoverageSurface } from '../../shared/coverage-summary.ts'

type RecordedRoutes = Extract<RunCoverageSurface, { kind: 'recorded' }>

export type RouteReading =
  /** What the run's own route ledger (`route-coverage.json`) said when the report was saved. */
  | RecordedRoutes
  /** No saved ledger (a run still going, or an older report): only the stored endpoint rows can be counted. */
  | { readonly kind: 'listed'; readonly listed: number; readonly requested: number }

/** The route ledger a report saved; `null`: it saved none, which is never the same as zero routes. */
export function recordedRoutes(reportBody: unknown): RecordedRoutes | null {
  const read = readRunCoverageSummary(reportBody)
  if (read.kind !== 'valid' || read.summary.surface.kind !== 'recorded') return null
  return read.summary.surface
}

/** Every request marks its endpoint row with the same class, so a marked row means "requested", never "tested". */
export const wasRequested = (endpoint: { testedClasses: readonly string[] }): boolean =>
  endpoint.testedClasses.length > 0

export function readRoutes(
  reportBody: unknown,
  endpoints: readonly { testedClasses: readonly string[] }[],
): RouteReading {
  return (
    recordedRoutes(reportBody) ?? {
      kind: 'listed',
      listed: endpoints.length,
      requested: endpoints.filter(wasRequested).length,
    }
  )
}
