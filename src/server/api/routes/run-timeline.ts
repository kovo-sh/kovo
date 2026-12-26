/**
 * Team-only read API behind the run timeline page:
 *   GET /api/runs/$runId/timeline            the phase / step / atomic-step tree
 *   GET /api/runs/$runId/timeline/$stepId    one atomic step with its full detail
 *
 * Without the dev setting every request gets the same 404, before the run is looked up.
 */
import { id } from '../../../domain.ts'
import { isRunTimelineEnabled } from '../../core/config/index.ts'
import {
  buildRunTimeline,
  buildTimelineStepPage,
  RUN_TIMELINE_EVENT_KINDS,
  type RunTimelineEvent,
} from '../../observability/run-timeline-tracer.ts'

export type { RunTimeline, TimelineStepPage } from '../../observability/run-timeline-tracer.ts'

export interface RunTimelineStore {
  run(runId: string): { readonly status: string }
  /** Throws when the run belongs to another tenant. */
  getRunTenant(runId: string): string
  eventsOfKinds(runId: string, kinds: readonly string[]): readonly RunTimelineEvent[]
}

export type RunTimelineQuery =
  | { readonly kind: 'timeline'; readonly runId: string }
  | { readonly kind: 'step'; readonly runId: string; readonly stepId: string }

const HEADERS = { 'cache-control': 'no-store' }
const refuse = (status: 400 | 404, text: string) => new Response(text, { status, headers: HEADERS })

/** `openStore` runs only once the setting and the run ID have passed. */
export function runTimelineResponse(
  openStore: () => RunTimelineStore,
  query: RunTimelineQuery,
): Response {
  if (!isRunTimelineEnabled()) return refuse(404, 'Not found.')
  if (!id.safeParse(query.runId).success) return refuse(400, 'Invalid run ID.')
  const store = openStore()
  let status: string
  try {
    status = store.run(query.runId).status
    store.getRunTenant(query.runId)
  } catch {
    return refuse(404, 'Run not found.') // same answer for a missing run and another tenant's run
  }
  const events = store.eventsOfKinds(query.runId, RUN_TIMELINE_EVENT_KINDS)
  const executing = status === 'running'
  switch (query.kind) {
    case 'timeline':
      return Response.json(
        { runId: query.runId, ...buildRunTimeline(events, executing) },
        { headers: HEADERS },
      )
    case 'step': {
      const page = buildTimelineStepPage(events, executing, query.stepId)
      if (!page) return refuse(404, 'Step not found.')
      return Response.json({ runId: query.runId, ...page }, { headers: HEADERS })
    }
  }
}
