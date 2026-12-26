/**
 * Host API requests answered ahead of the web app's router (`src/server.ts`). The team-only run timeline is matched here
 * so it stays out of the generated client route tree.
 */
import { store } from '../app-runtime.ts'
import { runTimelineResponse } from './routes/run-timeline.ts'

const TIMELINE = new URLPattern({ pathname: '/api/runs/:runId/timeline' })
const TIMELINE_STEP = new URLPattern({ pathname: '/api/runs/:runId/timeline/:stepId' })

/** The response to a host API request, or null for a request the web app's router owns. */
export function hostApiResponse(request: Request): Response | null {
  if (request.method !== 'GET') return null
  const step = TIMELINE_STEP.exec(request.url)?.pathname.groups
  if (step?.runId && step.stepId)
    return runTimelineResponse(store, { kind: 'step', runId: step.runId, stepId: step.stepId })
  const runId = TIMELINE.exec(request.url)?.pathname.groups.runId
  return runId ? runTimelineResponse(store, { kind: 'timeline', runId }) : null
}
