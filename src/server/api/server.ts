/**
 * Host API requests answered ahead of the web app's router (`src/server.ts`). The team-only run timeline is matched here
 * so it stays out of the generated client route tree.
 */
import { store } from '../app-runtime.ts'
import { runTimelineResponse, type RunTimelineQuery } from './routes/run-timeline.ts'

const TIMELINE = new URLPattern({ pathname: '/api/runs/:runId/timeline' })
const TIMELINE_AGENT = new URLPattern({ pathname: '/api/runs/:runId/timeline/agents/:agentId' })
const TIMELINE_TURN = new URLPattern({ pathname: '/api/runs/:runId/timeline/turns/:turnId' })
const TIMELINE_STEP = new URLPattern({ pathname: '/api/runs/:runId/timeline/:stepId' })

function timelineQueryOf(url: string): RunTimelineQuery | null {
  const groups = (pattern: URLPattern) => pattern.exec(url)?.pathname.groups ?? {}
  const { runId } = groups(TIMELINE)
  if (runId) return { kind: 'timeline', runId }
  const step = groups(TIMELINE_STEP)
  if (step.runId && step.stepId) return { kind: 'step', runId: step.runId, stepId: step.stepId }
  const agent = groups(TIMELINE_AGENT)
  if (agent.runId && agent.agentId)
    return { kind: 'agent', runId: agent.runId, agentId: agent.agentId }
  const turn = groups(TIMELINE_TURN)
  if (turn.runId && turn.turnId) return { kind: 'turn', runId: turn.runId, turnId: turn.turnId }
  return null
}

/** The response to a host API request, or null for a request the web app's router owns. */
export function hostApiResponse(request: Request): Response | null {
  if (request.method !== 'GET') return null
  const query = timelineQueryOf(request.url)
  return query && runTimelineResponse(store, query)
}
