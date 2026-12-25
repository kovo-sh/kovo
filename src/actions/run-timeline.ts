/** Binds the team-only run timeline API to the process store, so the routes stay thin handler bindings. */
import { runTimelineResponse, type RunTimelineQuery } from '../server/api/routes/run-timeline.ts'
import { store } from '../server/app-runtime.ts'

export const timelineResponse = (query: RunTimelineQuery): Response =>
  runTimelineResponse(store, query)
