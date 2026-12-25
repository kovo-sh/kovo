import { createFileRoute } from '@tanstack/react-router'
import { timelineResponse } from '../actions/run-timeline.ts'

export const Route = createFileRoute('/api/runs/$runId/timeline/$stepId')({
  server: {
    handlers: {
      GET: ({ params }) =>
        timelineResponse({ kind: 'step', runId: params.runId, stepId: params.stepId }),
    },
  },
})
