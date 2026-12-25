import { createFileRoute } from '@tanstack/react-router'
import { timelineResponse } from '../actions/run-timeline.ts'

export const Route = createFileRoute('/api/runs/$runId/timeline/')({
  server: {
    handlers: { GET: ({ params }) => timelineResponse({ kind: 'timeline', runId: params.runId }) },
  },
})
