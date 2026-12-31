import { createFileRoute } from '@tanstack/react-router'
import { openRouterReturnResponse } from '../actions/openrouter-return.ts'

/** Where OpenRouter sends the browser back to. `scripts/serve.ts` lets it in without a session. */
export const Route = createFileRoute('/openrouter/return/$signInId')({
  server: {
    handlers: {
      GET: ({ request, params }) => openRouterReturnResponse(request, params.signInId),
    },
  },
})
