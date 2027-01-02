/** `GET /openrouter/return/$signInId`: OpenRouter sent the browser back; finish that sign-in and answer the tab. */
import { actionContext } from '../server/app/action-context.ts'
import { modelsRpc } from '../server/app/rpc/models.ts'

export function openRouterReturnResponse(request: Request, signInId: string): Promise<Response> {
  const answer = new URL(request.url).searchParams
  return modelsRpc.finishOpenRouterSignIn(actionContext(), signInId, answer)
}
