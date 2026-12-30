import { type App, required, serve } from '../shared/app.ts'
import { svixSignatureHolds } from '../shared/svix-signature.ts'
import { signupEvents } from './app.ts'

export const app: App = context => {
  const secret = required(context.env, 'CLERK_WEBHOOK_SIGNING_SECRET')
  return signupEvents(context, (headers, body) =>
    svixSignatureHolds(secret, headers, body, context.now())
      ? { kind: 'take' }
      : { kind: 'answer', status: 401, body: { error: 'invalid signature' } },
  )
}

if (import.meta.main) await serve(app)
