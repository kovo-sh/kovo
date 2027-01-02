import { type App, required, serve } from '../shared/app.ts'
import { stripeSignatureHolds } from '../shared/stripe-signature.ts'
import { billing } from './app.ts'

export const app: App = context => {
  const secret = required(context.env, 'STRIPE_WEBHOOK_SECRET')
  return billing(context, (headers, body) =>
    stripeSignatureHolds(secret, headers, body, context.now())
      ? { kind: 'take' }
      : { kind: 'answer', status: 400, body: { error: 'invalid signature' } },
  )
}

if (import.meta.main) await serve(app)
