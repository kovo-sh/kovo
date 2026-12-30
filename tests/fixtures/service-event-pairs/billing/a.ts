import { type App, serve } from '../shared/app.ts'
import { billing } from './app.ts'

export const app: App = context => billing(context, () => ({ kind: 'take' }))

if (import.meta.main) await serve(app)
