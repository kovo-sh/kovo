import { type App, serve } from '../shared/app.ts'
import { signupEvents } from './app.ts'

export const app: App = context => signupEvents(context, () => ({ kind: 'take' }))

if (import.meta.main) await serve(app)
