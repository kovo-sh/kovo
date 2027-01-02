import { type App, serve } from '../shared/app.ts'
import { members } from './app.ts'

export const app: App = context => members(context, () => ({ kind: 'take' }))

if (import.meta.main) await serve(app)
