/**
 * Preloaded into `scripts/serve.ts` by a test that needs the real server without a build: its entry is `src/server.ts` instead of
 * `build/server/server.js`. The run named in KOVO_TEST_RESUME_RUN is resumed once the engine has started, as a click on Resume does.
 */
import { registerHooks } from 'node:module'

const SOURCE = new URL('../../src/server.ts', import.meta.url).href
const ENTRY = `
  import app, * as server from ${JSON.stringify(SOURCE)}
  export default app
  export const initialize = server.initialize
  export async function engineStarted() {
    await server.engineStarted()
    const runId = process.env.KOVO_TEST_RESUME_RUN
    server.getAppRuntime().store.command({ requestId: crypto.randomUUID(), runId, action: 'resume' })
  }`

registerHooks({
  resolve: (specifier, context, next) =>
    specifier.endsWith('/build/server/server.js')
      ? { url: specifier, shortCircuit: true }
      : next(specifier, context),
  load: (url, context, next) =>
    url.endsWith('/build/server/server.js')
      ? { format: 'module', source: ENTRY, shortCircuit: true }
      : next(url, context),
})
