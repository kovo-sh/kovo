/**
 * OB-W2A prep 8 resolve hook, imported first by the replay worker (before it loads the canary): resolves ONLY the
 * canary's Stage 1 (`tenancy-canary-admission.ts`, the C95-S4 split owner of the `createdObjectBinding` call) import of
 * `tenancy-created-id.ts` to the PRG shadow spy (`prg-leg-spy.ts`). No other import is touched, no source text is
 * rewritten, and the working tree is never modified.
 */
import { registerHooks } from 'node:module'

const KERNEL = new URL('../../src/server/kernel/', import.meta.url)
const CANARY_URL = new URL('oracles/tenancy-canary-admission.ts', KERNEL).href
const CREATED_URL = new URL('oracles/tenancy-created-id.ts', KERNEL).href
const SPY_URL = new URL('prg-leg-spy.ts', import.meta.url).href

registerHooks({
  resolve(specifier, context, nextResolve) {
    const resolved = nextResolve(specifier, context)
    return context.parentURL === CANARY_URL && resolved.url === CREATED_URL
      ? { ...resolved, url: SPY_URL }
      : resolved
  },
})
