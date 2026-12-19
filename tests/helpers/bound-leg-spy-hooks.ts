/**
 * OB-W2A prep 6 resolve hook, imported first by the replay worker (before it loads the canary): resolves `tenancy-graph-binding.ts`'s import of `object-binding-legs.ts` to
 * the recording spy (`bound-leg-spy.ts`). No other import is touched, no source text is rewritten, and the working
 * tree is never modified: the redirect lives only in the importing thread's module resolution.
 */
import { registerHooks } from 'node:module'

const SUPPORT = new URL('../../src/server/kernel/support/', import.meta.url)
const BINDING_URL = new URL('tenancy-graph-binding.ts', SUPPORT).href
const LEGS_URL = new URL('object-binding-legs.ts', SUPPORT).href
const SPY_URL = new URL('bound-leg-spy.ts', import.meta.url).href

registerHooks({
  resolve(specifier, context, nextResolve) {
    const resolved = nextResolve(specifier, context)
    return context.parentURL === BINDING_URL && resolved.url === LEGS_URL
      ? { ...resolved, url: SPY_URL }
      : resolved
  },
})
