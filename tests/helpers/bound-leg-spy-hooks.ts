/**
 * OB-W2A prep 6 / 7 resolve hook, imported first by the replay worker (before it loads the canary): resolves
 * `tenancy-graph-binding.ts`'s import of `object-binding-legs.ts` to the recording spy (`bound-leg-spy.ts`), and
 * `tenancy-canary.ts`'s import of `tenancy-graph-binding.ts` to the legacy-anchor observer (`victim-node-spy.ts`). No
 * other import is touched, no source text is rewritten, and the working tree is never modified: the redirect lives only
 * in the importing thread's module resolution.
 */
import { registerHooks } from 'node:module'

const KERNEL = new URL('../../src/server/kernel/', import.meta.url)
const CANARY_URL = new URL('oracles/tenancy-canary.ts', KERNEL).href
const BINDING_URL = new URL('support/tenancy-graph-binding.ts', KERNEL).href
const LEGS_URL = new URL('support/object-binding-legs.ts', KERNEL).href
const REDIRECTS: ReadonlyMap<string, readonly [string, string]> = new Map([
  [BINDING_URL, [LEGS_URL, new URL('bound-leg-spy.ts', import.meta.url).href]],
  [CANARY_URL, [BINDING_URL, new URL('victim-node-spy.ts', import.meta.url).href]],
])

registerHooks({
  resolve(specifier, context, nextResolve) {
    const resolved = nextResolve(specifier, context)
    const redirect = context.parentURL === undefined ? undefined : REDIRECTS.get(context.parentURL)
    return redirect !== undefined && resolved.url === redirect[0]
      ? { ...resolved, url: redirect[1] }
      : resolved
  },
})
