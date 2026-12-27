/**
 * Load hook (import it first, or `node --import` it): this process reads `PROVE_ARTIFACT_VERSION` as `2`, the value the
 * SDK v2 cutover ships, so a stored v1 artifact reaches every real reader as retired. Only that one constant changes; no
 * seam is replaced. Import `src/` modules dynamically after it. Once `main` ships version 2 this hook is a no-op.
 */
import { registerHooks } from 'node:module'

const VERSION_DECLARATION = /(export const PROVE_ARTIFACT_VERSION = )\d+/

registerHooks({
  load(url, context, nextLoad) {
    const loaded = nextLoad(url, context)
    if (!url.endsWith('/src/server/verify/coding-prove/prove-artifact.ts')) return loaded
    const source =
      typeof loaded.source === 'string'
        ? loaded.source
        : new TextDecoder().decode(loaded.source ?? undefined)
    if (!VERSION_DECLARATION.test(source))
      throw new Error('prove-artifact-v2-hook: PROVE_ARTIFACT_VERSION declaration not found')
    return {
      ...loaded,
      source: source.replace(VERSION_DECLARATION, (_all, head: string) => `${head}2`),
    }
  },
})
