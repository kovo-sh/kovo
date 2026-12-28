/** Test-only inert script globals for a names-only realm: present by name, never called. */
import type { ProveScriptGlobals } from '../../src/server/verify/coding-prove/prove-sandbox-api.ts'

export const INERT_PROVE_SCRIPT_GLOBALS: ProveScriptGlobals = Object.freeze({
  afterEach: () => undefined,
  timers: Object.freeze({ arm: () => 0, clear: () => undefined }),
})
