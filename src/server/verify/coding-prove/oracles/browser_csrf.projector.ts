/**
 * DJBLH W1-A1 `browser_csrf` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the kernel's
 * `BrowserCsrfInput` is the host browser stack's sealed custody (the CDP-recorded cross-site request, its
 * protected-state readbacks and the unauthenticated twin), so every field is sealed host custody. Settled by the
 * untouched kernel and returned verbatim (no KIS codec captures this family yet). Data only.
 */
import { evaluateBrowserCsrf } from '../../../kernel/index.ts'
import type { BrowserCsrfInput } from '../../../kernel/oracles/browser-csrf.ts'
import { defineGraphProjector } from '../projector/exchange-id-projector.ts'

export const projector = defineGraphProjector<'browser_csrf', BrowserCsrfInput>({
  family: 'browser_csrf',
  inputs: {
    targetOrigin: 'required',
    canaryOrigin: 'required',
    custody: 'required',
    beforeReadback: 'required',
    crossSiteRequest: 'required',
    afterReadback: 'required',
    unauthTwin: 'optional',
  },
  pointers: {},
  sdkAliases: {},
  settle: input => ({ kind: 'direct', verdict: evaluateBrowserCsrf(input) }),
})
