/**
 * Canonical settled-visit fixtures for browser visit fakes: a `quiesced` outcome is the one visit whose silence (zero
 * binding callbacks, no attested sink) is evidence. Spread `QUIESCED_VISIT_OUTCOME` into a hand-built boundary
 * `BrowserVisitResult`; set `hydration: QUIESCED_HYDRATION` on a hand-built port `RuntimeBrowserVisitResult` or
 * render-sweep `loaded` visit.
 */
import type { RuntimeBrowserHydration } from '../../src/server/core/ports/kovo-scan-runtime.ts'

export const QUIESCED_HYDRATION: RuntimeBrowserHydration = Object.freeze({
  kind: 'quiesced',
  cycles: 1,
  network: 'observed',
  elapsedMs: 0,
})

export const QUIESCED_VISIT_OUTCOME = Object.freeze({
  kind: 'quiesced',
  hydration: Object.freeze({
    quiescence: Object.freeze({
      kind: 'quiesced',
      cycles: 1,
      revealedDetails: 0,
      network: 'observed',
      elapsedMs: 0,
    }),
    csp: Object.freeze({ kind: 'unarmed' }),
  }),
} as const)
