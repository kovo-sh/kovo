/**
 * Upper-bound runner capability gates: which cases need a runtime the selected verifier backend lacks.
 *
 * A `browser_exec` route (`xss_stored` / `xss_reflected` / `xss_dom`) settles only on a host-minted, real-browser
 * attestation (`kovo.browser` visits). The `stub` verifier runs the Synth harness with Chromium discovery pinned off
 * (`SIM_GATE_NO_CHROMIUM`), so such a case could never be witnessed: it is a structured skip
 * (`browser_runtime_required`), never a spoofed witness and never a scored refutation. `docker` keeps the operator's
 * Playwright Chromium discovery (`execution-harness.ts` `harnessEnvFor`).
 */
import { resolveOracleRoute } from '../../src/server/verify/coding-prove/prove-oracle-routing.ts'
import type { SynthVerifierKind } from './synth-llm/execution-harness.ts'

export const BROWSER_RUNTIME_REQUIRED = 'browser_runtime_required'

/** True when `oracleRoute` (canonical or alias) settles on a real-browser execution witness. */
export function browserRuntimeRequired(oracleRoute: string): boolean {
  return resolveOracleRoute(oracleRoute)?.settlement === 'browser_exec'
}

/** The skip reason for a case the `verifier` backend cannot witness, else `null` (the case runs). */
export function verifierCapabilitySkip(
  oracleRoute: string,
  verifier: SynthVerifierKind,
): typeof BROWSER_RUNTIME_REQUIRED | null {
  return verifier === 'stub' && browserRuntimeRequired(oracleRoute)
    ? BROWSER_RUNTIME_REQUIRED
    : null
}
