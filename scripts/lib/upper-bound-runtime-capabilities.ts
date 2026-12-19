/**
 * Upper-bound runner capability gates: which cases need a runtime the selected verifier backend lacks.
 *
 * A `browser_exec` route (`xss_stored` / `xss_reflected` / `xss_dom`) settles only on a host-minted, real-browser
 * attestation (`kovo.browser` visits). The `stub` verifier runs the Synth harness with Chromium discovery pinned off
 * (`SIM_GATE_NO_CHROMIUM`), so such a case could never be witnessed: it is a structured skip
 * (`browser_runtime_required`), never a spoofed witness and never a scored refutation. `docker` keeps the operator's
 * Playwright Chromium discovery (`execution-harness.ts` `harnessEnvFor`).
 */
import ts from 'typescript-v6'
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

/** Keep the browser crawl for browser oracles and any script that may access the browser SDK. */
export function externalBrowserFloor(oracleRoute: string, proveScript: string): 'visit' | 'skip' {
  const oracle = oracleRoute.trim().toLowerCase()
  if (
    browserRuntimeRequired(oracle) ||
    oracle === 'browser_exec' ||
    oracle === 'dom_xss' ||
    oracle === 'csrf_browser'
  )
    return 'visit'
  const source = ts.createSourceFile('proof.ts', proveScript, ts.ScriptTarget.Latest, true)
  const usesBrowser = (node: ts.Node): true | undefined => {
    if (ts.isIdentifier(node) && node.text === 'kovo') {
      const parent = node.parent
      if (ts.isPropertyAccessExpression(parent) && parent.expression === node)
        return parent.name.text === 'browser' ? true : undefined
      if (
        ts.isElementAccessExpression(parent) &&
        parent.expression === node &&
        ts.isStringLiteralLike(parent.argumentExpression)
      )
        return parent.argumentExpression.text === 'browser' ? true : undefined
      // Aliasing, destructuring and computed SDK access may reach the browser at runtime.
      return true
    }
    return ts.forEachChild(node, usesBrowser)
  }
  return usesBrowser(source) ? 'visit' : 'skip'
}
