/**
 * `--dry-run` host capability lines (`layer: verify`): what the static contract checklist cannot see because it lives
 * in the run's host ports, never in the script. Informational only: a capability line never flips `dry_run_ready`
 * (the kernel alone decides whether the capability is needed for a given round).
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import type { ProveBrowserBinding } from './prove-host-core.ts'
import { oracleModeContractsOf } from './prove-preflight-linter.ts'

/** The `header_contract` registry mode whose cookie / non-ambient reads need the host Chromium witness. */
const CORS_READ_MODE = 'cors_credentialed_read'

/** Whether the call can settle as `cors_credentialed_read` (mirrors `settleHeaderContract`'s mode resolution). */
function settlesCorsRead(input: ProofScriptInput): boolean {
  if (input.mode === undefined && input.oracle.trim().toLowerCase() === 'open_redirect')
    return false
  return oracleModeContractsOf(input.oracle, input.mode).some(m => m.mode === CORS_READ_MODE)
}

/**
 * The CORS browser witness capability of a `cors_credentialed_read` call: an unavailable run browser / cross-origin read
 * port is reported with its host reason (a cookie or non-ambient credentialed read can then never confirm on this run);
 * a bound port names the persona cookie sources it seeds.
 */
export function corsBrowserWitnessDryRunLines(
  browser: ProveBrowserBinding,
  input: ProofScriptInput,
): readonly string[] {
  if (!settlesCorsRead(input)) return []
  const reason =
    browser.kind === 'unavailable'
      ? browser.reason
      : browser.crossOriginRead.kind === 'unavailable'
        ? browser.crossOriginRead.reason
        : null
  if (reason !== null) {
    return [
      `${CORS_READ_MODE} browser witness: unavailable (${reason}); a cookie or non-ambient credentialed read cannot ` +
        'confirm on this run (the kernel keeps cors_browser_witness_missing); only a lone ambient Authorization ' +
        'credential settles header-only',
    ]
  }
  return [
    `${CORS_READ_MODE} browser witness: bound; seeds the variant persona's session-bundle cookies or static Cookie ` +
      'credential (no recorded SameSite => Lax); a persona with neither for the target origin reports ' +
      'cors_probe_persona_no_browser_cookies',
  ]
}
