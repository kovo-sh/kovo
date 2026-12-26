/**
 * Browser-trace composite bridge (`layer: verify`): projects one host-recorded, attestation-armed `kovo.browser`
 * navigation (`BrowserAttestationRecord`, whose `navigationId` the round minted) into the run fact log's
 * `HostBrowserTrace` side channel, so composite receipts can bind a browser hop by correlation id.
 *
 * Every field comes from host custody, never the script: `actorPersona` is the persona `kovo.browser` validated
 * against the round's drivable handles before any lease opened, `sinks` names `browser_exec` only when the host
 * attestor verified a callback carrying the armed nonce from a host-read executing frame (`callback !== null` with a
 * non-zero count; escaped markup or a CSP-blocked clean twin records `[]`), and `correlationIds` pair the navigation
 * id with a SHA-256 digest of the armed nonce (the nonce plaintext never enters the fact log).
 */
import { createHash } from 'node:crypto'
import type { HostBrowserTrace } from '../../core/receipts/receipt-records.ts'
import { assertNever } from '../../run-status.ts'
import type { ProveEvidenceBinding } from './prove-host-ports.ts'
import type { BrowserAttestationRecord } from './prove-round-state.ts'

/** The one sink a projected trace may name: host-verified in-page execution of the armed nonce. */
const BROWSER_EXEC_TRACE_SINK = 'browser_exec'

/** Correlation digest of an armed attestation nonce (`sha256:<hex>`); the plaintext stays in round custody. */
const browserNonceDigestOf = (nonce: string): string =>
  `sha256:${createHash('sha256').update(nonce, 'utf8').digest('hex')}`

const originOf = (url: string): string => (URL.canParse(url) ? new URL(url).origin : url)

/** Pure projection of one recorded armed navigation into a `HostBrowserTrace`. */
function browserTraceOf(rec: BrowserAttestationRecord): HostBrowserTrace {
  const executed = rec.callback !== null && rec.callbackCount > 0 ? rec.callback : null
  return {
    id: rec.navigationId,
    // The executing frame's host-read origin when it attested; otherwise the origin-checked start URL's.
    origin: executed === null ? originOf(rec.navigatedUrls[0]) : executed.frameOrigin,
    sinks: executed === null ? [] : [BROWSER_EXEC_TRACE_SINK],
    correlationIds: [rec.navigationId, browserNonceDigestOf(rec.attestationNonce)],
    actorPersona: rec.persona,
    timestampMs: executed === null ? rec.endedAtMs : executed.attestedAtMs,
  }
}

/** Where a projected trace went: the bound run fact log, or nowhere because the host bound none (with its reason). */
export type BrowserTraceProjection =
  | { readonly kind: 'recorded'; readonly trace: Readonly<HostBrowserTrace> }
  | { readonly kind: 'unbound'; readonly reason: string }

/** Record the navigation's trace on the bound fact log (exhaustive over `ProveEvidenceBinding`). */
export function projectBrowserTrace(
  evidence: ProveEvidenceBinding,
  rec: BrowserAttestationRecord,
): BrowserTraceProjection {
  switch (evidence.kind) {
    case 'recorded':
      return { kind: 'recorded', trace: evidence.factLog.recordBrowserTrace(browserTraceOf(rec)) }
    case 'unbound':
      return { kind: 'unbound', reason: evidence.reason }
    default:
      return assertNever(evidence, 'ProveEvidenceBinding')
  }
}
