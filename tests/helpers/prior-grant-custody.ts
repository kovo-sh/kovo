/**
 * Test helpers for EP-PROBE-ISO P0-2 per-fact credential custody.
 *
 * Production records each run fact's credential custody snapshot when the hop lands (`live-egress.ts`,
 * `live-browser-visit-recorder.ts`, `broker-prove-hop.ts`); fixtures that build a fact log directly record it here, from a
 * per-persona fingerprint, before the prove host reads `priorRunGrants`.
 */
import type { HostFactLog } from '../../src/server/host-fact-log.ts'
import { recordFactCredentialCustody } from '../../src/server/verify/fact-credential-custody.ts'
import {
  evidenceFactLog,
  type ProveEvidenceBinding,
} from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import { provePriorRunGrants } from '../../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import type { RecordedProveExchange } from '../../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  roundCredentialCustodyOf,
  type RoundCredentialCustody,
} from '../../src/server/verify/coding-prove/prove-round-credential-custody.ts'

/** Record every not-yet-recorded fact's exchange-time custody: `attested` under `fpOf(actor)`, else `anonymous`. */
export function recordPersonaCustody(
  log: HostFactLog,
  fpOf: (persona: string) => string | null,
): void {
  for (const fact of log.orderedExchanges()) {
    const fp = fact.actor ? fpOf(fact.actor) : null
    recordFactCredentialCustody(
      fact,
      fp ? { kind: 'attested', fingerprint: fp, vaultHeaderNames: [] } : { kind: 'anonymous' },
    )
  }
}

/** A fixture persona directory as the pre-P0-2 tests wrote it (one fingerprint per persona label). */
export interface FixturePersonaDirectory {
  readonly personaInfoOf: (persona: string) => {
    readonly tenant: string | null
    readonly role: string | null
  }
  readonly credentialFingerprintOf: (persona: string) => string | null
}

/**
 * `provePriorRunGrants` over a fixture log whose facts get their exchange-time custody recorded first (as production
 * records it when each hop lands); counters are dropped.
 */
export function provePriorRunGrantsWithCustody(
  evidence: ProveEvidenceBinding,
  round: readonly { readonly exchangeId: string }[],
  dir: FixturePersonaDirectory,
): ReturnType<typeof provePriorRunGrants> {
  const log = evidenceFactLog(evidence)
  if (log) recordPersonaCustody(log, dir.credentialFingerprintOf)
  return provePriorRunGrants(evidence, round, {
    personaInfoOf: dir.personaInfoOf,
    onCounter: () => {},
  })
}

/** The custody of a hop with no run fact: its own attested wire fingerprint (or unattested). */
export const hopCustody = (
  ex: Pick<RecordedProveExchange, 'credentialFingerprint'>,
): RoundCredentialCustody => roundCredentialCustodyOf(undefined, ex)
