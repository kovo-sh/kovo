/**
 * PGI W1.11-C1: the host-minted run canaries of a tenancy mint ledger (pure leaf shared by the legacy handle veto and
 * the causal handle-flow callers; moved verbatim from `oracles/tenancy-handle-veto.ts`).
 */
import type { HostCanaryMintRecord } from './tenancy-types.ts'
import { isHighEntropyTenancyCanary, isValidBaselineObjectId } from './value-provenance.ts'

/** TENANCY-ANON-HASH: high-entropy host-minted canaries (the verified mutationCanary is a ledger record) are never
 * server-issued handles; weak / formatted ledger values stay candidates. */
/** Stage-5 S3 (R3-05): a host-attested `grant_seed` persona marker (planted by the host, never issued by the server) is skipped
 * too once it clears the baseline-id floor; `victim_baseline_id` records and weak markers stay candidates. */
export const hostMinted = (ledger: readonly HostCanaryMintRecord[]): string[] =>
  ledger
    .filter(
      m =>
        isHighEntropyTenancyCanary(m.canary) ||
        (m.purpose === 'grant_seed' && isValidBaselineObjectId(m.canary)),
    )
    .map(m => m.canary)
