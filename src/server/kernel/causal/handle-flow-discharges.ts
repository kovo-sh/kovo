/**
 * PGI W1.5 ruling (b2 R7): the pure wire discharges of the bearer handle-flow cone (`./handle-flow.ts`), each a
 * fact about who could have known a presented token before an issuer acted. A discharge only drops a matched token
 * for one (hop, issuer) pair; every other token of the hop still matches.
 *
 * `publicBeforeIssue`: a token a complete, non-refused, credential-less anonymous read served strictly before every
 * authenticated non-prober exchange of the run (and before the hop) was public data before any principal could have
 * issued it: no grantor handed it over. Exemption polarity: a blind anonymous response, a write, a refusal, or any
 * authenticated non-prober exchange the view does not surely order after it, never discharges.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import type { FactExchange } from '../fact-graph/types.ts'

/** The run-wide memoized reads a discharge needs (the cone's own `FlowRun` reads). */
export interface DischargeReads {
  /** B1: `a` completed before `b` was sent on the cone's order axis. */
  readonly follows: (a: FactExchange, b: FactExchange) => boolean
  /** A complete clean `denied_or_not_found` refusal that set no cookie. */
  readonly refused: (f: FactExchange) => boolean
  /** A credential-less anonymous exchange: anonymous actor, no broker credential atom. */
  readonly credentialLess: (f: FactExchange) => boolean
  /** `token` occurs bounded in the exchange's whole decoded response (`false` for a blind response). */
  readonly servedWhole: (f: FactExchange, token: string) => boolean
}

/**
 * `token` was public before any authenticated non-prober exchange of the run: some credential-less anonymous read
 * served it on a whole response, completed before `hop` was sent, and completed before every authenticated issuer.
 */
export function publicBeforeIssue(
  reads: DischargeReads,
  token: string,
  hop: FactExchange,
  issuers: readonly FactExchange[],
): boolean {
  const authenticated = issuers.filter(e => !reads.credentialLess(e))
  return issuers.some(
    u =>
      reads.credentialLess(u) &&
      u.isReadOperation &&
      !reads.refused(u) &&
      reads.servedWhole(u, token) &&
      reads.follows(u, hop) &&
      authenticated.every(e => reads.follows(u, e)),
  )
}
