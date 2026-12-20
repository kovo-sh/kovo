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
 * W1.7 R7′ (target URL): a token on a request-target plane (`path`, `query`, `request_body`) discharges only when the
 * hop is a safe read (GET / HEAD, empty body, a read operation) AND the public read linked the hop's exact request
 * target. A public page listing a join code does not make a write redeeming it at another route, or a read of an URL
 * the page never linked (a handle beside a public cache-buster), public. Header-plane tokens keep token-level R7.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import type { FactExchange } from '../fact-graph/types.ts'
import type { PresentedToken } from './handle-flow-types.ts'
import type { WirePlane } from './wire-value-planes.ts'

/** The run-wide memoized reads a discharge needs (the cone's own `FlowRun` reads). */
export interface DischargeReads {
  /** B1: `a` completed before `b` was sent on the cone's order axis. */
  readonly follows: (a: FactExchange, b: FactExchange) => boolean
  /** A complete clean `denied_or_not_found` refusal that set no cookie. */
  readonly refused: (f: FactExchange) => boolean
  /** A credential-less anonymous exchange: anonymous actor, no broker credential atom. */
  readonly credentialLess: (f: FactExchange) => boolean
  /** `token` occurs as a handle in the exchange's whole decoded response (`false` for a blind response). */
  readonly servedWhole: (f: FactExchange, token: string) => boolean
  /** R7′: GET / HEAD with an empty sealed request body on a read operation. */
  readonly safeRead: (f: FactExchange) => boolean
  /** R7′: a whole response value of `u` is exactly `hop`'s request target (raw or decoded, path or absolute URL). */
  readonly linksTarget: (u: FactExchange, hop: FactExchange) => boolean
}

/** R7′: the request-target planes whose tokens need the public read to have linked the hop's exact target. */
const TARGET_PLANE: Readonly<Record<WirePlane, boolean>> = {
  path: true,
  query: true,
  request_body: true,
  request_header: false,
  cookie: false,
  response_header: false,
  set_cookie: false,
  response_body: false,
}

/**
 * `token` was public before any authenticated non-prober exchange of the run: some credential-less anonymous read
 * served it on a whole response, completed before `hop` was sent, and completed before every authenticated issuer.
 * On a target plane (R7′) the hop must also be a safe read whose exact target that public read linked.
 */
export function publicBeforeIssue(
  reads: DischargeReads,
  token: PresentedToken,
  hop: FactExchange,
  issuers: readonly FactExchange[],
): boolean {
  const target = TARGET_PLANE[token.plane]
  if (target && !reads.safeRead(hop)) return false
  const authenticated = issuers.filter(e => !reads.credentialLess(e))
  return issuers.some(
    u =>
      reads.credentialLess(u) &&
      u.isReadOperation &&
      !reads.refused(u) &&
      reads.servedWhole(u, token.token) &&
      (!target || reads.linksTarget(u, hop)) &&
      reads.follows(u, hop) &&
      authenticated.every(e => reads.follows(u, e)),
  )
}
