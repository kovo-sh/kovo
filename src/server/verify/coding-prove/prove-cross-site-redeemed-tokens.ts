/**
 * Cross-site `browser_sso` 3A bearer redemption custody (`layer: verify`): before a round's anonymous `kovo.http` /
 * `anon.fetch` dispatch to `origin`, the host registers the SHA-256 digest of every artifact a trusted 3A callback
 * receipt carried into the round's virtual cross-site origin (foreign-origin isolated-world `postMessage`, sealed
 * foreign redirect / navigation `#fragment` / query / form_post parameter: `trustedCrossSiteCallbackArtifacts`) with
 * the run broker for exactly `(run, round session, origin)` (`ProveRedeemedTokenPort`). The anonymous dispatch then
 * presenting a captured token as `Authorization: Bearer` is admitted on that ONE round and origin instead of
 * `forbidden_header`; any other token, round, run or origin stays refused.
 *
 * Scope: only a round whose claim is `browser_sso` registers: one that declared it, or a universal `kovo-run --prove`
 * round whose recording so far makes the SSO callback claim (`crossSiteClaimOf`, the fact its candidate settles on). A
 * universal round that already marked a `kovo.prove` probe or recorded a `kovo.diff` claims something else and registers
 * nothing. One that marks a probe after the redemption loses the SSO claim; the bearer stays on the recorded request, so
 * the other kernels read that exchange as credentialed, never as an anonymous one.
 *
 * Vault custody is never weakened: the host reads only host-witnessed callback facts (never a script value), and the
 * broker refuses every run custody digest (vault persona secrets, their history, isolated login generations, retired
 * jar values) at registration and re-checks the request's full vault custody at every admission.
 */
import { createHash } from 'node:crypto'
import { isUnauthenticatedPersonaId } from '../../core/ports/kernel-host-ports.ts'
import { assertNever } from '../../run-status.ts'
import { roundCrossSitePagesOf } from './prove-cross-site-round-records.ts'
import { trustedCrossSiteCallbackArtifacts, type SsoPageRef } from './prove-cross-site-sso.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { isUniversalProveOracle } from './kovo-run-grammar.ts'
import { crossSiteSurfaceOf } from './prove-cross-site-surface.ts'
import { spec as BROWSER_SSO_ROUTE } from './oracles/browser_sso.route.ts'
import { resolveOracleRoute } from './prove-oracle-routing.ts'
import type { ProveRedeemedTokenPort } from './prove-redeemed-token-custody.ts'
import type { RoundState } from './prove-round-state.ts'
import { crossSiteClaimOf, roundMintKindsOf } from './prove-sealed-round-facts.ts'

const BROWSER_SSO_ORACLE = BROWSER_SSO_ROUTE.route[0]

/** `origin\0digest` pairs already offered per round (keyed by the round object; dropped with it). */
const OFFERED = new WeakMap<object, Set<string>>()

/** The round facts one registration reads. */
interface CrossSiteTokenRound {
  /** The round's identity (registration dedup key). */
  readonly key: object
  /** The round's host session label (the broker scope `round`). */
  readonly session: string
  readonly pages: readonly SsoPageRef[]
}

/**
 * Register the round's not-yet-offered trusted callback artifacts for `origin` (module doc); `count` receives
 * `coding_prove.cross_site_token.{registered,refused,unavailable}`.
 */
function registerCrossSiteCallbackTokens(
  port: ProveRedeemedTokenPort,
  round: CrossSiteTokenRound,
  origin: string,
  count: (name: string, delta?: number) => void,
): void {
  if (round.pages.length === 0) return
  const offered = OFFERED.get(round.key) ?? new Set<string>()
  OFFERED.set(round.key, offered)
  const digests: string[] = []
  for (const artifact of trustedCrossSiteCallbackArtifacts(round.pages)) {
    const digest = createHash('sha256').update(artifact, 'utf8').digest('hex')
    const key = `${origin}\0${digest}`
    if (offered.has(key)) continue
    offered.add(key)
    digests.push(digest)
  }
  if (digests.length === 0) return
  if (port.kind === 'unavailable') return void count('coding_prove.cross_site_token.unavailable')
  const outcome = port.register(round.session, origin, digests)
  switch (outcome.kind) {
    case 'registered':
      if (outcome.registered > 0)
        count('coding_prove.cross_site_token.registered', outcome.registered)
      if (outcome.refused > 0) count('coding_prove.cross_site_token.refused', outcome.refused)
      return
    case 'invalid_scope':
    case 'custody_saturated':
      return void count('coding_prove.cross_site_token.refused', digests.length)
    default:
      assertNever(outcome, 'RedeemedTokenRegistration')
  }
}

/** Whether the round's claim is `browser_sso` (module doc): declared, or a universal round's recording so far. */
function claimsSsoCallback(oracle: string | undefined, round: RoundState): boolean {
  if (oracle === undefined || !isUniversalProveOracle(oracle))
    return resolveOracleRoute(oracle)?.canonical === BROWSER_SSO_ORACLE
  const facts = {
    proveCalls: round.proveCalls.length,
    crossSite: crossSiteSurfaceOf(round),
    mintKinds: roundMintKindsOf(round),
  }
  return crossSiteClaimOf(facts) === 'sso_callback'
}

/**
 * The sandbox `kovo.http` hook: before an anonymous dispatch on `on` (the round, or its post-verdict `afterEach`
 * sub-round) to `rawUrl`, offer the round's (`pagesOf`) trusted cross-site callback artifacts for that request origin.
 * A round that does not claim `browser_sso`, an authenticated persona or an unparseable URL registers nothing.
 */
export function offerCrossSiteTokensBeforeDispatch(
  core: Pick<ProveHostCore, 'wire' | 'targetOrigin' | 'onCounter'>,
  oracle: string | undefined,
  pagesOf: RoundState,
  on: RoundState,
  persona: string,
  rawUrl: string,
): void {
  if (!isUnauthenticatedPersonaId(persona)) return
  if (!claimsSsoCallback(oracle, pagesOf)) return
  const origin = URL.parse(rawUrl, core.targetOrigin)?.origin
  if (origin === undefined || origin === 'null') return
  const round = { key: on, session: on.session, pages: roundCrossSitePagesOf(pagesOf) }
  registerCrossSiteCallbackTokens(core.wire.redeemedTokens, round, origin, (n, d) =>
    core.onCounter?.(n, d),
  )
}
