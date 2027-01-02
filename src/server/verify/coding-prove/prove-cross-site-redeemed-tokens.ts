/**
 * Cross-site `browser_sso` 3A bearer redemption custody (`layer: verify`): before a round's anonymous `kovo.http` /
 * `anon.fetch` dispatch to `origin`, the host registers the SHA-256 digest of every artifact a trusted 3A callback
 * receipt carried into the round's virtual cross-site origin (foreign-origin isolated-world `postMessage`, sealed
 * foreign redirect / navigation `#fragment` / query / form_post parameter: `trustedCrossSiteCallbackArtifacts`) with
 * the run broker for exactly `(run, round, fork, origin)` (`ProveRedeemedTokenPort`). The anonymous dispatch then
 * presenting a captured token as `Authorization` is admitted on that ONE scope instead of `forbidden_header`; any other
 * token, round, run, fork or origin stays refused.
 *
 * Scope: a declared `browser_sso` round, or a universal `kovo-run --prove` round that opened a cross-site page; never a
 * round that declared another oracle, nor one that minted a `browserExecNonce` (its pages deliver script-execution
 * payloads). The round's claim is not guessed while it still runs: a marked probe or a recorded `kovo.diff` changes
 * nothing here, since the bearer stays on the recorded request and every other kernel reads that exchange as credentialed,
 * never as an anonymous one.
 *
 * Vault custody is never weakened: the host reads only host-witnessed callback facts (never a script value), and the
 * broker refuses every run custody digest (vault persona secrets, their history, isolated login generations, retired
 * jar values) at registration and re-checks the request's full vault custody at every admission.
 */
import { createHash } from 'node:crypto'
import {
  type RedeemedForkScope,
  redeemedForkScopeOf,
} from '../../boundary/transport/broker-redeemed-tokens.ts'
import { toCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { isUnauthenticatedPersonaId } from '../../core/ports/kernel-host-ports.ts'
import { assertNever } from '../../run-status.ts'
import { roundCrossSitePagesOf } from './prove-cross-site-round-records.ts'
import { trustedCrossSiteCallbackArtifacts, type SsoPageRef } from './prove-cross-site-sso.ts'
import { activeDialOf } from './prove-fork-round-ledger.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { isUniversalProveOracle } from './kovo-run-grammar.ts'
import { spec as BROWSER_SSO_ROUTE } from './oracles/browser_sso.route.ts'
import { resolveOracleRoute } from './prove-oracle-routing.ts'
import type { ProveRedeemedTokenPort } from './prove-redeemed-token-custody.ts'
import type { RoundState } from './prove-round-state.ts'
import { roundMintKindsOf } from './prove-sealed-round-facts.ts'

const BROWSER_SSO_ORACLE = BROWSER_SSO_ROUTE.route[0]

/** `fork\0origin\0digest` keys already offered per round (keyed by the round object; dropped with it). */
const OFFERED = new WeakMap<object, Set<string>>()

/** The host facts the hook reads: the run's origin, its redeemed-token broker port and its counters. */
type CrossSiteTokenHost = Pick<ProveHostCore, 'targetOrigin' | 'onCounter'> & {
  readonly wire: Pick<ProveHostCore['wire'], 'redeemedTokens'>
}

/** The round facts one registration reads. */
interface CrossSiteTokenRound {
  /** The round's identity (registration dedup key). */
  readonly key: object
  /** The round's host session label (the broker scope `round`). */
  readonly session: string
  readonly pages: readonly SsoPageRef[]
  /** The copy of the target the round is on: an open page already committed the round to it. */
  readonly forkScope: RedeemedForkScope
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
    const key = JSON.stringify([round.forkScope, origin, digest])
    if (offered.has(key)) continue
    offered.add(key)
    digests.push(digest)
  }
  if (digests.length === 0) return
  if (port.kind === 'unavailable') return void count('coding_prove.cross_site_token.unavailable')
  const outcome = port.register(round.session, origin, digests, round.forkScope)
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

/** Whether the round may redeem a captured callback token (module doc). */
function redeemsCallbacks(oracle: string | undefined, round: RoundState): boolean {
  const admits =
    (oracle !== undefined && isUniversalProveOracle(oracle)) ||
    resolveOracleRoute(oracle)?.canonical === BROWSER_SSO_ORACLE
  return (
    admits &&
    roundCrossSitePagesOf(round).length > 0 &&
    !roundMintKindsOf(round).has('browserExecNonce')
  )
}

/**
 * The sandbox `kovo.http` hook: before an anonymous dispatch on `on` (the round, or its post-verdict `afterEach`
 * sub-round) to `rawUrl`, offer the round's (`pagesOf`) trusted cross-site callback artifacts for that request origin.
 * A round out of scope (module doc), an authenticated persona or an unparseable URL registers nothing.
 */
export function offerCrossSiteTokensBeforeDispatch(
  core: CrossSiteTokenHost,
  oracle: string | undefined,
  pagesOf: RoundState,
  on: RoundState,
  persona: string,
  rawUrl: string,
): void {
  if (!isUnauthenticatedPersonaId(persona)) return
  if (!redeemsCallbacks(oracle, pagesOf)) return
  const url = URL.parse(rawUrl, core.targetOrigin)
  const origin = url === null ? null : toCanonicalOrigin(url.origin)
  if (origin === null) return
  const dial = activeDialOf(on.fork)
  const forkScope = redeemedForkScopeOf(dial.kind === 'fork' ? dial.fork : undefined, origin)
  const round = {
    ...{ key: on, session: on.session, forkScope },
    pages: roundCrossSitePagesOf(pagesOf),
  }
  registerCrossSiteCallbackTokens(core.wire.redeemedTokens, round, origin, (n, d) =>
    core.onCounter?.(n, d),
  )
}
