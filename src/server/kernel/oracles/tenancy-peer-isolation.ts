/**
 * R3-05 `tenancy_canary` same-tenant horizontal peer isolation (`peerIsolation`; pure, sync, fail-closed): an equal,
 * non-elevated peer reading/mutating principal_b's fresh host-minted seed object that is absent from the peer's own
 * collection baseline. Split verbatim out of `tenancy-peer-unauth.ts` (now a pure re-export shim,
 * `scripts/path-moves.d/wru-gap1-tenancy-peer-unauth-strangler.json`).
 */
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import {
  armIdentitiesAdmit,
  armIdentityOfRecord,
  type ArmIdentityPairing,
  type RecordedArmIdentity,
} from '../support/arm-identity-relation.ts'
import { negotiationLinesOf, negotiationPlanesBind } from '../support/negotiation-binding.ts'
import type { HostArmIdentity } from '../../core/ports/arm-identity-port.ts'
import type { TenancyCanaryExchange } from '../support/tenancy-types.ts'
import { requestPlaneParityGap } from '../support/signed-url-exchange.ts'
import { peerTierOf } from '../support/tenant-boundary-relation.ts'
import { hasQueryConflict } from '../support/canary-object-custody.ts'
import { sameQueryReading } from '../support/tenancy-visibility-helpers.ts'
import { normStr } from '../support/tenant-identity.ts'
import { anonArmOf, isAnonReplayRefused } from '../support/anon-replay-refusal.ts'
import { isLoginBounce } from '../support/login-bounce.ts'
import { AUTH_DENIED, rawHdr } from '../support/missing-authentication-request-authority.ts'

/**
 * A canary exchange as the pairing reads it: KIS / live projections carry the broker's sealed arm identity through
 * explicitly (`armIdentityOfRecord`: only a raw identity-less record format reads as its explicit pre-W1 record).
 */
type Ex = TenancyCanaryExchange & { readonly armIdentity?: Readonly<HostArmIdentity> | null }

const recordedIdentity = (x: Ex): RecordedArmIdentity => armIdentityOfRecord(x.armIdentity)
/**
 * BH49 request-plane binding of two same-principal reads (afterRead vs before-read, peer baseline vs probe): same origin,
 * Host and negotiated representation (R3-05: a vendor-versioned Accept re-routes the read; an Accept-Language locale with
 * no translation 404s; COUNCIL-ARM-IDENTITY: `negotiationPlanesBind`, so an unrecorded header plane, a repeated name or
 * a one-sided `Accept` never binds), one host arm identity (`armIdentitiesAdmit` / `same_principal`: two attested arms
 * bind only as `same_wire`), no duplicate / conflicting query key, and
 * BH39 `requestPlaneParityGap` over the RAW wire headers (the fact graph keeps one value per lower-cased name, so a
 * case-variant duplicate could hide a swapped tenant selector).
 */
export function sameRequestPlane(a: Ex, af: FactExchange, b: Ex, bf: FactExchange): boolean {
  // systemic-26b15aeae5: an unrecorded request header plane is never an observed empty one: it never binds.
  const [ah, bh] = [a.requestHeaders, b.requestHeaders]
  if (ah === null || ah === undefined || bh === null || bh === undefined) return false
  return (
    normStr(af.origin) === normStr(bf.origin) &&
    rawHdr(a, 'host') === rawHdr(b, 'host') &&
    armedPlanesBind(a, b, 'same_principal') &&
    !hasQueryConflict(a) &&
    !hasQueryConflict(b) &&
    sameQueryReading(af.pathAndQuery, bf.pathAndQuery) &&
    !requestPlaneParityGap({ ...af, requestHeaders: ah }, { ...bf, requestHeaders: bh })
  )
}

/**
 * systemic-26480daf7e: the one negotiation + arm-relation check of two canary reads: `negotiationPlanesBind` over the
 * raw recorded lines (an unrecorded plane, a repeated `Accept` or a one-sided negotiation line never binds) and
 * `armIdentitiesAdmit` under `pairing`.
 */
const armedPlanesBind = (a: Ex, b: Ex, pairing: ArmIdentityPairing): boolean =>
  negotiationPlanesBind(
    negotiationLinesOf(a.requestHeaders && Object.entries(a.requestHeaders)),
    negotiationLinesOf(b.requestHeaders && Object.entries(b.requestHeaders)),
  ).ok && armIdentitiesAdmit(recordedIdentity(a), recordedIdentity(b), pairing)

/** DJ6-G9: the anonymous login-bounce reading `isRefusedControl` credits (an anonymous arm only, never a named one). */
const LOGIN_BOUNCE_REFUSAL = Object.freeze({ kind: 'denied_or_not_found' as const })
/**
 * An anonymous control is refused: a `401` / `403` auth denial, or (DJ6-G9, cookie-auth apps) a login / IdP bounce, both
 * through the one anonymous-replay refusal primitive (credential-free identity, no method override, canary-free). The
 * ONE rule for the peer's same-object control here and (R5B-05) the CWE-306 setup-write guard
 * (`missing-authentication-unauth-read.ts`): a PRG `302 /posts/7` or a `404` setup write is no bounce.
 */
export const peerAnonRefused = (
  graph: EvidenceFactGraph,
  a: TenancyCanaryExchange,
  f: FactExchange,
  leaks: boolean,
): boolean => {
  const arm = anonArmOf(a, f, graph)
  return (
    isAnonReplayRefused(arm, AUTH_DENIED, leaks) ||
    (isLoginBounce(f) && isAnonReplayRefused(arm, LOGIN_BOUNCE_REFUSAL, leaks))
  )
}

/**
 * Peer tier gate (DJ6-S3: a thin backward-compatible wrapper over the one relation module's `peerTierOf`): both roles
 * ranked, equal and below admin; a mid-tier pair (above member) needs the exact same role name and, in
 * {@link assessPeerIsolation}, a same-object or sibling-canary witness. An org admin/owner (or any elevated or unranked
 * role) reading a member's object is legitimate visibility, never a peer IDOR.
 */
export function assessPeerTier(
  victimRole: string | null | undefined,
  attackerRole: string | null | undefined,
): boolean {
  return peerTierOf(victimRole, attackerRole) !== null
}
