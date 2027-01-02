/**
 * C104a W1 (`c104a-w1-credential-custody`): the `authn` dimension's `credential_custody` entitlement (`layer: kernel`
 * k2; pure, sync, zero-I/O, zero-LLM, zero-regex, zero-wordlist). The probe's credential standing is DERIVED from the
 * broker wire-auth custody sealed on the probe's own fact (`FactExchange.wireAuthCustody`, run-scoped HMAC atoms and the
 * broker's `HostPersonaBinding`), never taken from an adapter's self-certified label:
 *  - unattested custody (no broker projection reached the fact) is `probe_credential_unattested`, and a probe with no
 *    credential atom is `probe_credential_absent` (a credential-free write is `existing_entity_anon_mutation`'s);
 *  - `host_issued`: the broker transmitted a persona's vault credentials on the probe's wire (`persona` binding), or the
 *    session cookies the server renewed from them (`renewed_persona`);
 *  - `server_minted`: an unbound probe atom the server itself minted (`Set-Cookie`) on any projected exchange — a jar
 *    session the host's own traffic was issued, never a credential the host lacks;
 *  - `not_host_issued`: credential atoms that no persona binding covers and no projected response minted.
 *
 * The adapter names only the STANDING it claims (`CredentialStanding`); the judge re-derives custody and checks it:
 *  - `never_issued` (a host forgery): derived custody is `not_host_issued`;
 *  - `revoked_grant` (a revoked grant G0 replayed): derived custody is `host_issued`, the cited revocation is a served
 *    write (`revocationEventServed`), and the cited effect arm is wire-denied as unauthenticated (an auth-sink redirect too; a resource-authz
 *    `forbidden` only shows G0 lost access), strictly between the revocation and the probe in host order, on
 *    the probe's origin with exactly the probe's credential atom set (the attested `principal` axis) and a host-issued
 *    binding of the same persona handle: the host witnessed G0 itself refused after the revocation, so the probe
 *    replays a credential the host no longer holds live. (Not the `persona` axis: it is unobserved whenever a jar-only
 *    cookie rides beside the vault atoms, which a real browser-shaped wire routinely carries.)
 *  - `revoked_access_grant` (2B-Pre-4k2 `grant_or_share_revoke`): every `revoked_grant` check, but G0 stays live, so its
 *    effect arm may be refused `forbidden` / non-gone `not_found` (the adapter witnessed pre-grant refusal < grant).
 */
import type {
  HostPersonaBinding,
  WireBindingHmac,
  WireCredentialAtom,
} from '../../core/ports/kernel-host-ports.ts'
import { all, evaluateObligationTree, need } from '../primitives/obligation-core.ts'
import type { ObligationUnsat } from '../primitives/obligation-types.ts'
import {
  exchangeIsPostRedirectGet,
  foldOutcome,
  foldSealedOutcome,
  outcomeAdmits,
  returnToRedirectResidue,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../support/typed-outcome.ts'
import { writeAck } from '../support/write-ack.ts'
import { sealedBodyText } from '../wire-leaves.ts'
import { matchAuthWireSink } from '../../core/http/auth-custody-facts.ts'
import { authSinkPathKind } from '../../core/http/next-flight.ts'
import { idTokens } from '../support/shared-authz-bedrock.ts'
import {
  hasConflictingAuthResponse,
  hasNonChallengeAuthSegment,
  isSingleLocationUri,
  normalizedRedirectPath,
} from '../support/redirect-target-grammar.ts'

/**
 * C104a W0-A2 (Edge E1): host custody of an authn probe's credential, read off the broker wire-auth custody of the
 * probe's host fact (`HostWireAuthCustody`). `host_issued`: the broker transmitted a persona's vault credential atoms
 * (`binding.atomHmacs`) on the probe, or session cookies the server itself renewed from that vault (`renewed_persona`).
 * `not_host_issued`: the probe carried credential atoms no persona binding covers.
 */
export type AuthnCredentialCustody =
  | {
      readonly kind: 'host_issued'
      readonly binding: Extract<
        HostPersonaBinding,
        { readonly kind: 'persona' | 'renewed_persona' }
      >
      readonly probeAtoms: readonly WireCredentialAtom[]
    }
  | { readonly kind: 'not_host_issued'; readonly probeAtoms: readonly WireCredentialAtom[] }

/** Every derivation of a probe's credential custody (the two attested `AuthnCredentialCustody` kinds plus the misses). */
export type ProbeCredentialCustody =
  | AuthnCredentialCustody
  | { readonly kind: 'server_minted'; readonly probeAtoms: readonly WireCredentialAtom[] }
  | { readonly kind: 'credential_absent' }
  | { readonly kind: 'unattested' }

/** The standing an `authn` adapter claims for its probe's credential (re-derived and checked by the judge). */
export type CredentialStanding<A> =
  | { readonly kind: 'never_issued' }
  | { readonly kind: 'revoked_grant'; readonly revoke: A; readonly deniedAfter: A }
  | { readonly kind: 'revoked_access_grant'; readonly revoke: A; readonly deniedAfter: A }

export type CredentialCustodyReject =
  | 'probe_credential_unattested'
  | 'probe_credential_absent'
  | 'probe_credential_host_issued'
  | 'probe_credential_server_minted'
  | 'revoked_credential_not_host_issued'
  | 'revocation_not_served_write'
  | 'revocation_effect_undenied'
  | 'revocation_effect_authz_only'
  | 'revocation_effect_other_persona'
  | 'revocation_effect_redirect_not_login_challenge'
  | 'revocation_effect_baseline_unwitnessed'
  | 'revocation_host_order_malformed'

export type CredentialCustodyMiss =
  | { readonly kind: 'reason'; readonly reason: CredentialCustodyReject }
  | { readonly kind: 'obligation'; readonly unsat: ObligationUnsat<string> }

const UNATTESTED: ProbeCredentialCustody = Object.freeze({ kind: 'unattested' })
const ABSENT: ProbeCredentialCustody = Object.freeze({ kind: 'credential_absent' })

/** Every cookie value HMAC a projected response minted (`Set-Cookie`), unattested facts contributing none. */
function serverMintedHmacs(p: FactEvidenceProjection): ReadonlySet<WireBindingHmac> {
  const minted = new Set<WireBindingHmac>()
  for (const f of p.facts)
    for (const t of f.wireAuthCustody?.setCookieTransitions ?? [])
      if (t.kind === 'minted') minted.add(t.valueHmac)
  return minted
}

/** The probe's credential custody, derived only from its sealed broker wire-auth custody (module doc). */
export function probeCredentialCustodyOf(
  p: FactEvidenceProjection,
  probe: CustodyArm,
): ProbeCredentialCustody {
  const custody = probe.fact.wireAuthCustody
  if (custody === null) return UNATTESTED
  const probeAtoms = custody.wireCredentialAtoms
  if (probeAtoms.length === 0) return ABSENT
  const binding = custody.hostPersonaBinding
  if (binding.kind === 'persona' || binding.kind === 'renewed_persona')
    return Object.freeze({ kind: 'host_issued', binding, probeAtoms })
  const minted = serverMintedHmacs(p)
  return probeAtoms.some(a => minted.has(a.valueHmac))
    ? Object.freeze({ kind: 'server_minted', probeAtoms })
    : Object.freeze({ kind: 'not_host_issued', probeAtoms })
}

/** G0 refused after its revocation and before its replay, on the replay's origin with its exact credential atoms. */
const REVOKED_GRANT = all(
  need({ kind: 'before', a: 'revoke', b: 'denied' }, 'revocation_effect_precedes_revoke'),
  need({ kind: 'before', a: 'denied', b: 'probe' }, 'replay_precedes_revocation_effect'),
  need(
    { kind: 'same', a: 'denied', b: 'probe', axis: ['origin', 'principal'] },
    'revocation_effect_other_grant',
  ),
)

const rejected = (reason: CredentialCustodyReject): CredentialCustodyMiss =>
  Object.freeze({ kind: 'reason', reason })

/**
 * 2B-Pre-4k3 (legacy `temporal-revocation.ts` acknowledged event): the cited revocation is a served state-changing
 * request, read off the sealed wire. Its decoded operation is a write, and its sealed outcome is a substantive `2xx`, a
 * bodiless `204` (RFC 9110 no-content framing, `writeAck`: a logout that answers nothing), or a non-login `302` / `303`
 * Post-Redirect-Get bounce onto the request's own origin that neither returns to the request's own path (a redirect
 * back to the form is a refusal) nor carries a return-to residue naming the request (a login bounce): `acknowledged`.
 * A login / SSO sink is a sealed denial, never served; `301` / `307` / `308` re-send the request elsewhere, so they never
 * show THIS request was served. 2B-Pre-4k4: an empty-bodied `2xx` write (a bare `200`) is `empty_ok`. Neither ack proves
 * the revocation took effect: only an independently witnessed `servedBefore -> deniedAfter` effect does.
 */
export type RevocationAck = 'acknowledged' | 'empty_ok' | 'unserved'

export function revocationAck(p: FactEvidenceProjection, revoke: CustodyArm): RevocationAck {
  const op = p.view.decodedOperation(revoke.ref)
  if (!op.ok || op.value.isReadOperation) return 'unserved'
  const o = foldSealedOutcome(p.view, revoke.ref)
  if (outcomeAdmits(o, 'ok', 'credit')) return 'acknowledged'
  if (o.kind === 'ok') {
    if (o.payload !== 'empty') return 'unserved'
    const body = sealedBodyText(p.view, revoke.ref, 'response')
    if (writeAck(revoke.fact, body).kind === 'no_content') return 'acknowledged'
    return body === '' ? 'empty_ok' : 'unserved'
  }
  if (o.kind !== 'other' || o.outcome.kind !== 'redirect') return 'unserved'
  const raw = foldOutcome(revoke.fact)
  return raw.kind === 'redirect' &&
    raw.redirect === 'other' &&
    exchangeIsPostRedirectGet(revoke.fact) &&
    returnToRedirectResidue(revoke.fact) === null
    ? 'acknowledged'
    : 'unserved'
}

/** 2B-Pre-4k4 (C60): a malformed host-order stamp is unordered against every arm, never ordered by `seq`. */
export const hostOrderMalformed = (arms: readonly CustodyArm[]): boolean =>
  arms.some(a => a.fact.hostOrderStamp === 'malformed')

/**
 * 2B-Pre-4k4: a `3xx` revocation effect refuses G0 only as an account-scoped login challenge (legacy
 * `redirectedLikeAnon` grammar, `redirect-target-grammar.ts`): one sealed `Location` URI on the request's own origin,
 * leaving its path (a `3xx` the one codec folds as an auth sink), onto a page the shared auth-sink table names a login
 * challenge, under no denial / step-up segment,
 * carrying no OAuth2 / OIDC / SAML response or error, and naming no resource id (a resource-scoped forbidden redirect
 * shows G0 lost access, never that it stopped authenticating). Any other `3xx` effect is no credential refusal.
 */
function loginChallengeRedirect(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  const o = foldSealedOutcome(p.view, arm.ref)
  if (o.kind !== 'denied' || o.outcome.kind !== 'redirect') return false
  const locs = p.view.wireHeaders(arm.ref, 'response', 'location')
  if ('kind' in locs || locs.length !== 1) return false
  const raw = p.view.read(locs[0]!).trim()
  if (!isSingleLocationUri(raw)) return false
  const origin = URL.parse(arm.fact.origin.trim())
  const request = origin && URL.parse(arm.fact.pathAndQuery, origin)
  const target = request && URL.parse(raw, request)
  if (!origin || !request || !target) return false
  if (request.origin !== origin.origin || target.origin !== request.origin) return false
  if (!(target.protocol === 'http:' || target.protocol === 'https:')) return false
  if (target.username !== '' || target.password !== '') return false
  const targetPath = normalizedRedirectPath(target.pathname, true)
  const requestPath = normalizedRedirectPath(request.pathname, false)
  if (targetPath === null || requestPath === null) return false
  if (targetPath === '/' || targetPath === requestPath) return false
  const url = `${target.origin}${targetPath}${target.search}${target.hash}`
  const authWire = matchAuthWireSink({ method: 'GET', url, body: null })
  return (
    authSinkPathKind(targetPath) === 'login_challenge' &&
    !hasNonChallengeAuthSegment(targetPath) &&
    !hasConflictingAuthResponse(target, authWire) &&
    idTokens(targetPath).length === 0
  )
}

/** A `3xx` effect arm that is no account-scoped login challenge (every other refusal shape passes through). */
export const redirectEffectNotChallenge = (p: FactEvidenceProjection, arm: CustodyArm): boolean => {
  const o = foldSealedOutcome(p.view, arm.ref)
  return o.kind === 'denied' && o.outcome.kind === 'redirect' && !loginChallengeRedirect(p, arm)
}

const EFFECT_BASELINE = all(
  need({ kind: 'before', a: 'served', b: 'revoke' }, 'effect_baseline_after_revoke'),
  need(
    {
      kind: 'same',
      a: 'served',
      b: 'denied',
      axis: ['origin', 'object', 'operation', 'principal', 'requestPlane'],
    },
    'effect_witness_unbound',
  ),
)

/**
 * 2B-Pre-4k4 / FP-20a: every revoke, acknowledged or `empty_ok`, stands only on an independently witnessed effect: some
 * sealed exchange served the effect arm's very request (same origin, object, operation, credential atoms and request
 * plane) strictly before the revoke, so `servedBefore -> deniedAfter` is re-derived here from the projection, never
 * taken from a citation.
 */
function effectBaselineWitnessed(
  p: FactEvidenceProjection,
  revoke: CustodyArm,
  deniedAfter: CustodyArm,
): boolean {
  return p.facts.some(f => {
    const a = p.arm(f)
    if (a === null || hostOrderMalformed([a])) return false
    if (!outcomeAdmits(foldSealedOutcome(p.view, a.ref), 'ok', 'credit')) return false
    const arms = {
      served: a.fact.exchangeId,
      revoke: revoke.fact.exchangeId,
      denied: deniedAfter.fact.exchangeId,
    }
    return evaluateObligationTree(EFFECT_BASELINE, p.view, { arms, groups: {} }).ok
  })
}

/** Every projection arm a standing cites (each must be minted by the projection: the evaluator's spec stage). */
export function credentialStandingArms(
  standing: CredentialStanding<CustodyArm>,
): readonly CustodyArm[] {
  switch (standing.kind) {
    case 'never_issued':
      return []
    case 'revoked_grant':
    case 'revoked_access_grant':
      return [standing.revoke, standing.deniedAfter]
    default:
      return assertNeverStanding(standing)
  }
}

/** `null` when the probe's derived credential custody holds the claimed standing; else the typed miss (module doc). */
export function judgeCredentialCustody(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  standing: CredentialStanding<CustodyArm>,
): CredentialCustodyMiss | null {
  const derived = probeCredentialCustodyOf(p, probe)
  if (derived.kind === 'unattested') return rejected('probe_credential_unattested')
  if (derived.kind === 'credential_absent') return rejected('probe_credential_absent')
  switch (standing.kind) {
    case 'never_issued':
      if (derived.kind === 'host_issued') return rejected('probe_credential_host_issued')
      return derived.kind === 'server_minted' ? rejected('probe_credential_server_minted') : null
    case 'revoked_grant':
    case 'revoked_access_grant': {
      const access = standing.kind === 'revoked_access_grant'
      if (derived.kind !== 'host_issued') return rejected('revoked_credential_not_host_issued')
      if (hostOrderMalformed([standing.revoke, standing.deniedAfter, probe]))
        return rejected('revocation_host_order_malformed')
      const ack = revocationAck(p, standing.revoke)
      if (ack === 'unserved') return rejected('revocation_not_served_write')
      const refused = p.view.decodedOperation(standing.deniedAfter.ref)
      // A refused write is refused for its own reasons (a consumed token), never because G0 was revoked.
      if (!refused.ok || !refused.value.isReadOperation)
        return rejected('revocation_effect_undenied')
      if (!effectBaselineWitnessed(p, standing.revoke, standing.deniedAfter))
        return rejected('revocation_effect_baseline_unwitnessed')
      const denial = foldSealedOutcome(p.view, standing.deniedAfter.ref)
      if (
        !outcomeAdmits(denial, 'denied', 'credit') &&
        !(access && outcomeAdmits(denial, 'not_found', 'credit'))
      )
        return rejected('revocation_effect_undenied')
      // R3-05: a resource-authz refusal (`forbidden`) shows G0 lost access, never that G0 stopped authenticating.
      if (!access && denial.kind === 'denied' && denial.outcome.kind === 'forbidden')
        return rejected('revocation_effect_authz_only')
      if (redirectEffectNotChallenge(p, standing.deniedAfter))
        return rejected('revocation_effect_redirect_not_login_challenge')
      const witness = probeCredentialCustodyOf(p, standing.deniedAfter)
      if (
        witness.kind !== 'host_issued' ||
        witness.binding.personaHandle !== derived.binding.personaHandle
      )
        return rejected('revocation_effect_other_persona')
      const arms = {
        revoke: standing.revoke.fact.exchangeId,
        denied: standing.deniedAfter.fact.exchangeId,
        probe: probe.fact.exchangeId,
      }
      const r = evaluateObligationTree(REVOKED_GRANT, p.view, { arms, groups: {} })
      return r.ok ? null : Object.freeze({ kind: 'obligation', unsat: r })
    }
    default:
      return assertNeverStanding(standing)
  }
}

function assertNeverStanding(standing: never): never {
  throw new TypeError(`unknown credential standing ${JSON.stringify(standing)}`)
}
