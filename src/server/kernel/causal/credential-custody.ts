/**
 * C104a W1 (`c104a-w1-credential-custody`): the `authn` dimension's `credential_custody` entitlement (`layer: kernel`
 * k2; pure, sync, zero-I/O, zero-LLM, zero-regex, zero-wordlist). The probe's credential standing is DERIVED from the
 * broker wire-auth custody sealed on the probe's own fact (`FactExchange.wireAuthCustody`, run-scoped HMAC atoms and the
 * broker's `HostPersonaBinding`), never taken from an adapter's self-certified label:
 *  - unattested custody (no broker projection reached the fact) is `probe_credential_unattested`, and a probe with no
 *    credential atom is `probe_credential_absent` (a credential-free write is `existing_entity_anon_mutation`'s);
 *  - `host_issued`: the broker transmitted a persona's vault credentials on the probe's wire (`persona` binding);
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

/**
 * C104a W0-A2 (Edge E1): host custody of an authn probe's credential, read off the broker wire-auth custody of the
 * probe's host fact (`HostWireAuthCustody`). `host_issued`: the broker transmitted a persona's vault credential atoms
 * (`binding.atomHmacs`) on the probe. `not_host_issued`: the probe carried credential atoms no persona binding covers.
 */
export type AuthnCredentialCustody =
  | {
      readonly kind: 'host_issued'
      readonly binding: Extract<HostPersonaBinding, { readonly kind: 'persona' }>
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
  if (binding.kind === 'persona') return Object.freeze({ kind: 'host_issued', binding, probeAtoms })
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
 * bodiless `204` (RFC 9110 no-content framing, `writeAck`: a logout that answers nothing), or a non-login `302` / `303` Post-Redirect-Get bounce onto the
 * request's own origin that neither returns to the request's own path (a redirect back to the form is a refusal) nor
 * carries a return-to residue naming the request (a login bounce). A login / SSO sink is a sealed denial, never served;
 * `301` / `307` / `308` re-send the request elsewhere, so they never show THIS request was served. Never proves the
 * revocation took effect: the cited effect arm does.
 */
export function revocationEventServed(p: FactEvidenceProjection, revoke: CustodyArm): boolean {
  const op = p.view.decodedOperation(revoke.ref)
  if (!op.ok || op.value.isReadOperation) return false
  const o = foldSealedOutcome(p.view, revoke.ref)
  if (outcomeAdmits(o, 'ok', 'credit')) return true
  if (o.kind === 'ok')
    return (
      o.payload === 'empty' &&
      writeAck(revoke.fact, sealedBodyText(p.view, revoke.ref, 'response')).kind === 'no_content'
    )
  if (o.kind !== 'other' || o.outcome.kind !== 'redirect') return false
  const raw = foldOutcome(revoke.fact)
  return (
    raw.kind === 'redirect' &&
    raw.redirect === 'other' &&
    exchangeIsPostRedirectGet(revoke.fact) &&
    returnToRedirectResidue(revoke.fact) === null
  )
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
      if (!revocationEventServed(p, standing.revoke)) return rejected('revocation_not_served_write')
      const denial = foldSealedOutcome(p.view, standing.deniedAfter.ref)
      if (
        !outcomeAdmits(denial, 'denied', 'credit') &&
        !(access && outcomeAdmits(denial, 'not_found', 'credit'))
      )
        return rejected('revocation_effect_undenied')
      // R3-05: a resource-authz refusal (`forbidden`) shows G0 lost access, never that G0 stopped authenticating.
      if (!access && denial.kind === 'denied' && denial.outcome.kind === 'forbidden')
        return rejected('revocation_effect_authz_only')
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
