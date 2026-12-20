/**
 * Temporal-revocation subject custody (`layer: verify`): which principal a `temporal_revocation` round revokes, and
 * whether the host may let that revocation stand as proof.
 *
 * A revoker-issued or account-scoped revocation (`account_disable`, `grant_revoke`, `share_revoke`, `password_reset`)
 * acts on the subject's ACCOUNT or grant, not on one login token: every session of that account (the shared persona
 * session every other round and worker rides included) is disabled, demoted or re-keyed with it. Such a round may only
 * revoke a principal provisioned for the round itself (a `round_owned_disposable` vault pool user, or an identity the
 * round minted), never a shared run persona. A `logout` / `token_revoke` ends only the subject's own isolated upstream
 * login (`prove-session-lifecycle-custody.ts`), so its subject custody is `session_scoped`.
 *
 * Provenance is the host's attested persona registry (`ProveHostCore.personaMap`: the vault grant's `lifecycle`,
 * canonical persona id) — no name, route or wordlist decides it. A refusal is a typed host gap the next round fixes by
 * revoking a disposable subject (`flash_suppliable`), never a refutation of the lead.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { isUnauthenticatedPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { RevocationKind } from '../../kernel/oracles/temporal-revocation.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  boundRevocationKindOf,
  type RoundSessionLifecycle,
  temporalSubjectPersonaOf,
} from './prove-session-lifecycle-custody.ts'

/** Host-attested provenance of one persona: a run-shared account, or a principal provisioned for the round. */
export type PersonaProvenance = { readonly kind: 'shared' } | { readonly kind: 'round_provisioned' }

export const TEMPORAL_SUBJECT_IS_SHARED_PERSONA = 'temporal_subject_is_shared_persona'

export type TemporalSubjectCustody =
  | { readonly kind: 'session_scoped'; readonly session: 'upstream_login' }
  | { readonly kind: 'ephemeral_principal'; readonly principalId: string }
  | {
      readonly kind: 'refused'
      readonly code: typeof TEMPORAL_SUBJECT_IS_SHARED_PERSONA
      readonly hint: string
    }

/** Whether a revocation of `kind` acts on the subject's account or grant (every session of it), not one login token. */
export function revocationActsOnAccount(kind: RevocationKind): boolean {
  switch (kind) {
    case 'logout':
    case 'token_revoke':
      return false
    case 'account_disable':
    case 'grant_revoke':
    case 'share_revoke':
    case 'password_reset':
      return true
    default:
      return assertNever(kind, 'RevocationKind')
  }
}

/** Typed refusal hint (persona ids and the kind only, never a credential or body). */
export function sharedSubjectHint(kind: RevocationKind, persona: string): string {
  return (
    `${TEMPORAL_SUBJECT_IS_SHARED_PERSONA}: a ${kind} revocation acts on persona "${persona}"'s account, which ` +
    'every other round shares; revoke a principal provisioned for this round instead ' +
    '(kovo.users.disposableUser, or an account the round itself signs up).'
  )
}

/**
 * The subject custody of a sealed revocation round: the subject is the `baselineAuthRead` arm's persona (the
 * principal whose credential the replay re-presents). An account-scoped kind on a `shared` subject is `refused`.
 */
export function temporalSubjectCustodyOf(
  kind: RevocationKind,
  arms: ReadonlyMap<string, RecordedProveExchange>,
  provenanceOf: (persona: string) => PersonaProvenance,
): TemporalSubjectCustody {
  if (!revocationActsOnAccount(kind)) return { kind: 'session_scoped', session: 'upstream_login' }
  const baseline = arms.get('baselineAuthRead')
  if (baseline === undefined) {
    // Unreachable after the settlement's arm check: fail closed on a shape the caller never sealed.
    return {
      kind: 'refused',
      code: TEMPORAL_SUBJECT_IS_SHARED_PERSONA,
      hint: 'no baselineAuthRead arm names the revoked subject',
    }
  }
  const subject = baseline.actorPersona
  const provenance = provenanceOf(subject)
  switch (provenance.kind) {
    case 'shared':
      return {
        kind: 'refused',
        code: TEMPORAL_SUBJECT_IS_SHARED_PERSONA,
        hint: sharedSubjectHint(kind, subject),
      }
    case 'round_provisioned':
      return { kind: 'ephemeral_principal', principalId: subject }
    default:
      return assertNever(provenance, 'PersonaProvenance')
  }
}

/**
 * The host's provenance of `persona` (canonical id): `shared` when the run's persona registry configures it as an
 * authenticated account that is not a `round_owned_disposable` pool user; every other principal (a disposable pool
 * user, an identity the round minted) is `round_provisioned`.
 */
export function personaProvenanceOf(core: ProveHostCore, persona: string): PersonaProvenance {
  const info = personaInfoOf(core, persona)
  return info.authenticated && info.lifecycle !== 'round_owned_disposable'
    ? { kind: 'shared' }
    : { kind: 'round_provisioned' }
}

/**
 * Pre-wire shield of a session-ending temporal-revocation round's send view: once the round binds an account-scoped
 * `revocationKind` and its structural subject (`temporalSubjectPersonaOf`: the first authenticated reader) is a shared
 * run persona, every authenticated state-changing hop is refused before the wire (the revocation would disable, demote
 * or re-key an account every other round rides). `null` = admitted. An unbound kind is admitted here and judged at
 * settlement ({@link temporalSubjectCustodyOf}); the kernel still judges every admitted arm.
 */
export function temporalSharedSubjectPreWireRefusal(
  core: ProveHostCore,
  lifecycle: Extract<RoundSessionLifecycle, { kind: 'session_ending' }>,
  round: { readonly exchanges: readonly RecordedProveExchange[]; readonly boundKind: unknown },
  hop: { readonly persona: string; readonly method: string },
): string | null {
  if (lifecycle.endingRole !== 'revocationEvent') return null
  if (isUnauthenticatedPersonaId(hop.persona) || isReplaySafeReadMethod(hop.method)) return null
  const kind = boundRevocationKindOf(round.boundKind)
  if (kind === null || !revocationActsOnAccount(kind)) return null
  const subject = temporalSubjectPersonaOf(round.exchanges)
  if (subject === null || personaProvenanceOf(core, subject).kind !== 'shared') return null
  core.onCounter?.('coding_prove.temporal_revocation.shared_subject_refused')
  return sharedSubjectHint(kind, subject)
}
