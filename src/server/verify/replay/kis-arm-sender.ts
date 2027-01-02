/**
 * Who sent each arm of a capsule whose kernel input names no actor by persona. `query_differential` records it beside the
 * kernel's round, never inside it, so the kernel input stays exactly what was judged; `cross_account_enrollment` holds it
 * in each arm's sealed identity ({@link armSenderOfIdentity}). Pure, zero I/O.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { isUnauthenticatedPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import type {
  AttestedArmPrincipal,
  HostArmIdentity,
  PersonaHandle,
  TenantRef,
} from '../../core/ports/arm-identity-port.ts'
import { type RawFactExchangeInput, sessionEvidenceTagsOf } from '../../kernel/fact-graph/types.ts'
import type { KisFact, KisPersona } from './kernel-input-snapshot.ts'

/** Who sent one arm, as the prove host recorded it. */
export type ArmSender =
  | {
      readonly kind: 'persona'
      readonly handle: PersonaHandle
      readonly tenant: TenantRef | null
    }
  | { readonly kind: 'anonymous' }
  | { readonly kind: 'unrecorded' }
/** Each arm's sender by exchange id. */
export type ArmSenders = Readonly<Record<string, ArmSender>>
const UNRECORDED: ArmSender = Object.freeze({ kind: 'unrecorded' })

/** The sender of one host-recorded exchange; a blank persona names nobody, so it is `unrecorded`, never anonymous. */
export function armSenderOf(e: {
  readonly actorPersona: string
  readonly actorTenant: string | null
}): ArmSender {
  if (e.actorPersona.trim() === '') return UNRECORDED
  if (isUnauthenticatedPersonaId(e.actorPersona)) return { kind: 'anonymous' }
  return {
    kind: 'persona',
    handle: e.actorPersona as PersonaHandle,
    tenant: e.actorTenant as TenantRef | null,
  }
}

function senderOfPrincipal(principal: AttestedArmPrincipal): ArmSender {
  switch (principal.kind) {
    case 'persona':
      return { kind: 'persona', handle: principal.handle, tenant: principal.tenant }
    // No host credential rode the request. The account a jar registered itself is one of these: its identity names nobody.
    case 'anonymous':
    case 'caller_principal':
      return { kind: 'anonymous' }
    default:
      return assertNever(principal, 'AttestedArmPrincipal')
  }
}

/** The sender a sealed arm identity attests; an identity the host could not attest is `unrecorded`, never anonymous. */
export function armSenderOfIdentity(identity: Readonly<HostArmIdentity>): ArmSender {
  switch (identity.kind) {
    case 'attested':
      return senderOfPrincipal(identity.principal)
    case 'unattested':
    case 'legacy_pre_w1':
      return UNRECORDED
    default:
      return assertNever(identity, 'HostArmIdentity')
  }
}

/** The actor fields of an arm's fact. */
export function actorFieldsOf(
  sender: ArmSender,
): Pick<KisFact, 'actorPersona' | 'actorTenant' | 'isAnonymous' | 'anonServeEligibility'> {
  switch (sender.kind) {
    case 'persona':
      return { actorPersona: sender.handle, actorTenant: sender.tenant }
    case 'anonymous':
      return { actorPersona: null, actorTenant: null, isAnonymous: true }
    case 'unrecorded':
      return { actorPersona: null, actorTenant: null, anonServeEligibility: 'actorless_capsule' }
    default:
      return assertNever(sender, 'ArmSender')
  }
}

/** The actor fields of a raw ledger arm, which records its actor by name. */
export const rawActorFieldsOf = (e: RawFactExchangeInput) => ({
  actorPersona: e.actorPersona || null,
  actorTenant: e.tenant ?? null,
  ...(e.role !== undefined ? { actorRole: e.role } : {}),
  ...(e.wireAuthCustody !== undefined ? { wireAuthCustody: e.wireAuthCustody } : {}),
  ...sessionEvidenceTagsOf(e),
})

/** Every persona among `senders` once, under the tenant the host attested for it (a sealed identity names no role). */
export function personasOfSenders(senders: readonly ArmSender[]): KisPersona[] {
  const personas = new Map<string, KisPersona>()
  for (const s of senders)
    if (s.kind === 'persona')
      personas.set(s.handle, { handle: s.handle, tenantRef: s.tenant, role: null })
  return [...personas.values()]
}

/** The recorded sender of `exchangeId` (`unrecorded`: the capsule holds none). */
export const recordedSenderOf = (senders: ArmSenders | undefined, exchangeId: string): ArmSender =>
  senders !== undefined && Object.hasOwn(senders, exchangeId) ? senders[exchangeId]! : UNRECORDED
