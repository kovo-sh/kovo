/**
 * Who sent each arm of a capsule whose kernel input names no actor (`query_differential`): recorded beside the kernel's
 * round, never inside it, so the kernel input stays exactly what was judged. Pure, zero I/O.
 */
import { isUnauthenticatedPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import type { PersonaHandle, TenantRef } from '../../core/ports/arm-identity-port.ts'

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

/** The recorded sender of `exchangeId` (`unrecorded`: the capsule holds none). */
export const recordedSenderOf = (senders: ArmSenders | undefined, exchangeId: string): ArmSender =>
  senders !== undefined && Object.hasOwn(senders, exchangeId) ? senders[exchangeId]! : UNRECORDED
