/** The renewed session cookies of one hop as the host fact log records them for the kernel (`hostWireAuthCustodyOf`). */
import type { CompanionRenewal, WireBindingHmac } from '../../core/ports/kernel-host-ports.ts'
import type { RenewedPersonaCustody, WireAuthCustody } from './wire-auth-atoms.ts'

/** A session no refused read touched keeps the record it always had: `refusalProofs` is written only when non-empty. */
export function renewalOf({
  refusalProofs,
  personaHandle: _handle,
  companionProven: _proven,
  necessityProofs: _necessity,
  ...renewed
}: RenewedPersonaCustody): CompanionRenewal {
  return { ...renewed, ...(refusalProofs.length > 0 ? { refusalProofs } : {}) }
}

/**
 * The renewal proven beside the steady vault cookies `steady`, several renewed cookies with the reads that showed each is
 * needed. None on a liveness-ablated hop, beside a vault credential on another carrier, where one value is both steady and
 * a renewed cookie's root, or where two cookies share a value, a root or a slot (the kernel leaves out such a record).
 */
export function companionRenewalOf(
  { renewedPersona, livenessAblatedAtomHmac, wireCredentialAtoms }: WireAuthCustody,
  steady: ReadonlySet<WireBindingHmac>,
): { readonly companionRenewal?: CompanionRenewal } {
  if (renewedPersona?.companionProven !== true || livenessAblatedAtomHmac) return {}
  const { necessityProofs } = renewedPersona
  const companionRenewal = {
    ...renewalOf(renewedPersona),
    ...(necessityProofs.length > 0 ? { necessityProofs } : {}),
  }
  const { atomHmacs, rootHmacs, cookieScopes } = companionRenewal
  const renewed = new Set(atomHmacs)
  const isOneToOne = [atomHmacs, rootHmacs, cookieScopes].every(
    l => l.length === renewed.size && new Set<string>(l).size === renewed.size,
  )
  if (renewed.size === 0 || !isOneToOne) return {}
  const areCookies = wireCredentialAtoms.every(
    a =>
      a.carrier === 'cookie' ||
      (a.vaultOrigin !== 'pre_run_vault' && !steady.has(a.valueHmac) && !renewed.has(a.valueHmac)),
  )
  const overlaps = [...renewed, ...rootHmacs].some(h => steady.has(h))
  return areCookies && !overlaps ? { companionRenewal } : {}
}
