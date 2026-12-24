/**
 * COUNCIL-ARM-IDENTITY W1-EGRESS (Seam Edge E2): the KIS pass-through of one exchange's sealed broker arm identity.
 * Capture and hydrate share this one projection, so the two directions never drift: a recorded identity is re-sealed
 * by the port's fail-closed codec (`freezeHostArmIdentity`; a tampered or malformed persisted record replays as
 * `unattested`, never as a partial attestation) and an absent one stays absent (the kernel reads `legacy_snapshot`).
 *
 * The identity carries run-scoped HMACs, names and host persona / tenant handles only (never a credential value), so
 * KIS sanitization keeps it verbatim. Kept out of `kernel-input-snapshot.ts` so the codec value import stays host-side.
 */
import { freezeHostArmIdentity, type HostArmIdentity } from '../../core/ports/arm-identity-port.ts'

/** The exchange's arm identity re-sealed for a KIS fact or a hydrated kernel exchange (`{}`: none recorded). */
export function kisArmIdentityOf(exchange: object): {
  readonly armIdentity?: Readonly<HostArmIdentity>
} {
  if (!('armIdentity' in exchange)) return {}
  const raw = exchange.armIdentity
  return raw === undefined || raw === null ? {} : { armIdentity: freezeHostArmIdentity(raw) }
}
