/**
 * COUNCIL-ARM-IDENTITY W1-EGRESS (Seam Edge E2): the KIS pass-through of one exchange's sealed broker arm identity.
 * Capture and hydrate share this one projection, so the two directions never drift: a recorded identity is re-sealed
 * by the port's fail-closed codec (`freezeHostArmIdentity`; a tampered or malformed persisted record replays as
 * `unattested`, never as a partial attestation).
 *
 * Legacy vs stripped (systemic-727fe0d472): only a genuinely pre-W1 capsule (no `armIdentitySchemaVersion` stamp) reads
 * an absent identity as legacy. A post-W1 capture records every fact's identity explicitly (an exchange the host minted
 * none for persists as `unattested` / `legacy_snapshot`, exactly the kernel's live reading of an absent one), so on a
 * stamped capsule a fact with no identity was stripped and reads `unattested` (`fact_log_unbound`). An explicit `null`
 * is never a legacy record (`malformed_record`).
 *
 * The identity carries run-scoped HMACs, names and host persona / tenant handles only (never a credential value), so
 * KIS sanitization keeps it verbatim. Kept out of `kernel-input-snapshot.ts` so the codec value import stays host-side.
 */
import { freezeHostArmIdentity, type HostArmIdentity } from '../../core/ports/arm-identity-port.ts'

type KisArmIdentityField = { readonly armIdentity?: Readonly<HostArmIdentity> }

/** The exchange's arm identity re-sealed for a KIS fact or a hydrated kernel exchange (`{}`: none recorded). */
export function kisArmIdentityOf(exchange: object): KisArmIdentityField {
  if (!('armIdentity' in exchange)) return {}
  const raw = exchange.armIdentity
  if (raw === undefined) return {}
  if (raw === null)
    return {
      armIdentity: freezeHostArmIdentity({ kind: 'unattested', reason: 'malformed_record' }),
    }
  return { armIdentity: freezeHostArmIdentity(raw) }
}

/** Capture side of a post-W1 capsule: an exchange with no host identity records the kernel's live legacy reading. */
export function kisCapturedArmIdentityOf(exchange: object): KisArmIdentityField {
  const recorded = kisArmIdentityOf(exchange)
  return recorded.armIdentity !== undefined
    ? recorded
    : { armIdentity: freezeHostArmIdentity({ kind: 'unattested', reason: 'legacy_snapshot' }) }
}

/** Read side of a stamped (post-W1) capsule: a fact whose identity was stripped reads `unattested`, never legacy. */
export function kisPostW1FactsOf<F extends KisArmIdentityField>(facts: readonly F[]): F[] {
  return facts.map(f =>
    f.armIdentity !== undefined
      ? f
      : {
          ...f,
          armIdentity: freezeHostArmIdentity({ kind: 'unattested', reason: 'fact_log_unbound' }),
        },
  )
}
