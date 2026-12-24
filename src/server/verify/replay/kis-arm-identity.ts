/**
 * COUNCIL-ARM-IDENTITY W1-EGRESS (Seam Edge E2): the KIS pass-through of one arm's sealed broker arm identity. Capture
 * and read share this one projection, so the two directions never drift: a recorded identity is re-sealed by the port's
 * fail-closed codec (`freezeHostArmIdentity`; a tampered or malformed persisted record replays as `unattested`, never
 * as a partial attestation), and every arm leaves here with an EXPLICIT identity (never `undefined`).
 *
 * Version gate (systemic-7f3a7c1298): an arm that recorded no identity reads by its capsule's schema
 * (`absentArmIdentityOf`). Only a genuinely pre-W1 capsule (no `armIdentitySchemaVersion` stamp) reads it as the
 * `legacy_pre_w1` marker; capture (a live / new fact) and every stamped capsule read it `unattested`
 * (`fact_log_unbound`). A recorded `legacy_pre_w1`, the retired `legacy_snapshot`, or an explicit `null` is never a
 * legacy record (the codec reads `malformed_record`).
 *
 * The identity carries run-scoped HMACs, names and host persona / tenant handles only (never a credential value), so
 * KIS sanitization keeps it verbatim. Kept out of `kernel-input-snapshot.ts` so the codec value import stays host-side.
 */
import {
  absentArmIdentityOf,
  freezeHostArmIdentity,
  isMintedPreW1ArmIdentity,
  type ArmIdentitySchema,
  type HostArmIdentity,
} from '../../core/ports/arm-identity-port.ts'

/**
 * COUNCIL-ARM-IDENTITY W1 (systemic-727fe0d472 / systemic-7f3a7c1298): the explicit post-W1 arm-identity schema stamp of
 * a capsule (`armIdentitySchemaVersion`), written by EVERY capture family (exchange facts, causal, header contract,
 * scenario). A stamped capsule records every arm's identity, so an arm without one reads `unattested`; only an unstamped
 * (genuinely pre-W1) capsule reads an absent identity as `legacy_pre_w1`.
 */
export const KIS_ARM_IDENTITY_SCHEMA_VERSION = 1 as const

/** An arm with its identity explicit (the only shape this module emits). */
export type KisArmIdentityField = { readonly armIdentity: Readonly<HostArmIdentity> }

const POST_W1: ArmIdentitySchema = Object.freeze({ kind: 'post_w1' })
const PRE_W1: ArmIdentitySchema = Object.freeze({ kind: 'pre_w1' })

/** The arm-identity schema a persisted capsule was written under: unstamped = `pre_w1`, stamped = `post_w1`. */
export function kisArmIdentitySchemaOf(capsule: {
  readonly armIdentitySchemaVersion?: number
}): ArmIdentitySchema {
  return capsule.armIdentitySchemaVersion === undefined ? PRE_W1 : POST_W1
}

/** One recorded arm's identity re-sealed by the codec; an arm that recorded none reads its schema's absent identity. */
export function kisArmIdentityOf(exchange: object, schema: ArmIdentitySchema): KisArmIdentityField {
  const raw: unknown = 'armIdentity' in exchange ? exchange.armIdentity : undefined
  return {
    armIdentity: raw === undefined ? absentArmIdentityOf(schema) : freezeHostArmIdentity(raw),
  }
}

/** Capture side: a live / new arm is post-W1 by construction (no identity = `fact_log_unbound`, never legacy). */
export const kisCapturedArmIdentityOf = (exchange: object): KisArmIdentityField =>
  kisArmIdentityOf(exchange, POST_W1)

/**
 * The ONE live-arm reading of a run fact's broker egress identity (every live arm builder: the oob causal ledger row,
 * the step-up arm, `protocolArmOf`): the codec-sealed identity verbatim, else (the broker projected none)
 * `fact_log_unbound`, exactly what {@link kisCapturedArmIdentityOf} records for that arm, so a live verdict and its
 * replayed capsule agree. A live fact is post-W1 by construction: it never reads the pre-W1 legacy marker (which would
 * let two unprojected arms bind on header planes alone).
 */
export const liveFactArmIdentityOf = (fact: {
  readonly armIdentity?: Readonly<HostArmIdentity>
}): Readonly<HostArmIdentity> => fact.armIdentity ?? absentArmIdentityOf(POST_W1)

/**
 * Hydration side: an arm a KIS read already armed under its capsule's schema keeps the minted `legacy_pre_w1` marker
 * (reference identity only); every other arm reads as a capture, so a recorded / forged legacy marker stays
 * `malformed_record` and an arm with none stays `fact_log_unbound`.
 */
export function kisHydratedArmIdentityOf(exchange: object): KisArmIdentityField {
  const raw: unknown = 'armIdentity' in exchange ? exchange.armIdentity : undefined
  return isMintedPreW1ArmIdentity(raw) ? { armIdentity: raw } : kisCapturedArmIdentityOf(exchange)
}

/** Every arm with its identity explicit under `schema` (the arm's other fields verbatim). */
export function withKisArmIdentities<T extends object>(
  arms: readonly T[],
  schema: ArmIdentitySchema,
): (T & KisArmIdentityField)[] {
  return arms.map(arm => withKisArmIdentity(arm, schema))
}

export function withKisArmIdentity<T extends object>(
  arm: T,
  schema: ArmIdentitySchema,
): T & KisArmIdentityField {
  return { ...arm, ...kisArmIdentityOf(arm, schema) }
}
