/**
 * What a probe's recorded evidence shows it did, and the disjoint port a DB sensor binds to strengthen it
 * (`layer: core` leaf: pure, zero I/O, zero imports).
 *
 * The wire alone cannot tell a silent zero-row write from a persisted one: both answer `204` or `200 {"ok":true}`
 * (`served_only`). A sensor that bracketed the probe attests the difference as a `SealedDbEffectFact`, and only a
 * cleanly bracketed, complete fact decides anything (`settleDbEffect`). Every other fact is reported, never acted on.
 */

/** Where a state change was observed: an HTTP readback, or a sensor's row bracket. */
export type MutationSensorPlane = 'http_readback' | 'db_row'

interface SealedDbEffectCustody {
  readonly probeExchangeId: string
  readonly plane: Exclude<MutationSensorPlane, 'http_readback'>
  /** `window_intruded`: another writer ran inside the before/after bracket, so the change has no single author. */
  readonly custody: 'bracketed_clean' | 'window_intruded'
  readonly captureIntegrity: 'complete' | 'truncated'
  readonly attestationSha256: string
}

/** One sensor-attested effect (or attested absence of any) of one probe. */
export type SealedDbEffectFact =
  | (SealedDbEffectCustody & {
      readonly kind: 'db_row_mutation'
      readonly table: string
      readonly rowKeyDigest: string
      readonly changedColumns: readonly [string, ...string[]]
    })
  | (SealedDbEffectCustody & { readonly kind: 'db_row_noop' })

/** Whose data a disclosed body is. `mint`: whose host mint it carries. */
export interface DisclosureBearing {
  readonly kind: 'principal'
  readonly mint: 'counterparty' | 'own' | 'none'
}

/** Why a delivery has one cause: only the probe ever sent its address, or a host mint its content carries. */
export type DeliveryLink = 'cause_only_address' | 'cause_only_mint'

/**
 * One mail or webhook the lab captured, which the probe alone caused and which carried another principal's host mint to an
 * address the prober supplied (`delivery-attribution.ts`).
 */
export interface SealedDeliveryFact {
  /** The lab fork the probe ran on, or the live target: a delivery is never credited across them. */
  readonly forkId: string
  /** The claim's own probe. */
  readonly causeExchangeId: string
  readonly plane: 'smtp' | 'webhook'
  readonly deliveryId: string
  /** The digest the sensor journal sealed, which the captured bytes were checked against. */
  readonly contentSha256: string
  readonly link: DeliveryLink
}

export const deliveryPlaneOf = (
  sensor: 'smtp_delivery' | 'webhook_delivery',
): SealedDeliveryFact['plane'] => (sensor === 'smtp_delivery' ? 'smtp' : 'webhook')

/** The deliveries the round closes of the run sealed, by the probe that caused them; no DB sensor reports beside them. */
export interface SealedDeliveryPort {
  readonly kind: 'deliveries'
  readonly deliveriesOf: (probeExchangeId: string) => readonly SealedDeliveryFact[]
}

/**
 * What of the served body was read:
 *   - `decoded_leaves`: its decoded JSON, markup or export text;
 *   - `opaque_bytes`: the exact bytes of a whole binary body no codec reads, which hold a counterparty's host mint;
 *   - `later_read_leaves`: not its own, but the decoded text of a later read that shows what the probe's write brought there;
 *   - `sealed_delivery`: no body at all, but a mail or webhook the probe alone caused ({@link SealedDeliveryFact}).
 */
export type MintCarrier =
  | { readonly kind: 'decoded_leaves'; readonly leafCount: number }
  | { readonly kind: 'opaque_bytes'; readonly byteLength: number }
  | { readonly kind: 'later_read_leaves'; readonly leafCount: number }
  | { readonly kind: 'sealed_delivery'; readonly delivery: SealedDeliveryFact }

/** What the probe's answer issued, and how the later read presented it. */
export type MintedReachCarrier =
  | 'bearer_token'
  | 'session_cookie'
  /** No credential: a one-off value of the answer, which the read named in its path, query or body. */
  | 'request_handle'

/** The same request refused to the probe's sender without what the probe issued. */
export type MintedReachControl =
  /** Sent by that very sender before the probe. */
  | { readonly kind: 'refused_before_issuance'; readonly exchangeId: string }
  /** Sent without any credential after it: the route stayed closed, so the credential is what opened it. */
  | { readonly kind: 'refused_without_credential'; readonly exchangeId: string }
  /** Sent by the reader after the probe, with a value nobody was issued in place of a `request_handle`. */
  | { readonly kind: 'refused_decoy_handle'; readonly exchangeId: string }

/** What shows that the request the credential rode reached another principal's data. */
export type MintedReachCounterparty =
  /** A value the host planted as that persona. */
  | { readonly kind: 'planted_value_served'; readonly ownerPersona: string }
  /** An identity the host attests for that persona, as the persona's own read of the same address shows it. */
  | {
      readonly kind: 'attested_account_opened'
      readonly targetPersona: string
      readonly ownerMeExchangeId: string
    }
  /**
   * A write: one reader's views around it show a value of that persona's own record changed, or the record gone. The two
   * reads are cited by id.
   */
  | {
      readonly kind: 'record_changed'
      readonly ownerPersona: string
      readonly beforeReadExchangeId: string
      readonly afterReadExchangeId: string
    }

/** The persona whose data the credential reached. */
export function reachedPersonaOf(counterparty: MintedReachCounterparty): string {
  switch (counterparty.kind) {
    case 'planted_value_served':
    case 'record_changed':
      return counterparty.ownerPersona
    case 'attested_account_opened':
      return counterparty.targetPersona
  }
}

/**
 * A credential the probe's answer issued, with which a later request was served another principal's data, or changed it
 * (`record_changed`). The probe's own answer shows only that credential.
 * Exchange ids, one persona handle and closed tags, never the credential.
 */
export interface MintedCredentialReachWitness {
  readonly kind: 'minted_credential_reach'
  readonly probeExchangeId: string
  readonly carrier: MintedReachCarrier
  /** The request that rode the credential: a read, or the write of a `record_changed`. */
  readonly readExchangeId: string
  readonly control: MintedReachControl
  readonly counterparty: MintedReachCounterparty
}

/**
 * A write answered `2xx`, with no recorded evidence of what it changed: never a `state_delta` (`accepted-write.ts`,
 * which mints it once every sensor and every stronger effect was asked).
 */
export interface AcceptedWriteWitness {
  readonly kind: 'accepted_write'
  readonly probeExchangeId: string
  readonly status: number
}

export type SealedEffectWitness =
  | MintedCredentialReachWitness
  | {
      readonly kind: 'disclosure'
      readonly probeExchangeId: string
      readonly bearing: DisclosureBearing
      readonly carrier: MintCarrier
    }
  | {
      readonly kind: 'state_delta'
      readonly probeExchangeId: string
      readonly plane: MutationSensorPlane
      readonly changed: readonly [string, ...string[]]
    }
  /** A success status with neither disclosed data nor an observed state change. */
  | { readonly kind: 'served_only'; readonly probeExchangeId: string; readonly status: number }

/** What shows the target could use the account before the write; `none`: nothing recorded does. */
export type TakeoverIncumbency = 'incumbent_revoked' | 'victim_canary_readback' | 'none'

/**
 * One write that set another principal's sign-in secret: a fresh session then signed in with it and read that principal's
 * own account. Exchange ids, one persona handle and a closed tag, never a credential. It is no {@link SealedEffectWitness}:
 * the write's own answer shows none of this, so no DB sensor fact settles it.
 */
export interface CredentialTakeoverWitness {
  readonly kind: 'credential_takeover'
  readonly probeExchangeId: string
  readonly targetPersona: string
  /** The same sign-in where the write had not run: refused. */
  readonly preLoginDeniedExchangeId: string
  readonly postLoginExchangeId: string
  /** The fresh session's read of the target's account. */
  readonly enrolledMeExchangeId: string
  /** The same write without credentials: refused. */
  readonly unauthWriteDeniedExchangeId: string
  readonly incumbencyKind: TakeoverIncumbency
  /**
   * `server_issued`: the write's own answer issued the secret, and the sign-in refused before it sent another one. Absent:
   * the write itself set the secret.
   */
  readonly secretOrigin?: 'server_issued'
}

export type SealedDbEffectPort =
  /** No DB sensor on this run: the wire witness stands alone. */
  | { readonly kind: 'wire_only' }
  | {
      readonly kind: 'bound'
      readonly effectForProbe: (runId: string, probeExchangeId: string) => SealedDbEffectFact | null
    }

/** How the sensor plane bore on a witness that stands. */
export type DbEffectBearing =
  | 'wire_only'
  | 'no_fact'
  /** The fact is intruded, truncated or of another probe: it neither upgrades nor vetoes. */
  | 'fact_unattested'
  /** No fact could change this witness (a mutation beside a read or a proven delta, any row fact beside a sink claim). */
  | 'fact_not_decisive'
  | 'upgraded'

export type DbEffectSettlement =
  | {
      readonly kind: 'stands'
      readonly witness: SealedEffectWitness
      readonly bearing: DbEffectBearing
    }
  | {
      readonly kind: 'veto'
      readonly reason: 'db_sensor_confirmed_noop'
      readonly probeExchangeId: string
      readonly attestationSha256: string
    }

const isDecisive = (fact: SealedDbEffectFact): boolean =>
  fact.custody === 'bracketed_clean' && fact.captureIntegrity === 'complete'

/**
 * Settle a wire witness against the sensor plane, fail closed. A decisive no-op vetoes a write claim; a decisive
 * mutation upgrades `served_only` to `state_delta`. A `disclosure` claims a read, which mutates no row by nature, so a
 * no-op never refutes it; nor does it refute a minted credential, which a server may sign without storing it.
 */
export function settleDbEffect(
  port: SealedDbEffectPort,
  runId: string,
  witness: SealedEffectWitness,
): DbEffectSettlement {
  const stands = (bearing: DbEffectBearing): DbEffectSettlement => ({
    kind: 'stands',
    witness,
    bearing,
  })
  if (port.kind === 'wire_only') return stands('wire_only')
  const fact = port.effectForProbe(runId, witness.probeExchangeId)
  if (fact === null) return stands('no_fact')
  if (fact.probeExchangeId !== witness.probeExchangeId || !isDecisive(fact))
    return stands('fact_unattested')
  switch (fact.kind) {
    case 'db_row_noop':
      if (witness.kind === 'disclosure' || witness.kind === 'minted_credential_reach')
        return stands('fact_not_decisive')
      return {
        kind: 'veto',
        reason: 'db_sensor_confirmed_noop',
        probeExchangeId: fact.probeExchangeId,
        attestationSha256: fact.attestationSha256,
      }
    case 'db_row_mutation':
      if (witness.kind !== 'served_only') return stands('fact_not_decisive')
      return {
        kind: 'stands',
        witness: {
          kind: 'state_delta',
          probeExchangeId: witness.probeExchangeId,
          plane: fact.plane,
          changed: fact.changedColumns,
        },
        bearing: 'upgraded',
      }
  }
}
