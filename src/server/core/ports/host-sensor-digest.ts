/**
 * What the host's four physical sensors saw in one round, as every layer reads it (`layer: core`, types only). The host
 * builds it (`verify/coding-prove/prove-host-sensor-digest.ts`); an explore outcome carries it to the model. It is an
 * observation and never a verdict.
 */
export type NonEmpty<T> = readonly [T, ...T[]]

export interface OobSensorHit {
  readonly exchangeId: string
  /** `broker_custody`: the broker also holds a receipt of its own on the token; `external_blind`: the callback alone. */
  readonly tier: 'external_blind' | 'broker_custody'
}

/** Why a write bracket the round opened says nothing about its probe. */
export type DbDiffUnavailableReason =
  /** The bracket opened, and no row delta was sealed for the probe. */
  | 'unsealed'
  /** A read of the bracket was not whole. */
  | 'capture_incomplete'
  /** Every row that changed is in a table that also changed before the probe. */
  | 'ambient_only'
  /** Nothing the bracket read changed, and it could not read every table its claims span. */
  | 'tables_omitted'

export interface HostSensorDigest {
  readonly oob:
    | { readonly kind: 'none' }
    | { readonly kind: 'minted_silent'; readonly liveCount: number }
    | { readonly kind: 'landed'; readonly hits: NonEmpty<OobSensorHit> }
    /** Callbacks landed, and none of their tokens rode exactly one recorded exchange. */
    | { readonly kind: 'landed_unattributed' }
  readonly browserExec:
    | { readonly kind: 'none' }
    /** A nonce was minted, and the host read no page armed with it: that says nothing about the target. */
    | { readonly kind: 'unobserved' }
    | { readonly kind: 'minted_silent' }
    | { readonly kind: 'fired'; readonly navigationIds: NonEmpty<string> }
  readonly fsSentinel:
    | { readonly kind: 'none' }
    | { readonly kind: 'planted' }
    /** A listing of the drop directory shows entries that carry the write nonce. */
    | { readonly kind: 'landed'; readonly entries: number }
    /** A listing shows entries, and none of them carries the write nonce nor may still come to. */
    | { readonly kind: 'unexpected_entry'; readonly entries: number }
    | { readonly kind: 'disclosed'; readonly exchangeIds: NonEmpty<string> }
  readonly dbDiff:
    /** The round bracketed no write. */
    | { readonly kind: 'none' }
    | { readonly kind: 'unavailable'; readonly reason: DbDiffUnavailableReason }
    /** No row the bracket read changed. It reads the probed row and the rows linked to it, never the other tables. */
    | { readonly kind: 'bracket_unchanged' }
    /** Every table of every lab database is as it was before the probe. */
    | { readonly kind: 'no_mutation' }
    | { readonly kind: 'mutated'; readonly foreignActorExchangeIds: NonEmpty<string> }
    /** Rows changed, and the host attests none of them as another principal's. */
    | { readonly kind: 'mutated_unattributed' }
}

/** Whether the host could credit the callbacks of the universe a round dialed: without credit, their silence says nothing. */
export type ExploreOobCredit =
  | { readonly kind: 'credited' }
  | {
      readonly kind: 'uncredited'
      readonly reason: 'fork_no_egress_sink' | 'lab_relay_absent'
    }

/** The sensors of one explore round, read once when its script phase ended and before any `afterEach` cleanup ran. */
export interface ExploreSensorFacts {
  readonly digest: HostSensorDigest
  /** `fork`: a lab fork served the round. */
  readonly universe: 'canonical' | 'fork'
  /** Whether the host could credit a callback on every live `oobCanary` mint of the round, from where its carrier dialed. */
  readonly oobCredit: ExploreOobCredit
  /** Callbacks on the round's live tokens whose peer the host does not admit as the target. */
  readonly unadmittedOobCallbacks: number
}
