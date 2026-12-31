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

export interface HostSensorDigest {
  readonly oob:
    | { readonly kind: 'none' }
    | { readonly kind: 'minted_silent'; readonly liveCount: number }
    | { readonly kind: 'landed'; readonly hits: NonEmpty<OobSensorHit> }
    /** Callbacks landed, and none of their tokens rode exactly one recorded exchange. */
    | { readonly kind: 'landed_unattributed' }
  readonly browserExec:
    | { readonly kind: 'none' }
    | { readonly kind: 'minted_silent' }
    | { readonly kind: 'fired'; readonly navigationIds: NonEmpty<string> }
  readonly fsSentinel:
    | { readonly kind: 'none' }
    | { readonly kind: 'planted'; readonly hasSnapshots: boolean }
    | { readonly kind: 'disclosed'; readonly exchangeIds: NonEmpty<string> }
  readonly dbDiff:
    | { readonly kind: 'unavailable' | 'no_mutation' }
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
