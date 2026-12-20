/**
 * C84-W2 (M5): value-custody channels as data (pure k2 support leaf).
 *
 * A channel names the host-minted values it holds and how each value's custody is scoped. The one custody core
 * (`value-custody.ts`) reads the scope; the channel's reject map (`custody-reject-map.ts`) names the legacy reject code
 * of each obligation. Scopes:
 *   - `sole_exchange`: one exchange's raw request wire must witness the value and every other exchange (every plane, every
 *     decode depth) must witness its absence (a host-minted arm token carried by exactly one arm);
 *   - `holder`: only exchanges of one host-attested holder may carry the value; every other exchange must witness its
 *     absence (a principal_b-owned secret that was never public to anyone else).
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */

/** The custody obligations a channel can require of a held value. */
export type CustodyObligation = 'token_exclusive' | 'secret_confined'

/** One held value's custody rule: its scope (decides how the core reads the view) and the obligation it discharges. */
export type CustodyRule =
  | { readonly scope: 'sole_exchange'; readonly obligation: CustodyObligation }
  | { readonly scope: 'holder'; readonly obligation: CustodyObligation }

/**
 * `egress_exfil`: each arm's broker callback token is held by its own arm alone, and principal_b's watched secret is
 * held by principal_b alone (`kernel/oracles/egress-exfil.ts`).
 */
export const EGRESS_CALLBACK_CHANNEL = Object.freeze({
  armToken: Object.freeze({ scope: 'sole_exchange', obligation: 'token_exclusive' }),
  victimSecret: Object.freeze({ scope: 'holder', obligation: 'secret_confined' }),
} as const satisfies {
  readonly armToken: CustodyRule
  readonly victimSecret: CustodyRule
})
