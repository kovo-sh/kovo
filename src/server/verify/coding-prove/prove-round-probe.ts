/**
 * A round's probe anchor (`layer: verify`): which ONE recorded exchange a round's finding is attributed to and orders
 * its trailing-write guard against, without a `role: 'probe'` tag.
 *
 * Two sources, never a guess:
 *  - `tagged`: the round's `probe` slot (a `kovo.diff` `probe` phase binds it; so does `kovo.bind({ probe })`);
 *  - `adjudicated`: a tag-free settlement's explicit adjudication ({@link adjudicateRoundProbe}): the causal slot it
 *    resolved as the round's cause (a temporal revocation's `revocationEvent`, a self grant's authority write) plus
 *    every other slot it bound, read off the round's recorded exchanges after settlement.
 *
 * The adjudication is keyed by the round's recorded-exchange array identity (`RoundState.exchanges`, the array the
 * round runner hands back): it dies with the round (R7: no per-run registry to dispose), and a different round's
 * array never reads it.
 */

/** The recorded-exchange identity an adjudication names (structural: no import of the recorded-exchange module). */
interface ExchangeRef {
  readonly exchangeId: string
}

/** A settlement's explicit adjudication of a tag-free round: its causal probe and every slot it bound. */
export interface RoundProbeAdjudication {
  readonly probe: string
  /** Every exchange id the settlement bound to a slot (the probe included). */
  readonly slots: ReadonlySet<string>
}

const ADJUDICATED = new WeakMap<readonly object[], RoundProbeAdjudication>()

/** Record a tag-free settlement's adjudicated probe + bound slots on its round (the last adjudication wins). */
export function adjudicateRoundProbe(
  exchanges: readonly ExchangeRef[],
  probe: ExchangeRef,
  slots: Iterable<ExchangeRef>,
): void {
  const ids = new Set([...slots].map(e => e.exchangeId))
  ids.add(probe.exchangeId)
  ADJUDICATED.set(exchanges, Object.freeze({ probe: probe.exchangeId, slots: ids }))
}

/** The round's probe anchor: its `probe` slot, else its settlement's adjudicated probe (`none`: neither). */
export type RoundProbeAnchor<E> =
  | { readonly kind: 'tagged'; readonly exchange: E }
  | {
      readonly kind: 'adjudicated'
      readonly exchange: E
      readonly slots: ReadonlySet<string>
    }
  | { readonly kind: 'none' }

export function roundProbeAnchorOf<E extends ExchangeRef & { readonly roleTag?: string }>(
  exchanges: readonly E[],
): RoundProbeAnchor<E> {
  const tagged = exchanges.find(e => e.roleTag === 'probe')
  if (tagged !== undefined) return { kind: 'tagged', exchange: tagged }
  const adjudicated = ADJUDICATED.get(exchanges)
  const hit =
    adjudicated === undefined ? undefined : exchanges.find(e => e.exchangeId === adjudicated.probe)
  if (adjudicated === undefined || hit === undefined) return { kind: 'none' }
  return { kind: 'adjudicated', exchange: hit, slots: adjudicated.slots }
}
