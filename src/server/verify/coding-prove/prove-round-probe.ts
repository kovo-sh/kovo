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
 * The adjudication is a field of the round (`RoundState.probeAdjudication`): a round opens unadjudicated, a sub-round
 * (its own transcript) holds its own, and every reader names the round record it reads, so no copy or slice of the
 * exchange array can drop it.
 *
 * A round that tagged several probes is `ambiguous`: it names the conflicting steps and anchors on none of them.
 */
import { probeSlotOf, type AmbiguousProbeTag } from './prove-probe-tag.ts'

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

/** What a probe anchor is read from: a round's recorded exchanges and its settlement's adjudication (`null`: none). */
export interface RoundProbeSource<E> {
  readonly exchanges: readonly E[]
  readonly probeAdjudication: RoundProbeAdjudication | null
}

/** A receipt's cited hops, or a transcript no settlement adjudicated: only a `probe` slot can anchor it. */
export const unadjudicated = <E>(exchanges: readonly E[]): RoundProbeSource<E> => ({
  exchanges,
  probeAdjudication: null,
})

/** Record a tag-free settlement's adjudicated probe + bound slots on its round (the last adjudication wins). */
export function adjudicateRoundProbe(
  round: { probeAdjudication: RoundProbeAdjudication | null },
  probe: ExchangeRef,
  slots: Iterable<ExchangeRef>,
): void {
  const ids = new Set([...slots].map(e => e.exchangeId))
  ids.add(probe.exchangeId)
  round.probeAdjudication = Object.freeze({ probe: probe.exchangeId, slots: ids })
}

/** The round's probe anchor: its `probe` slot, else its settlement's adjudicated probe (`none`: neither; `ambiguous`: several tags). */
export type RoundProbeAnchor<E> =
  | { readonly kind: 'tagged'; readonly exchange: E }
  | {
      readonly kind: 'adjudicated'
      readonly exchange: E
      readonly slots: ReadonlySet<string>
    }
  | { readonly kind: 'ambiguous'; readonly tag: AmbiguousProbeTag }
  | { readonly kind: 'none' }

export function roundProbeAnchorOf<E extends ExchangeRef & { readonly roleTag?: string }>({
  exchanges,
  probeAdjudication,
}: RoundProbeSource<E>): RoundProbeAnchor<E> {
  const slot = probeSlotOf(exchanges)
  if (slot.kind === 'ambiguous') return slot
  if (slot.kind === 'one') return { kind: 'tagged', exchange: slot.probe }
  if (!probeAdjudication) return { kind: 'none' }
  const hit = exchanges.find(e => e.exchangeId === probeAdjudication.probe)
  if (hit === undefined) return { kind: 'none' }
  return { kind: 'adjudicated', exchange: hit, slots: probeAdjudication.slots }
}
