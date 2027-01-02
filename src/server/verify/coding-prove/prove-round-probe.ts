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
 * The settlement sends requests of its own (replays, refuters, a decoy read) into the same transcript, so an adjudication
 * also keeps where the script's sends ended ({@link RoundScriptPhase}): a guard on what the script did after its probe
 * never judges a request the host sent.
 *
 * A round that tagged several probes is `ambiguous`: it names the conflicting steps and anchors on none of them.
 */
import { assertNever } from '../../run-status.ts'
import { hostHopOf, type HostHopCarrier } from './prove-host-hop.ts'
import { probeSlotOf, type AmbiguousProbeTag } from './prove-probe-tag.ts'

/** The recorded-exchange identity an adjudication names (structural: no import of the recorded-exchange module). */
interface ExchangeRef {
  readonly exchangeId: string
}

/**
 * Who sends into a round's transcript: the script while its phase is `open`; once it `ended`, the host alone, so every
 * hop sent past `lastTick` of the round's order clock is the host's own.
 */
export type RoundScriptPhase =
  | { readonly kind: 'open' }
  | { readonly kind: 'ended'; readonly lastTick: number }

/**
 * Whether `exchange` may have been sent while the round's script could still send: by its send tick, so a hop that was
 * answered late stays the script's, and so does one the host never stamped (Chromium's own; fail closed).
 */
export function sentInScriptPhase(phase: RoundScriptPhase, exchange: HostHopCarrier): boolean {
  switch (phase.kind) {
    case 'open':
      return true
    case 'ended': {
      const span = hostHopOf(exchange)?.span
      return span?.kind !== 'stamped' || span.sentOrder <= phase.lastTick
    }
    default:
      return assertNever(phase, 'RoundScriptPhase')
  }
}

/** A settlement's explicit adjudication of a tag-free round: its causal probe and every slot it bound. */
export interface RoundProbeAdjudication {
  readonly probe: string
  /** Every exchange id the settlement bound to a slot (the probe included). */
  readonly slots: ReadonlySet<string>
  /** The round's script phase as the settlement found it. */
  readonly scriptPhase: RoundScriptPhase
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

/**
 * Record a tag-free settlement's adjudicated probe + bound slots on its round (the last adjudication wins). A settlement
 * with no rule on what the script sent after its probe binds the whole transcript (`state.exchanges`): the anchor then only
 * names the judged operation, and the trailing-write guard finds no unbound write to refuse.
 */
export function adjudicateRoundProbe(
  round: {
    probeAdjudication: RoundProbeAdjudication | null
    readonly scriptPhase: RoundScriptPhase
  },
  probe: ExchangeRef,
  slots: Iterable<ExchangeRef>,
): void {
  const ids = new Set([...slots].map(e => e.exchangeId))
  ids.add(probe.exchangeId)
  const { scriptPhase } = round
  round.probeAdjudication = Object.freeze({ probe: probe.exchangeId, slots: ids, scriptPhase })
}

/** The round's probe anchor: its `probe` slot, else its settlement's adjudicated probe (`none`: neither; `ambiguous`: several tags). */
export type RoundProbeAnchor<E> =
  | { readonly kind: 'tagged'; readonly exchange: E }
  | {
      readonly kind: 'adjudicated'
      readonly exchange: E
      readonly slots: ReadonlySet<string>
      readonly scriptPhase: RoundScriptPhase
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
  const { slots, scriptPhase } = probeAdjudication
  return { kind: 'adjudicated', exchange: hit, slots, scriptPhase }
}
