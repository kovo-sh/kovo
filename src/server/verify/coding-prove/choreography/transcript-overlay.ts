/**
 * The role tags of a universal round's host controls (`layer: verify`; `RoundChoreographyState.transcript`), and the one
 * writer of a round's transcript once its script phase is over (guard: `no-choreography-side-channels.mts`).
 *
 * The candidates of one universal round settle in turn over the SAME round, and none may read a `control` a sibling's
 * settlement sent. So the round's transcript records such an arm untagged, this overlay holds the arm as it was sent,
 * and `RoundState.exchanges` is the running candidate's view: the transcript with that candidate's own controls tagged.
 * Every reader of the round (a sealed envelope, a custody builder, a selector) reads that one view, and no recorded row
 * is retagged to isolate a candidate. A declared round has no sibling: its arms are recorded with their tag.
 *
 * A candidate that demands an arm the round already sent adopts it WITH its tag ({@link CandidateTranscriptOverlay.adopt}),
 * so a refuter one candidate sent still vetoes every other claim that demands it.
 */
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import { retagRecordedExchange } from '../prove-recorded-wire-body.ts'

/** Live counter: the host controls of one candidate's settlement that the next candidate does not read. */
export const CANDIDATE_TAGS_ISOLATED = 'coding_prove.universal.candidate_tags_isolated'

type Transcript = RecordedProveExchange[]

/** The round whose `exchanges` slot the overlay fills. */
interface OverlaidRound {
  exchanges: Transcript
}

/** One candidate's own controls as sent, by exchange id. */
type OwnControls = Map<string, RecordedProveExchange>

const viewOf = (transcript: Transcript, own: ReadonlyMap<string, RecordedProveExchange>) =>
  transcript.map(e => (e.roleTag === undefined ? (own.get(e.exchangeId) ?? e) : e))

export class CandidateTranscriptOverlay {
  readonly #controls = new Map<string, OwnControls>()
  /** Every exchange a candidate's settlement sent, by id: each left after the round's script phase had ended. */
  readonly #settlementSent = new Set<string>()
  /** The candidate settling now, and the round's own transcript its view stands in for (`null`: none is settling). */
  #settling: { readonly transcript: Transcript; readonly own: OwnControls } | null = null

  /** Record one exchange on `round`. A control sent while a candidate settles is that candidate's own. */
  append(round: OverlaidRound, exchange: RecordedProveExchange): void {
    round.exchanges.push(exchange)
    if (this.#settling === null) return
    const { transcript, own } = this.#settling
    this.#settlementSent.add(exchange.exchangeId)
    const isControl = exchange.roleTag === 'control'
    if (isControl) own.set(exchange.exchangeId, exchange)
    transcript.push(isControl ? retagRecordedExchange(exchange) : exchange)
  }

  /**
   * Whether `round` holds `exchange`, an arm it dispatched earlier. A control the round reads untagged (a sibling's, or
   * one a broker's restore untagged) gets the tag it was sent with back, for the settlement that demands it.
   */
  adopt(round: OverlaidRound, exchange: RecordedProveExchange): boolean {
    if (round.exchanges.includes(exchange)) return true
    if (exchange.roleTag !== 'control') return false
    const at = round.exchanges.findIndex(
      e => e.exchangeId === exchange.exchangeId && e.roleTag === undefined,
    )
    if (at < 0) return false
    round.exchanges[at] = exchange
    this.#settling?.own.set(exchange.exchangeId, exchange)
    return true
  }

  /**
   * Whether a candidate's settlement sent `exchangeId`, after the script phase. A claim whose window closed inside the
   * script (`app_stated_limits`) is judged on the round without it: the replay repeats the script's own request values.
   */
  isSettlementSent(exchangeId: string): boolean {
    return this.#settlementSent.has(exchangeId)
  }

  /** Put `to` where the round holds `from` (a broker untags a slot it re-sends, or undoes that); a no-op when it does not. */
  replace(round: OverlaidRound, from: RecordedProveExchange, to: RecordedProveExchange): void {
    const at = round.exchanges.indexOf(from)
    if (at >= 0) round.exchanges[at] = to
  }

  /** Replace recorded rows by `rewrite` (a late secret mask), in the round's own transcript and in the running view. */
  rewrite(
    round: OverlaidRound,
    rewrite: (exchange: RecordedProveExchange) => RecordedProveExchange,
  ): void {
    for (const rows of new Set([round.exchanges, this.#settling?.transcript ?? round.exchanges]))
      rows.forEach((e, i) => {
        rows[i] = rewrite(e)
      })
  }

  /**
   * Settle `candidate` over its own view, then put the round's transcript back, however the settlement ends. A candidate
   * settled again in a later pass reads the controls it sent or adopted earlier.
   */
  async settleAs<R>(
    round: OverlaidRound,
    candidate: string,
    onCounter: (name: string, delta?: number) => void,
    settle: () => Promise<R>,
  ): Promise<R> {
    if (this.#settling !== null)
      throw new Error(`candidate ${candidate} settles while another candidate's view is open`)
    const transcript = round.exchanges
    const own: OwnControls = this.#controls.get(candidate) ?? new Map()
    this.#controls.set(candidate, own)
    this.#settling = { transcript, own }
    round.exchanges = viewOf(transcript, own)
    try {
      return await settle()
    } finally {
      this.#settling = null
      round.exchanges = transcript
      if (own.size > 0) onCounter(CANDIDATE_TAGS_ISOLATED, own.size)
    }
  }

  /** No candidate is left to isolate: `round` reads every host control under the tag it was sent with. */
  closeCandidates(round: OverlaidRound): void {
    round.exchanges = this.recorded(round)
  }

  /** The round's transcript with every host control under the tag it was sent with (its diagnostics read this one). */
  recorded(round: OverlaidRound): Transcript {
    const sent = new Map([...this.#controls.values()].flatMap(own => [...own]))
    const transcript = this.#settling?.transcript ?? round.exchanges
    return sent.size === 0 ? transcript : viewOf(transcript, sent)
  }
}
