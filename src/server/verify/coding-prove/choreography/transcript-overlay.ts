/**
 * The role tags of a universal round's settlement traffic (`layer: verify`; `RoundChoreographyState.transcript`), and the
 * one writer of a round's transcript once its script phase is over (guard: `no-choreography-side-channels.mts`).
 *
 * The candidates of one universal round settle in turn over the SAME round, and none may read a role tag a sibling's
 * settlement gave an exchange, whatever the role (`control`, `anon`, `afterRead`, a re-sent `probe`). So the round's
 * transcript records every exchange a settlement sent untagged, this overlay holds it as it was sent, and
 * `RoundState.exchanges` is the running candidate's view: the transcript under that candidate's own tags. Every reader of
 * the round (a sealed envelope, a custody builder, a selector) reads that one view. A declared round has no sibling: its
 * arms are recorded with their tag.
 *
 * Only the TAG is isolated, never the row: a sibling's request reached the same target, so it stays in every view as
 * untagged traffic, where a kernel's intervening-write and public-access readings still see it (0 FP).
 *
 * A candidate that demands an arm the round already sent adopts it WITH its tag ({@link CandidateTranscriptOverlay.adopt},
 * {@link CandidateTranscriptOverlay.adoptSent}), so a refuter one candidate sent still vetoes every other claim that
 * demands it.
 */
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import { retagRecordedExchange } from '../prove-recorded-wire-body.ts'

/** Live counter: the exchanges one candidate's settlement tagged or untagged that the next candidate does not read so. */
export const CANDIDATE_TAGS_ISOLATED = 'coding_prove.universal.candidate_tags_isolated'

type Transcript = RecordedProveExchange[]

/** The round whose `exchanges` slot the overlay fills. */
interface OverlaidRound {
  exchanges: Transcript
}

/** The rows one candidate reads otherwise than the round's transcript records them, by exchange id. */
type OwnRows = Map<string, RecordedProveExchange>

/** The candidate settling now, and the round's own transcript its view stands in for. */
interface Settling {
  readonly candidate: string
  readonly transcript: Transcript
  readonly own: OwnRows
}

/** The one role several exchanges of a round may hold; every other tag names a single slot. */
const POOLED_ROLE = 'control'

const viewOf = (transcript: Transcript, own: ReadonlyMap<string, RecordedProveExchange>) =>
  transcript.map(e => own.get(e.exchangeId) ?? e)

export class CandidateTranscriptOverlay {
  /** Each candidate's own rows, in the order the candidates first settled. */
  readonly #own = new Map<string, OwnRows>()
  /** Every exchange a candidate's settlement sent, as it was sent: each left after the round's script phase had ended. */
  readonly #settlementSent = new Map<string, RecordedProveExchange>()
  #settling: Settling | null = null

  /** Record one exchange on `round`. One sent while a candidate settles carries its tag in that candidate's view alone. */
  append(round: OverlaidRound, exchange: RecordedProveExchange): void {
    round.exchanges.push(exchange)
    if (this.#settling === null) return
    const { transcript, own } = this.#settling
    this.#settlementSent.set(exchange.exchangeId, exchange)
    const isTagged = exchange.roleTag !== undefined
    if (isTagged) own.set(exchange.exchangeId, exchange)
    transcript.push(isTagged ? retagRecordedExchange(exchange) : exchange)
  }

  /**
   * Whether `round` holds `exchange`, an arm it dispatched earlier. An arm the round reads untagged (a sibling's, or a
   * control a broker's restore untagged) gets the tag it was sent with back, for the settlement that demands it.
   */
  adopt(round: OverlaidRound, exchange: RecordedProveExchange): boolean {
    if (round.exchanges.includes(exchange)) return true
    if (exchange.roleTag !== POOLED_ROLE && !this.#isSiblingRow(exchange.exchangeId)) return false
    const at = round.exchanges.findIndex(
      e => e.exchangeId === exchange.exchangeId && e.roleTag === undefined,
    )
    if (at < 0) return false
    // The overlay's copy, never the caller's: a late secret mask reached only the rows held here.
    const sent = this.#settlementSent.get(exchange.exchangeId) ?? exchange
    round.exchanges[at] = sent
    this.#settling?.own.set(sent.exchangeId, sent)
    return true
  }

  /**
   * Give each of `rows` a sibling's settlement sent its tag back in the running view: the settling candidate would have
   * sent the same request, so it reads the recorded answer as its own arm. Any other row is left as it reads.
   */
  adoptSent(round: OverlaidRound, rows: readonly RecordedProveExchange[]): void {
    for (const { exchangeId } of rows) {
      const sent = this.#isSiblingRow(exchangeId) ? this.#settlementSent.get(exchangeId) : undefined
      if (sent !== undefined) this.adopt(round, sent)
    }
  }

  /** A settlement sent `exchangeId`, and the candidate settling now holds no reading of its own of it. */
  #isSiblingRow(exchangeId: string): boolean {
    const own = this.#settling?.own
    return own !== undefined && this.#settlementSent.has(exchangeId) && !own.has(exchangeId)
  }

  /**
   * Whether a candidate's settlement sent `exchangeId`, after the script phase. A claim whose window closed inside the
   * script (`app_stated_limits`) is judged on the round without it: the replay repeats the script's own request values.
   */
  isSettlementSent(exchangeId: string): boolean {
    return this.#settlementSent.has(exchangeId)
  }

  /**
   * Put `to` where the round holds `from` (a broker untags a slot it re-sends, or undoes that); a no-op when it does not.
   * While a candidate settles, that is the candidate's own reading, kept for its later passes.
   */
  replace(round: OverlaidRound, from: RecordedProveExchange, to: RecordedProveExchange): void {
    const at = round.exchanges.indexOf(from)
    if (at < 0) return
    round.exchanges[at] = to
    this.#settling?.own.set(to.exchangeId, to)
  }

  /** Replace recorded rows by `rewrite` (a late secret mask), in the round's own transcript and in every held reading. */
  rewrite(
    round: OverlaidRound,
    rewrite: (exchange: RecordedProveExchange) => RecordedProveExchange,
  ): void {
    const done = new Map<RecordedProveExchange, RecordedProveExchange>()
    // One row held in several places stays one object.
    const once = (e: RecordedProveExchange): RecordedProveExchange => {
      const next = done.get(e) ?? rewrite(e)
      done.set(e, next)
      return next
    }
    for (const rows of new Set([round.exchanges, this.#settling?.transcript ?? round.exchanges]))
      rows.forEach((e, i) => {
        rows[i] = once(e)
      })
    for (const held of [this.#settlementSent, ...this.#own.values()])
      for (const [id, e] of held) held.set(id, once(e))
  }

  /**
   * Run `settle` (a candidate's settlement, or a host broker's send for it) over `candidate`'s own view, then put the
   * round's transcript back, however it ends. A candidate settled again in a later pass reads the arms it sent or
   * adopted earlier.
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
    const own: OwnRows = this.#own.get(candidate) ?? new Map()
    this.#own.set(candidate, own)
    this.#settling = { candidate, transcript, own }
    round.exchanges = viewOf(transcript, own)
    try {
      return await settle()
    } finally {
      this.#settling = null
      round.exchanges = transcript
      if (own.size > 0) onCounter(CANDIDATE_TAGS_ISOLATED, own.size)
    }
  }

  /**
   * No candidate is left to isolate: `round` reads as `standing`, the candidate its result is attributed to (`null`:
   * none), read it, beside every sibling's arms ({@link recorded}).
   */
  closeCandidates(round: OverlaidRound, standing: string | null): void {
    round.exchanges = this.#merged(round.exchanges, standing)
    this.#own.clear()
  }

  /**
   * The round's transcript with its settlement traffic tagged (its diagnostics read this one): the settling candidate's
   * own view, then every sibling's arm under the tag it was sent with. A single-slot tag the view already holds is never
   * given twice, so one round never shows two `probe`s.
   */
  recorded(round: OverlaidRound): Transcript {
    const settling = this.#settling
    return this.#merged(settling?.transcript ?? round.exchanges, settling?.candidate ?? null)
  }

  #merged(transcript: Transcript, standing: string | null): Transcript {
    if (this.#own.size === 0) return transcript
    const first = standing === null ? undefined : this.#own.get(standing)
    const merged = viewOf(transcript, first ?? new Map())
    const held = new Set(merged.map(e => e.roleTag))
    for (const own of this.#own.values()) {
      if (own === first) continue
      merged.forEach((e, i) => {
        const row = this.isSettlementSent(e.exchangeId) ? own.get(e.exchangeId) : undefined
        if (e.roleTag !== undefined || row?.roleTag === undefined) return
        if (row.roleTag !== POOLED_ROLE && held.has(row.roleTag)) return
        merged[i] = row
      })
      // After the whole sibling: one control may record several exchanges under its one tag (a redirect closure).
      for (const { roleTag } of own.values()) held.add(roleTag)
    }
    return merged
  }
}
