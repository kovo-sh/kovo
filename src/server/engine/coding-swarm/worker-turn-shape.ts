/**
 * The shape of a worker's latest served turn: whether a tool-less turn is a reply, a provider glitch to re-ask, or the
 * end of the glitch retries, plus the session's report summary.
 *
 * Empty-response glitch recovery: a provider turn with zero tool calls AND zero text is not a finish request. The
 * worker appends ONE host notice (append-only: the KV-cached prefix is untouched) and asks again; after
 * `SWARM_EMPTY_RESPONSE_RETRIES` consecutive empty turns (no thinking either) it settles as `empty_response`, never
 * `finished`. A thinking-only turn is non-empty: it resets the glitch streak and is re-asked with the raw host fact
 * `thought_only_streak=N` (never the false "Empty response" notice), never counted toward the glitch retries.
 *
 * A text-only reply the provider cut at its output ceiling is one reply with its continuation: the cut part is held
 * (`holdCutReply`) and heads the next prose turn, so the report and the durable final reply carry both.
 *
 * A child's first text-only reply is answered with ONE appended notice (`endWarning`), which states what it leaves open of
 * its own; its next one ends the session, whatever is left.
 */
import { SWARM_EMPTY_RESPONSE_RETRIES } from '../../core/budgets/run-safety-budgets-swarm.ts'
import { renderOpenWorkCounts, type OpenWorkCounts } from './surface-rows.ts'

/** What the worker does with a text-only (no tool call) turn. */
export type TextOnlyTurn =
  /** The turn carried prose: a normal finish / yield request. */
  | { readonly kind: 'reply' }
  /** An empty glitch with retries left, or a thinking-only turn: append `notice` and ask again. */
  | { readonly kind: 'retry'; readonly notice: string }
  /** The retries are spent: settle as `empty_response`. */
  | { readonly kind: 'exhausted' }

/** The host notice appended after a reply the provider truncated at its output-token ceiling (`finishReason: length`). */
export const LENGTH_CONTINUATION_NOTICE =
  '[host notice] Your previous reply was cut off at the output-token limit. Continue exactly where it stopped.'

const EMPTY_RESPONSE_NOTICE =
  '[host notice] Empty response received (0 tool calls, 0 text). Continue or summarize your conclusion.'

const TEXT_ONLY_END_NOTICE =
  '[host notice] Text-only reply (0 tool calls): it is saved in your report, and your next text-only reply ends this ' +
  'session. Call a tool to keep working, or reply again to finish.'

export class WorkerTurnShape {
  /** The latest served turn's reply, headed by the cut parts it continues ('' when that turn carried no prose). */
  private lastText = ''
  /** `lastText` untrimmed: a continuation joins it exactly where the provider cut it. */
  private lastRaw = ''
  /** Cut reply text no prose turn has continued yet. */
  private cutText = ''
  /** Whether the latest served turn carried provider thinking (non-empty even with no text / tool call). */
  private lastThought = false
  /** Replies the session kept going after (an unread message to the worker): the report still carries each one. */
  private readonly heldReplies: string[] = []
  private emptyStreak = 0
  private endWarned = false
  /** Consecutive served turns that carried only thinking (no tool call, no text); reset by any other turn. */
  private thoughtOnlyStreak = 0

  /** Record one served turn (its text replaces the previous one or continues a cut one); thinking alone is non-empty. */
  noteTurn(res: {
    readonly text: string
    readonly toolCalls: readonly unknown[]
    readonly thinking?: string
  }): void {
    const prose = res.text.trim() !== ''
    this.lastRaw = prose ? `${this.cutText}${res.text}` : ''
    this.lastText = this.lastRaw.trim()
    // The worker acted instead of finishing its cut reply: no later reply continues it, so the report keeps it apart.
    if (res.toolCalls.length > 0 && this.cutText !== '')
      this.heldReplies.push(this.lastText || this.cutText.trim())
    const acted = res.toolCalls.length > 0 || prose
    if (acted) this.cutText = ''
    this.lastThought = (res.thinking ?? '').trim() !== ''
    if (acted || this.lastThought) this.emptyStreak = 0
    this.thoughtOnlyStreak = acted || !this.lastThought ? 0 : this.thoughtOnlyStreak + 1
  }

  /** The latest turn was cut at the output ceiling: keep its text for the turn that continues it. */
  holdCutReply(): void {
    if (this.lastRaw !== '') this.cutText = this.lastRaw
  }

  /** The latest reply, cut parts included. */
  get reply(): string {
    return this.lastText
  }

  /** A cut reply the session ended without continuing (`''`: none). */
  get unfinishedReply(): string {
    return this.cutText.trim()
  }

  /** Classify a turn with no tool call (call after {@link noteTurn}). */
  textOnlyTurn(): TextOnlyTurn {
    if (this.lastText !== '') return { kind: 'reply' }
    if (this.lastThought) {
      return {
        kind: 'retry',
        notice: `[host notice] thought_only_streak=${this.thoughtOnlyStreak}`,
      }
    }
    this.emptyStreak += 1
    if (this.emptyStreak > SWARM_EMPTY_RESPONSE_RETRIES) {
      this.emptyStreak = 0 // a Root's fresh session (`emptyResponseReset`) starts its own streak
      return { kind: 'exhausted' }
    }
    return { kind: 'retry', notice: EMPTY_RESPONSE_NOTICE }
  }

  /**
   * The one notice before a text-only reply ends the session, with the worker's own open work (`openWork` answers `null`
   * when the run has no surface to read); `null` once it was given.
   */
  endWarning(openWork: () => OpenWorkCounts | null): string | null {
    if (this.endWarned) return null
    this.endWarned = true
    const counts = openWork()
    if (counts === null) return TEXT_ONLY_END_NOTICE
    return `${TEXT_ONLY_END_NOTICE} Your open_work: ${renderOpenWorkCounts(counts) ?? 'none'}.`
  }

  /** The latest reply does not end the session (unread message, or its one warning): keep it for the report. */
  holdReply(): void {
    this.heldReplies.push(this.lastText)
  }

  /** The worker's report summary: every held reply and its actual final text, else the `empty_exit` fact line. */
  exitSummary(): string {
    const held = this.heldReplies
    const last = this.lastText || this.unfinishedReply
    return (
      [...held, ...(last === '' || last === held.at(-1) ? [] : [last])].join('\n\n') ||
      'empty_exit (no final text reply)'
    )
  }
}
