/**
 * Run timeline, post-loop review, reading: one review as pieces laid end to end, a piece per turn and one per stretch between
 * turns. Pure over the records; what a turn's commands read is in its saved transcript, which the caller reads.
 */
import type { TranscriptRow } from './post-loop-verdict-records.ts'

/** What one turn of a reviewer did, by the folders its commands read. */
export type ReviewTurnKind =
  | 'reading_code'
  | 'reading_requests'
  | 'reading_code_and_requests'
  | 'verdict'
  /** It called no tool. */
  | 'thinking'
  | 'other'
  /** Its transcript is not saved, or not yet. */
  | 'not_recorded'
export type ReviewTurnKindOf = (transcript: TranscriptRow) => ReviewTurnKind

/** For a reader of the records alone. */
export const NO_TRANSCRIPTS: ReviewTurnKindOf = () => 'not_recorded'

interface TurnPiece {
  readonly kind: ReviewTurnKind
  readonly isFailed: boolean
  readonly startedAt: number
  readonly endedAt: number
  /** Its place in the chat. */
  readonly turn: number
}
/** Time of a review outside its recorded turns. `turn`: the one it follows, or the first one. */
interface RestPiece {
  readonly kind: 'getting_ready' | 'commands' | 'waiting_for_fact_check'
  readonly startedAt: number
  readonly endedAt: number
  readonly turn: number
}
/** A turn is recorded once the model has answered: until then nothing says more of it. */
interface CurrentPiece {
  readonly kind: 'under_way'
  readonly startedAt: number
  readonly turn: number
}
export type ReviewPiece = TurnPiece | RestPiece | CurrentPiece

interface Span {
  readonly startedAt: number
  readonly endedAt: number
}

/**
 * The pieces of a review from `startedAt` to `endedAt` (null: it is at work now). They leave no gap and never overlap, so
 * together they last exactly as long as the review. `turns` and `checks` are in order.
 */
export function reviewPieces(
  { startedAt, endedAt }: { readonly startedAt: number; readonly endedAt: number | null },
  turns: readonly TurnPiece[],
  checks: readonly Span[],
): readonly ReviewPiece[] {
  const [first] = turns
  if (!first) return []
  const pieces: ReviewPiece[] = []
  let from = startedAt
  const within = (at: number) => Math.max(from, Math.min(at, endedAt ?? Infinity))
  const rest = (kind: RestPiece['kind'], to: number, turn: number) => {
    const until = within(to)
    if (until > from) pieces.push({ kind, startedAt: from, endedAt: until, turn })
    from = until
  }
  const between = (to: number, turn: number) => {
    for (const check of checks) {
      if (check.startedAt >= to) break
      if (check.endedAt <= from) continue
      rest('commands', check.startedAt, turn)
      rest('waiting_for_fact_check', Math.min(check.endedAt, to), turn)
    }
    rest('commands', to, turn)
  }
  rest('getting_ready', first.startedAt, first.turn)
  let last = first
  for (const turn of turns) {
    between(turn.startedAt, last.turn)
    const until = within(turn.endedAt)
    pieces.push({ ...turn, startedAt: from, endedAt: until })
    from = until
    last = turn
  }
  if (endedAt === null) pieces.push({ kind: 'under_way', startedAt: from, turn: last.turn })
  else between(endedAt, last.turn)
  return pieces
}
