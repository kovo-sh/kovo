/** The rows under one review of a lead: its time by what its turns did. Together they last as long as the review. */
import type { RunTimeline } from '../../../../src/actions/run-timeline.ts'
import { plural } from '../../../../src/components/run/format.ts'
import { fmtSpan } from './model.ts'
import type { PiecedTime, RowStatus, TimelineRow } from './model.ts'

type PostLoopPhase = Extract<RunTimeline['phases'][number], { kind: 'post_loop' }>
export type ReviewStep = PostLoopPhase['passes'][number]['reviewSteps'][string][number]
type ReviewPiece = Exclude<ReviewStep, { kind: 'waiting' }>['pieces'][number]
type EndedPiece = Exclude<ReviewPiece, { kind: 'under_way' }>
type RestKind = 'getting_ready' | 'commands' | 'waiting_for_fact_check'
type TurnKind = Exclude<EndedPiece['kind'], RestKind>

/** A finished stretch under this share of its review is too thin to see in a bar, so it gets no row. */
export const THINNEST = 0.01

const NAMES: Record<ReviewPiece['kind'], string> = {
  reading_code: 'Reading code',
  reading_requests: 'Reading recorded requests',
  reading_code_and_requests: 'Reading code and requests',
  verdict: 'Giving the verdict',
  thinking: 'Thinking only',
  other: 'Other',
  not_recorded: 'Not recorded',
  getting_ready: 'Getting ready',
  commands: 'Running commands',
  waiting_for_fact_check: 'Waiting for the fact check',
  under_way: 'Current turn',
}
const isRest = (kind: ReviewPiece['kind']): kind is RestKind =>
  kind === 'getting_ready' || kind === 'commands' || kind === 'waiting_for_fact_check'

interface Tally {
  readonly kind: EndedPiece['kind']
  /** The first turn of this kind; for a rest, the one it follows. */
  readonly turn: number
  /** The turns it counts, by their place in the chat; none for a rest. */
  readonly turns: number[]
  tookMs: number
  /** Of its turns' commands, in this row or in a row of their own. */
  commandsMs: number
  isFailed: boolean
  readonly pieces: { startedAt: number; endedAt: number }[]
}

const lengthOf = ({ startedAt, endedAt }: EndedPiece): number => endedAt - startedAt

/** One tally per kind, by first start. A rest too thin to see is counted with the turn beside it. */
function talliesOf(pieces: readonly EndedPiece[]): Tally[] {
  const totalMs = pieces.reduce((sum, piece) => sum + lengthOf(piece), 0)
  const isThin = (kind: RestKind) =>
    pieces.reduce((sum, piece) => sum + (piece.kind === kind ? lengthOf(piece) : 0), 0) <
    totalMs * THINNEST
  const tallies = new Map<EndedPiece['kind'], Tally>()
  const tallyOf = ({ kind, turn }: EndedPiece): Tally => {
    const known = tallies.get(kind)
    if (known) return known
    const tally = { kind, turn, turns: [], tookMs: 0, commandsMs: 0, isFailed: false, pieces: [] }
    tallies.set(kind, tally)
    return tally
  }
  /** The kind of the turn before. */
  let last: Tally | null = null
  /** Where the next turn's piece starts when what came before the first turn is counted with it. */
  let early: number | null = null
  for (const piece of pieces) {
    const { kind, startedAt, endedAt } = piece
    const tookMs = lengthOf(piece)
    if (last && kind === 'commands') last.commandsMs += tookMs
    if (isRest(kind)) {
      if (!isThin(kind)) {
        const own = tallyOf(piece)
        own.tookMs += tookMs
        own.pieces.push({ startedAt, endedAt })
      } else if (last) {
        last.tookMs += tookMs
        last.pieces.at(-1)!.endedAt = endedAt
      } else early = startedAt
      continue
    }
    const own = tallyOf(piece)
    const from = early ?? startedAt
    early = null
    own.turns.push(piece.turn)
    own.tookMs += endedAt - from
    own.isFailed ||= 'isFailed' in piece && piece.isFailed
    // One piece for turns of a kind in a row, with what ran between them.
    if (own === last) own.pieces.at(-1)!.endedAt = endedAt
    else own.pieces.push({ startedAt: from, endedAt })
    last = own
  }
  return [...tallies.values()]
}

const timeOf = ({ pieces, tookMs }: Tally): PiecedTime => ({
  ...{ kind: 'recorded', startedAt: pieces[0]!.startedAt },
  ...{ end: { kind: 'at', at: pieces.at(-1)!.endedAt }, pieces, tookMs },
})

const turnCountOf = ({ turns }: Tally): string | null =>
  turns.length ? plural(turns.length, 'turn') : null

const endedIn = (pieces: readonly ReviewPiece[]): EndedPiece[] =>
  pieces.flatMap(piece => (piece.kind === 'under_way' ? [] : [piece]))

/** How long the turns of one kind took in all of a lead's reviews, as their rows say. */
export const tookIn = (steps: readonly ReviewStep[], kind: TurnKind): number =>
  steps
    .flatMap(step => (step.kind === 'waiting' ? [] : talliesOf(endedIn(step.pieces))))
    .reduce((sum, tally) => sum + (tally.kind === kind ? tally.tookMs : 0), 0)

/** What the row that counts one turn has no room for. */
interface TurnRowNote {
  readonly title: string
  readonly text: string
}

/** About the row that counts the turn at `turn`, or the newest turn for null. Null when no row counts it yet. */
export function turnRowNote(steps: readonly ReviewStep[], turn: number | null): TurnRowNote | null {
  const tallies = steps.flatMap(step =>
    step.kind === 'waiting' ? [] : talliesOf(endedIn(step.pieces)),
  )
  const at = turn ?? Math.max(...tallies.flatMap(({ turns }) => turns))
  // The chat shows the last of a case's later reviews, and so does this.
  const tally = tallies.findLast(({ turns }) => turns.includes(at))
  if (!tally) return null
  const { kind, commandsMs } = tally
  const commands = commandsMs ? ` The commands took ${fmtSpan(commandsMs)}.` : ''
  return {
    title: `${NAMES[kind]} · ${turnCountOf(tally)}`,
    text: `Includes the model’s thinking.${commands}`,
  }
}

/** `rowId`: the review's row. `agentId`: its chat, which each row opens at the first turn it counts. */
export function turnRows(
  rowId: string,
  agentId: string,
  pieces: readonly ReviewPiece[],
  statuses: Readonly<Record<'ok' | 'failed' | 'running' | 'waiting', RowStatus>>,
): Pick<TimelineRow, 'id' | 'name' | 'status' | 'result' | 'time' | 'action'>[] {
  const actionOf = (turn: number) =>
    ({ kind: 'open_chat_part', agentId, place: { part: null, turn } }) as const
  const rows = talliesOf(endedIn(pieces)).map(tally => ({
    ...{ id: `${rowId}.${tally.kind}`, name: NAMES[tally.kind], result: turnCountOf(tally) },
    status:
      tally.kind === 'waiting_for_fact_check'
        ? statuses.waiting
        : tally.isFailed
          ? statuses.failed
          : statuses.ok,
    ...{ time: timeOf(tally), action: actionOf(tally.turn) },
  }))
  const current = pieces.flatMap(piece => (piece.kind === 'under_way' ? [piece] : []))
  return [
    ...rows,
    ...current.map(({ kind, startedAt, turn }) => ({
      ...{ id: `${rowId}.${kind}`, name: NAMES[kind], result: null, status: statuses.running },
      time: { kind: 'recorded', startedAt, end: { kind: 'running' } } as const,
      action: actionOf(turn),
    })),
  ]
}
