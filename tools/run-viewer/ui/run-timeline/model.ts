/** Pure model of the run timeline page: which rows show, what each one says, and where the keyboard goes next. */
import type { LoopSpan, LoopStepRow, RunTimeline } from '../../../../src/actions/run-timeline.ts'
import { assertNever } from '../../../../src/shared/run-status.ts'
import { plural } from '../../../../src/components/run/format.ts'
import type { ChatStep, ChatTurn, TimelineStepPage } from './shown-answers.ts'
import { argumentsPreview, type LongText } from '../../shared.ts'
import {
  failedTurnLine,
  failedTurnsText,
  lineText,
  markTitle,
  SOME_STEPS_FAILED,
  SOME_TURNS_FAILED,
  type FailedTurnLine,
} from './failed-turn-reasons.ts'
import type { FailedTurnMarks } from './failed-turn-marks.ts'
import { postLoopRows, reviewTitleOf } from './post-loop-rows.ts'

type Phase = RunTimeline['phases'][number]
type Atom = TimelineStepPage['row']
type LoopPhase = Extract<Phase, { kind: 'loop' }>
type LoopAgent = LoopPhase['agents'][number]
type LoopEnd = LoopPhase['ends'][number]
type LoopEndResult = NonNullable<LoopEnd['steps'][number]['result']>
/** Turn-0: phase, step, atomic step. */
type StepPhase = Extract<Phase, { kind: 'built' }>
type Step = StepPhase['steps'][number]
type GroupState = Step['state'] | StepPhase['state']
type TurnZeroAtom = Step['steps'][number]

/** Rows open when the URL does not say. Empty: every phase and step starts collapsed. */
const DEFAULT_OPEN: readonly string[] = []

/** The `open` search value holds the open row IDs, joined by dots. A dot inside an ID, as a review's has, is written `*`. */
export function parseOpen(value: string | undefined): ReadonlySet<string> {
  if (value === undefined) return new Set(DEFAULT_OPEN)
  return new Set(
    value
      .split('.')
      .filter(Boolean)
      .map(id => id.replaceAll('*', '.')),
  )
}

/** `undefined` (no search value) for the default view. */
export function serializeOpen(open: ReadonlySet<string>): string | undefined {
  const value = [...open]
    .map(id => id.replaceAll('.', '*'))
    .sort()
    .join('.')
  return value === [...DEFAULT_OPEN].sort().join('.') ? undefined : value
}

export function withRowOpen(open: ReadonlySet<string>, id: string, isOpen: boolean): Set<string> {
  const next = new Set(open)
  if (isOpen) next.add(id)
  else next.delete(id)
  return next
}

/** `failed`: the row itself failed. `has_failure`, a warning: only something under it did. `waiting`: a wait, which has no status. */
export interface RowStatus {
  readonly tone: 'ok' | 'failed' | 'has_failure' | 'running' | 'partial' | 'none' | 'waiting'
  readonly label: string
}

/** A row's recorded time. `unknown`: something under it never finished, so it has no end and no duration. */
export type RowTime = { readonly kind: 'none' } | RecordedTime | SplitTime | PiecedTime
interface RecordedTime {
  readonly kind: 'recorded'
  readonly startedAt: number
  readonly end:
    | { readonly kind: 'at'; readonly at: number }
    | { readonly kind: 'running' }
    | { readonly kind: 'unknown'; readonly lastSeenAt: number }
}
/** A time known to be part work, part waiting. */
export interface SplitTime extends RecordedTime {
  /** Oldest first, never two at once. */
  readonly waits: readonly Pick<RecordedTime, 'startedAt' | 'end'>[]
  /** How much of the work was turns that read code alone. */
  readonly readingCodeMs: number
}
/** The time of several stretches, from the start of the first to the end of the last. */
export interface PiecedTime extends RecordedTime {
  /** Oldest first, never two at once. */
  readonly pieces: readonly { readonly startedAt: number; readonly endedAt: number }[]
  /** The row's own time. A piece also spans what other rows count between two of its turns. */
  readonly tookMs: number
}

export interface TimelineRow {
  readonly id: string
  readonly level: 1 | 2 | 3 | 4 | 5
  readonly parentId: string | null
  readonly name: string
  readonly status: RowStatus
  /** What came of it; null for Turn-0's rows, and for a step that only has a status. */
  readonly result: string | null
  readonly time: RowTime
  /** Set on a line of an agent's failed-turns list alone; `result` says the same in one text. */
  readonly failedTurn?: FailedTurnLine
  /** Set on an agent with failed turns alone: its status opens and closes their list. */
  readonly failedTurnCount?: number
  /** Set on an agent whose bar shows its failed turns, and on each line of their list, which shows its own turn alone. */
  readonly marks?: FailedTurnMarks
  readonly action:
    | { readonly kind: 'toggle'; readonly expanded: boolean }
    | { readonly kind: 'open_step'; readonly stepId: string }
    | { readonly kind: 'open_chat'; readonly agentId: string }
    /** A chat whose row has rows of its own under it. */
    | { readonly kind: 'open_chat'; readonly agentId: string; readonly expanded: boolean }
    | OpenChatPart
    | (OpenChatPart & { readonly expanded: boolean })
    | { readonly kind: 'none' }
}

interface OpenChatPart {
  readonly kind: 'open_chat_part'
  readonly agentId: string
  readonly place: ChatPlace
}

/**
 * A part of a chat (`data-part`), and the turn to open at when the chat does not show that part. Null: the turn itself.
 */
export interface ChatPlace {
  readonly part: string | null
  readonly turn: number
}

/** Null for a row that does not expand. */
export const expandedOf = ({ action }: TimelineRow): boolean | null =>
  'expanded' in action ? action.expanded : null

type StepRow = Atom | ChatStep['row']

/** A command that ran and exited non-zero is neither ok nor failed: its exit code is its status. */
export function atomStatus({
  state,
  result,
}: Pick<StepRow, 'state'> & {
  readonly result?: StepResult | LoopEndResult | null
}): RowStatus {
  if (state.kind === 'succeeded' && result?.kind === 'exit' && result.code !== 0)
    return { tone: 'partial', label: resultLabel(result) }
  switch (state.kind) {
    case 'running':
      return { tone: 'running', label: 'running' }
    case 'succeeded':
      return { tone: 'ok', label: 'ok' }
    case 'failed':
      return { tone: 'failed', label: 'failed' }
    case 'not_run':
      return { tone: 'none', label: 'not run' }
    case 'did_not_finish':
      return { tone: 'failed', label: state.label }
    case 'stopped':
      return { tone: 'partial', label: STOPS[state.reason] }
    case 'from_transcript':
      return SAVED_OUTCOMES[state.outcome]
    default:
      return assertNever(state)
  }
}

type StopReason = Extract<LoopStepRow['state'], { kind: 'stopped' }>['reason']
const STOPS: Record<StopReason, string> = {
  run_stopped: 'stopped with the run',
  budget_spent: 'stopped: budget spent',
  deadline_passed: 'stopped: deadline passed',
  stopped_by_root: 'stopped by the Root',
  sibling_confirmed: 'stopped: a sibling proved its lead',
  empty_replies: 'stopped: empty replies',
}

/** The same, as what came of an agent. */
const ENDINGS: Record<StopReason, string> = {
  run_stopped: 'run stopped',
  budget_spent: 'budget spent',
  deadline_passed: 'deadline',
  stopped_by_root: 'stopped by the Root',
  sibling_confirmed: 'sibling proved its lead',
  empty_replies: 'empty replies',
}

export type StepResult = NonNullable<LoopStepRow['result']>

/** A tool call's result in a word or two. */
export function resultLabel(result: StepResult): string {
  switch (result.kind) {
    case 'confirmed':
      return [result, ...result.alsoConfirmed].some(({ scored }) => scored)
        ? 'confirmed'
        : 'confirmed again'
    case 'rejected':
      return `rejected: ${result.reasonCode}`
    case 'refused':
      return 'refused'
    case 'held_back':
      return 'held back'
    case 'exit':
      return `exit ${result.code}`
    case 'finished':
      return 'finished'
    case 'started':
      return `started ${result.agentId}`
    case 'queued':
      return `queued ${result.agentId}`
    case 'delivered':
      return `${plural(result.reports, 'report')}, ${plural(result.openLeads, 'open lead')}`
    case 'message_sent':
      return `sent to ${result.agentId}`
    case 'stop_requested':
      return `stopping ${result.agentId}`
    case 'withdrawn':
      return `${result.agentId} never started`
    case 'accepted':
      return `accepted: ${result.disposition}`
    default:
      return assertNever(result)
  }
}

/** Why Kovo refused a call or held it back; null for any other result. */
export const reasonOf = (result: StepResult | null): string | null =>
  result?.kind === 'refused' || result?.kind === 'held_back' ? result.reason : null

const NO_RESULT = '—'
const confirmedText = (count: number | null): string[] => (count ? [`${count} confirmed`] : [])

const failedText = (count: number): string[] => (count ? [failedTurnsText(count)] : [])

export function agentResult({ confirmed, stop, finished, failedTurns }: LoopAgent): string {
  const ending = stop === null ? (finished ? ['finished'] : []) : [ENDINGS[stop]]
  const parts = [...confirmedText(confirmed), ...ending, ...failedText(failedTurns.length)]
  return parts.join(', ') || NO_RESULT
}

/** How an agent ended comes first; the turns that failed on the way are a warning. */
export function agentStatus({ state, died, stop, failedTurns }: LoopAgent): RowStatus {
  if (state.kind !== 'recorded') return groupStatus(state)
  if (died) return { tone: 'failed', label: 'failed' }
  if (stop !== null) return groupStatus({ ...state, outcome: 'stopped' })
  if (state.end.kind === 'running') return groupStatus({ ...state, outcome: 'running' })
  return failedTurns.length ? SOME_TURNS_FAILED : groupStatus(state)
}

/** The loop ended as its Root did. */
function loopStatus({ state, agents }: LoopPhase): RowStatus {
  if (state.kind !== 'recorded') return groupStatus(state)
  const root = agents.find(({ id }) => id === 'root')
  if (root?.died) return agentStatus(root)
  if (state.end.kind === 'running') return groupStatus({ ...state, outcome: 'running' })
  if (root && root.stop !== null) return agentStatus(root)
  return agents.some(({ failedTurns }) => failedTurns.length)
    ? SOME_TURNS_FAILED
    : groupStatus(state)
}

/** Why the loop stopped. */
const LOOP_STOPS: Record<
  Extract<LoopEndResult, { kind: 'stop_reason_recorded' }>['reason'],
  string
> = {
  finished: 'finished',
  deadline: 'deadline',
  budget: 'budget',
  target_unreachable: 'target unreachable',
  run_stopped: 'run stopped',
  empty_replies: 'empty replies',
  error: 'error',
}

/** What came of one step of "End the loop"; null until it ended. */
export function endResultLabel(result: LoopEndResult | null): string | null {
  switch (result?.kind) {
    case undefined:
      return null
    case 'stop_reason_recorded':
      return LOOP_STOPS[result.reason]
    case 'remaining_agents_stopped':
      return result.agents ? plural(result.agents, 'agent') : 'none left'
    case 'open_proofs_settled': {
      const { confirmed, rejected, failed } = result
      const counts = [
        [confirmed, 'confirmed'],
        [rejected, 'rejected'],
        [failed, 'without a verdict'],
      ] as const
      const some = counts.filter(([count]) => count > 0)
      return some.map(([count, what]) => `${count} ${what}`).join(', ') || 'none open'
    }
    case 'results_saved': {
      const { untested, unsettled } = result
      const counts = [
        ...(untested === null ? [] : [`${untested} untested`]),
        ...(unsettled === null ? [] : [plural(unsettled, 'open lead')]),
      ]
      return counts.join(', ') || NO_RESULT
    }
    default:
      return assertNever(result)
  }
}

function endResult({ steps }: LoopEnd): string {
  const why = steps.find(({ kind }) => kind === 'stop_reason_recorded')
  return endResultLabel(why?.result ?? null) ?? NO_RESULT
}

/** The confirmations and failed turns of every agent. */
function phaseResult(agents: LoopPhase['agents']): string {
  const confirmed = agents.reduce((sum, agent) => sum + (agent.confirmed ?? 0), 0)
  const failed = agents.reduce((sum, agent) => sum + agent.failedTurns.length, 0)
  return [...confirmedText(confirmed), ...failedText(failed)].join(', ') || NO_RESULT
}

const SAVED_OUTCOMES = {
  returned: { tone: 'ok', label: 'ok' },
  returned_error: { tone: 'partial', label: 'returned an error' },
  no_result: { tone: 'none', label: 'no result saved' },
} as const

export function groupStatus(state: GroupState | LoopSpan | LoopPhase['state']): RowStatus {
  if (state.kind !== 'recorded') return { tone: 'none', label: state.label }
  const { outcome } = state
  switch (outcome) {
    case 'running':
      return { tone: 'running', label: 'running' }
    case 'succeeded':
      return { tone: 'ok', label: 'ok' }
    case 'failed':
      return SOME_STEPS_FAILED
    case 'partially_recorded':
      return { tone: 'partial', label: 'partly recorded' }
    case 'stopped':
      return { tone: 'partial', label: 'stopped' }
    default:
      return assertNever(outcome)
  }
}

export function atomTime({
  startedAt,
  state,
}: Pick<Atom | LoopStepRow, 'startedAt' | 'state'>): RowTime {
  switch (state.kind) {
    case 'running':
      return { kind: 'recorded', startedAt, end: { kind: 'running' } }
    case 'succeeded':
    case 'failed':
    case 'not_run':
    case 'stopped':
      return { kind: 'recorded', startedAt, end: { kind: 'at', at: startedAt + state.durationMs } }
    case 'did_not_finish':
      return { kind: 'recorded', startedAt, end: { kind: 'unknown', lastSeenAt: startedAt } }
    default:
      return assertNever(state)
  }
}

function groupTime(state: GroupState, atoms: readonly TurnZeroAtom[]): RowTime {
  if (state.kind !== 'recorded') return { kind: 'none' }
  const { startedAt, endedAt } = state
  if (endedAt !== null) return { kind: 'recorded', startedAt, end: { kind: 'at', at: endedAt } }
  if (atoms.some(atom => atom.state.kind === 'running'))
    return { kind: 'recorded', startedAt, end: { kind: 'running' } }
  const lastSeenAt = Math.max(startedAt, ...atoms.map(atom => lastSeen(atomTime(atom))))
  return { kind: 'recorded', startedAt, end: { kind: 'unknown', lastSeenAt } }
}

/** Latest recorded instant of a row; its start while it runs. */
function lastSeen(time: RowTime): number {
  if (time.kind === 'none') return -Infinity
  switch (time.end.kind) {
    case 'at':
      return time.end.at
    case 'running':
      return time.startedAt
    case 'unknown':
      return time.end.lastSeenAt
    default:
      return assertNever(time.end)
  }
}

const toggleOf = (id: string, childCount: number, open: ReadonlySet<string>) =>
  childCount ? ({ kind: 'toggle', expanded: open.has(id) } as const) : ({ kind: 'none' } as const)

function atomRows(step: Step): TimelineRow[] {
  // A resumed run records a second attempt beside the first: number them so same-named rows stay apart.
  const attempts = [...new Set(step.steps.map(atom => atom.attemptId))]
  return step.steps.map(atom => ({
    id: atom.stepId,
    level: 3,
    parentId: step.key,
    name:
      attempts.length > 1
        ? `${atom.name} (attempt ${attempts.indexOf(atom.attemptId) + 1})`
        : atom.name,
    status: atomStatus(atom),
    result: null,
    time: atomTime(atom),
    action: { kind: 'open_step', stepId: atom.stepId },
  }))
}

const spanTime = (state: LoopPhase['state']): RowTime =>
  state.kind === 'recorded'
    ? { kind: 'recorded', startedAt: state.startedAt, end: state.end }
    : { kind: 'none' }

const marksOf = ({ failedTurns, state }: LoopAgent): FailedTurnMarks => ({
  turns: failedTurns.map(turn => ({
    ...{ startedAt: turn.startedAt, title: markTitle(turn.name, failedTurnLine(turn)) },
  })),
  within: spanTime(state),
})

/** One line per failed turn of an agent; each opens the chat at its turn. */
const failedTurnRows = ({ id, failedTurns }: LoopAgent, marks: FailedTurnMarks): TimelineRow[] =>
  failedTurns.map((turn, index) => {
    const line = failedTurnLine(turn)
    return {
      ...{ id: `${id}.turn-${turn.position}`, level: 3, parentId: id, name: turn.name },
      ...{ status: SOME_STEPS_FAILED, result: lineText(line), failedTurn: line },
      marks: { ...marks, turns: marks.turns.slice(index, index + 1) },
      time: {
        ...{ kind: 'recorded', startedAt: turn.startedAt },
        end: { kind: 'unknown', lastSeenAt: turn.startedAt },
      },
      action: {
        ...{ kind: 'open_chat_part', agentId: id },
        place: { part: null, turn: turn.position },
      },
    }
  })

/**
 * The loop's phase, one row per agent, and its end. An agent's turns are a chat beside the table, so it expands to its
 * failed turns alone. The end has no turns, so it opens into its steps, as a Turn-0 step does.
 */
function loopRows(phase: LoopPhase, open: ReadonlySet<string>): TimelineRow[] {
  const { key, name, state, agents, ends } = phase
  const phaseRow: TimelineRow = {
    ...{ id: key, level: 1, parentId: null, name },
    ...{ status: loopStatus(phase), result: phaseResult(agents), time: spanTime(state) },
    action: toggleOf(key, agents.length + ends.length, open),
  }
  if (!open.has(key)) return [phaseRow]
  const agentRows = agents.flatMap((agent): TimelineRow[] => {
    const { id } = agent
    const chat = { kind: 'open_chat', agentId: id } as const
    const row: Omit<TimelineRow, 'action'> = {
      ...{ id, level: 2, parentId: key, name: agent.name },
      ...{ status: agentStatus(agent), result: agentResult(agent), time: spanTime(agent.state) },
    }
    if (!agent.failedTurns.length) return [{ ...row, action: chat }]
    const expanded = open.has(id)
    const marks = marksOf(agent)
    return [
      {
        ...{ ...row, failedTurnCount: agent.failedTurns.length, action: { ...chat, expanded } },
        // The bar of an agent that itself failed is red from end to end.
        ...(row.status.tone === 'failed' ? {} : { marks }),
      },
      ...(expanded ? failedTurnRows(agent, marks) : []),
    ]
  })
  const endRows = ends.flatMap((end): TimelineRow[] => [
    {
      ...{ id: end.key, level: 2, parentId: key, name: end.name },
      ...{ status: groupStatus(end.state), result: endResult(end), time: spanTime(end.state) },
      action: toggleOf(end.key, end.steps.length, open),
    },
    ...(open.has(end.key)
      ? end.steps.map((step): TimelineRow => ({
          ...{ id: step.stepId, level: 3, parentId: end.key, name: step.name },
          ...{ status: atomStatus(step), result: endResultLabel(step.result) ?? NO_RESULT },
          time: atomTime(step),
          action: { kind: 'open_step', stepId: step.stepId },
        }))
      : []),
  ])
  return [phaseRow, ...agentRows, ...endRows]
}

/** The visible rows, top to bottom. */
export function timelineRows(
  phases: RunTimeline['phases'],
  open: ReadonlySet<string>,
): TimelineRow[] {
  return phases.flatMap((phase): TimelineRow[] => {
    if (phase.kind === 'loop') return loopRows(phase, open)
    if (phase.kind === 'post_loop') return postLoopRows(phase, open)
    const phaseRow: TimelineRow = {
      id: phase.key,
      level: 1,
      parentId: null,
      name: phase.name,
      status: groupStatus(phase.state),
      result: null,
      time: phaseTime(phase),
      action: toggleOf(phase.key, phase.steps.length, open),
    }
    if (!open.has(phase.key)) return [phaseRow]
    const steps = phase.steps.flatMap((step): TimelineRow[] => [
      {
        id: step.key,
        level: 2,
        parentId: phase.key,
        name: step.name,
        status: groupStatus(step.state),
        result: null,
        time: groupTime(step.state, step.steps),
        action: toggleOf(step.key, step.steps.length, open),
      },
      ...(open.has(step.key) ? atomRows(step) : []),
    ])
    return [phaseRow, ...steps]
  })
}

const phaseTime = (phase: StepPhase): RowTime =>
  groupTime(
    phase.state,
    phase.steps.flatMap(step => step.steps),
  )

/** The time range every bar shares. It covers all recorded steps, so opening a row never moves a bar. */
export interface TimeAxis {
  readonly from: number
  readonly to: number
}

/** Null when the run recorded no step. */
export function timeAxis(phases: RunTimeline['phases'], now: number): TimeAxis | null {
  const times = phases.map(phase =>
    phase.kind === 'loop'
      ? spanTime(phase.state)
      : phase.kind === 'post_loop'
        ? postLoopRows(phase, new Set())[0]!.time
        : phaseTime(phase),
  )
  const recorded = times.flatMap(time => (time.kind === 'recorded' ? [time] : []))
  if (!recorded.length) return null
  const from = Math.min(...recorded.map(time => time.startedAt))
  const ends = recorded.map(time => (time.end.kind === 'running' ? now : lastSeen(time)))
  return { from, to: Math.max(from + 1, ...ends) }
}

/** A bar's offset and width, in percent of the axis. */
export function barOf(
  time: Extract<RowTime, { kind: 'recorded' }>,
  axis: TimeAxis,
  now: number,
): { readonly left: number; readonly width: number } {
  const percent = (at: number) =>
    Math.min(100, Math.max(0, ((at - axis.from) / (axis.to - axis.from)) * 100))
  const left = percent(time.startedAt)
  const end = percent(time.end.kind === 'running' ? now : lastSeen(time))
  return { left, width: Math.max(0, end - left) }
}

/** Null when the row has no duration to show. */
export function durationOf(time: RowTime, now: number): number | null {
  if (time.kind === 'none' || time.end.kind === 'unknown') return null
  if ('tookMs' in time) return time.tookMs
  return Math.max(0, (time.end.kind === 'running' ? now : time.end.at) - time.startedAt)
}

/** A span of a bar, in percent of that bar. */
interface BarPart {
  readonly kind: 'work' | 'waiting'
  readonly left: number
  readonly width: number
}

/** How a time divides into work and waiting. Together the two are the whole time. */
export function splitOf(time: SplitTime, now: number) {
  const { startedAt, waits } = time
  const at = (end: RecordedTime['end']) =>
    end.kind === 'at' ? end.at : end.kind === 'running' ? now : end.lastSeenAt
  const endAt = Math.max(startedAt, at(time.end))
  const totalMs = endAt - startedAt
  const parts: BarPart[] = []
  let waitingMs = 0
  let from = startedAt
  const add = (kind: BarPart['kind'], to: number) => {
    const percent = (ms: number) => (ms / totalMs) * 100
    if (to > from) parts.push({ kind, left: percent(from - startedAt), width: percent(to - from) })
    from = Math.max(from, to)
  }
  for (const wait of waits) {
    add('work', Math.min(endAt, wait.startedAt))
    const before = from
    add('waiting', Math.min(endAt, at(wait.end)))
    waitingMs += from - before
  }
  add('work', endAt)
  return { totalMs, waitingMs, workMs: totalMs - waitingMs, parts }
}

/** What a bar is drawn in; null for a bar in one piece. */
export function barPartsOf(
  time: Extract<RowTime, { kind: 'recorded' }>,
  now: number,
): readonly BarPart[] | null {
  if ('waits' in time) return time.waits.length ? splitOf(time, now).parts : null
  if (!('pieces' in time) || time.pieces.length < 2) return null
  const { startedAt: from, pieces } = time
  const percent = (ms: number) => (ms / Math.max(1, lastSeen(time) - from)) * 100
  return pieces.map(({ startedAt, endedAt }) => ({
    ...{ kind: 'work', left: percent(startedAt - from), width: percent(endedAt - startedAt) },
  }))
}

/** A shorter wait says nothing about a review, so its closed row leaves it out. */
const SHORTEST_WAIT_MS = 1_000

/** The Time column. A closed review says how much of its time was reading code and waiting; an open one has rows for that. */
export function timeText(row: TimelineRow, now: number): string {
  const { time } = row
  const total = fmtDuration(durationOf(time, now))
  if (!('waits' in time) || time.end.kind === 'unknown' || expandedOf(row)) return total
  const { workMs, waitingMs } = splitOf(time, now)
  const { readingCodeMs } = time
  const hasWaited = waitingMs >= SHORTEST_WAIT_MS
  if (readingCodeMs === 0)
    return hasWaited ? `${fmtSpan(workMs)} work, ${fmtSpan(waitingMs)} waiting` : total
  const waiting = hasWaited ? `, ${fmtMinutes(waitingMs)} waiting` : ''
  return `${fmtMinutes(workMs)} work (${fmtMinutes(readingCodeMs)} reading code)${waiting}`
}

export const hasRunningRow = (phases: RunTimeline['phases']): boolean =>
  phases.some(phase => {
    if (phase.kind === 'loop')
      return phase.state.kind === 'recorded' && phase.state.end.kind === 'running'
    if (phase.kind === 'post_loop') return phase.closes.some(close => close.live)
    return phase.steps.some(step => step.steps.some(atom => atom.state.kind === 'running'))
  })

/** What the chat beside the table is called: an agent's name, or the lead under review. */
export const chatTitleOf = (phases: RunTimeline['phases'], id: string): string =>
  phases
    .map(phase =>
      phase.kind === 'loop'
        ? phase.agents.find(agent => agent.id === id)?.name
        : phase.kind === 'post_loop'
          ? reviewTitleOf(phase, id)
          : undefined,
    )
    .find(name => name !== undefined) ?? id

export type KeyAction =
  | { readonly kind: 'focus'; readonly id: string }
  | { readonly kind: 'set_open'; readonly id: string; readonly open: boolean }
  | { readonly kind: 'open_step'; readonly stepId: string }
  | { readonly kind: 'open_chat'; readonly agentId: string }
  | OpenChatPart

/** Standard tree keys. Null when the key does nothing here. */
export function keyAction(
  rows: readonly TimelineRow[],
  activeId: string,
  key: string,
): KeyAction | null {
  const index = rows.findIndex(row => row.id === activeId)
  const row = rows[index]
  if (!row) return null
  const focus = (target: TimelineRow | undefined): KeyAction | null =>
    target && target.id !== row.id ? { kind: 'focus', id: target.id } : null
  const { action } = row
  const expanded = expandedOf(row)
  switch (key) {
    case 'ArrowDown':
      return focus(rows[index + 1])
    case 'ArrowUp':
      return focus(rows[index - 1])
    case 'Home':
      return focus(rows[0])
    case 'End':
      return focus(rows.at(-1))
    case 'ArrowRight':
      if (expanded === null) return null
      return expanded ? focus(rows[index + 1]) : { kind: 'set_open', id: row.id, open: true }
    case 'ArrowLeft':
      if (expanded) return { kind: 'set_open', id: row.id, open: false }
      return focus(rows.find(candidate => candidate.id === row.parentId))
    case 'Enter':
      if (action.kind === 'toggle') return { kind: 'set_open', id: row.id, open: !action.expanded }
      return action.kind === 'none' ? null : action
    default:
      return null
  }
}

type StepOf<K extends ChatStep['detail']['kind']> = {
  readonly row: ChatStep['row']
  readonly detail: Extract<ChatStep['detail'], { kind: K }>
}
/** What a chat turn shows, in order. Several `calls` ran at the same time. */
export type ChatBlock =
  | { readonly kind: 'updates_not_recorded' }
  | ({ readonly kind: 'updates' } & StepOf<'updates_read'>)
  | ({ readonly kind: 'model' } & StepOf<'model_asked'>)
  | ({ readonly kind: 'restart' } & StepOf<'context_restarted'>)
  | ({ readonly kind: 'sent_back' } & StepOf<'verdict_sent_back'>)
  | { readonly kind: 'tools'; readonly calls: readonly ToolCallCard[] }
/** A relayed call has a card of its own only when nothing says which shell command it ran in. */
export interface ToolCallCard {
  readonly call: StepOf<'tool_called'> | StepOf<'relayed_tool_called'>
  /** The host builtins a shell command called. */
  readonly relayed: readonly StepOf<'relayed_tool_called'>[]
}

/** A turn known from the saved transcript alone says that Kovo's messages are missing from it. */
export const turnBlocks = ({ state, steps }: ChatTurn): ChatBlock[] => [
  ...(state.kind === 'from_transcript' ? [{ kind: 'updates_not_recorded' } as const] : []),
  ...chatBlocks(steps),
]

/** `steps` in start order. Calls whose recorded times overlap, directly or through another call, share a block. */
export function chatBlocks(steps: readonly ChatStep[]): ChatBlock[] {
  const blocks: ChatBlock[] = []
  const cards = new Set(steps.map(({ row }) => row.stepId))
  const relayed = new Map<string, StepOf<'relayed_tool_called'>[]>()
  for (const { row, detail } of steps) {
    if (detail.kind !== 'relayed_tool_called' || detail.parentStepId === null) continue
    const own = relayed.get(detail.parentStepId) ?? []
    relayed.set(detail.parentStepId, [...own, { row, detail }])
  }
  const relayedBy = (stepId: string) => relayed.get(stepId) ?? []
  let together: ToolCallCard[] = []
  let togetherUntil = -Infinity
  for (const { row, detail } of steps) {
    switch (detail.kind) {
      case 'updates_read':
        blocks.push({ kind: 'updates', row, detail })
        break
      case 'model_asked':
        blocks.push({ kind: 'model', row, detail })
        break
      case 'context_restarted':
        blocks.push({ kind: 'restart', row, detail })
        break
      case 'verdict_sent_back':
        blocks.push({ kind: 'sent_back', row, detail })
        break
      case 'relayed_tool_called':
      case 'tool_called': {
        if (detail.kind === 'relayed_tool_called' && cards.has(detail.parentStepId ?? '')) break
        const card: ToolCallCard = {
          call: detail.kind === 'tool_called' ? { row, detail } : { row, detail },
          relayed: relayedBy(row.stepId),
        }
        if (row.startedAt === null) {
          blocks.push({ kind: 'tools', calls: [card] }) // nothing says whether it overlapped another
          break
        }
        const time = atomTime(row)
        // Starts are whole milliseconds and durations are not: rounding the end down keeps back-to-back calls apart.
        const until =
          time.kind === 'recorded' && time.end.kind === 'running'
            ? Infinity
            : Math.floor(lastSeen(time))
        if (row.startedAt >= togetherUntil) {
          together = []
          togetherUntil = until
          blocks.push({ kind: 'tools', calls: together })
        }
        together.push(card)
        togetherUntil = Math.max(togetherUntil, until)
        break
      }
      default:
        assertNever(detail)
    }
  }
  return blocks
}

/** Tokens and cost of a turn's answered model calls; null when none was recorded. */
export function turnUsage(steps: readonly ChatStep[]) {
  const served = steps.flatMap(({ detail }) =>
    detail.kind === 'model_asked' && detail.served ? [detail.served] : [],
  )
  if (!served.length) return null
  return {
    tokens: served.reduce((sum, call) => sum + call.inputTokens + call.outputTokens, 0),
    costUsd: served.reduce((sum, call) => sum + call.costUsd, 0),
  }
}

/** A relayed call as the shell command wrote it, near enough to read. */
export const relayedCommand = (name: string, argv: readonly string[]): string =>
  [name, ...argv].join(' ')

/** A tool call's arguments for its card. The server cuts long ones only after giving them this form. */
export const cardArguments = (text: LongText): string =>
  typeof text === 'string' ? argumentsPreview(text) : text.preview

const pad = (value: number, width = 2) => String(value).padStart(width, '0')

/** Local wall-clock time to the millisecond. */
export function fmtClock(ms: number): string {
  const at = new Date(ms)
  return `${pad(at.getHours())}:${pad(at.getMinutes())}:${pad(at.getSeconds())}.${pad(at.getMilliseconds(), 3)}`
}

export function fmtSpan(ms: number): string {
  if (ms < 999.5) return `${Math.round(ms)} ms`
  if (ms < 59_950) return `${(ms / 1000).toFixed(1)} s`
  const seconds = Math.round(ms / 1000)
  const minutes = Math.floor(seconds / 60)
  if (minutes < 60) return `${minutes} min ${seconds % 60} s`
  return `${Math.floor(minutes / 60)} h ${minutes % 60} min`
}

/** Three times have to fit in one cell, so from a minute on each is in whole minutes. The rows below have the seconds. */
const fmtMinutes = (ms: number): string =>
  ms < 59_950 || ms >= 3_570_000 ? fmtSpan(ms) : `${Math.round(ms / 60_000)} min`

export const fmtDuration = (ms: number | null): string => (ms === null ? '—' : fmtSpan(ms))

type SavedTimes = Extract<ChatTurn['state'], { kind: 'from_transcript' }>
/** The transcript has no start time; it may say when the row was saved. */
const savedTimeTexts = ({ savedAt, durationMs }: SavedTimes, took: string) =>
  [
    savedAt === null ? 'start not recorded' : `saved ${fmtClock(savedAt)}`,
    durationMs === null ? 'duration not recorded' : `${took}${fmtSpan(durationMs)}`,
  ] as const

/** When a step started and how long it took. */
export function stepTimeTexts(row: StepRow, now: number): readonly [start: string, took: string] {
  if (row.startedAt === null) return savedTimeTexts(row.state, '')
  return [fmtClock(row.startedAt), fmtDuration(durationOf(atomTime(row), now))]
}

/** A transcript turn knows at most how long its model call took, so the text says that. */
export function turnTimeTexts(
  { state }: ChatTurn,
  now: number,
): readonly [start: string, took: string] {
  if (state.kind === 'from_transcript') return savedTimeTexts(state, 'model call ')
  const time: RowTime = { kind: 'recorded', startedAt: state.startedAt, end: state.end }
  return [fmtClock(state.startedAt), fmtDuration(durationOf(time, now))]
}
