/** Pure model of the run timeline page: which rows show, what each one says, and where the keyboard goes next. */
import type {
  AgentTurns,
  LoopSpan,
  LoopStepRow,
  RunTimeline,
  TimelineStepPage,
  TurnSteps,
} from '../../actions/run-timeline.ts'
import { assertNever } from '../../shared/run-status.ts'

type Phase = RunTimeline['phases'][number]
type Step = Extract<Phase, { kind: 'built' }>['steps'][number]
type Atom = TimelineStepPage['row']
type LoopPhase = Extract<Phase, { kind: 'loop' }>
type GroupState = Step['state'] | Extract<Phase, { kind: 'built' }>['state']

/** Rows open when the URL does not say. Empty: every phase and step starts collapsed. */
const DEFAULT_OPEN: readonly string[] = []

/** The `open` search value holds the open row IDs, joined by dots. */
export function parseOpen(value: string | undefined): ReadonlySet<string> {
  return new Set(value === undefined ? DEFAULT_OPEN : value.split('.').filter(Boolean))
}

/** `undefined` (no search value) for the default view. */
export function serializeOpen(open: ReadonlySet<string>): string | undefined {
  const value = [...open].sort().join('.')
  return value === [...DEFAULT_OPEN].sort().join('.') ? undefined : value
}

export function withRowOpen(open: ReadonlySet<string>, id: string, isOpen: boolean): Set<string> {
  const next = new Set(open)
  if (isOpen) next.add(id)
  else next.delete(id)
  return next
}

export interface RowStatus {
  readonly tone: 'ok' | 'failed' | 'running' | 'partial' | 'none'
  readonly label: string
}

/** A row's recorded time. `unknown`: something under it never finished, so it has no end and no duration. */
export type RowTime =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'recorded'
      readonly startedAt: number
      readonly end:
        | { readonly kind: 'at'; readonly at: number }
        | { readonly kind: 'running' }
        | { readonly kind: 'unknown'; readonly lastSeenAt: number }
    }

export interface TimelineRow {
  readonly id: string
  readonly level: 1 | 2 | 3 | 4
  readonly parentId: string | null
  readonly name: string
  readonly status: RowStatus
  readonly time: RowTime
  readonly action:
    | { readonly kind: 'toggle'; readonly expanded: boolean }
    | { readonly kind: 'open_step'; readonly stepId: string }
    | { readonly kind: 'none' }
}

export function atomStatus({ state }: Pick<Atom | LoopStepRow, 'state'>): RowStatus {
  switch (state.kind) {
    case 'running':
      return { tone: 'running', label: 'running' }
    case 'succeeded':
      return { tone: 'ok', label: 'ok' }
    case 'failed':
      return { tone: 'failed', label: 'failed' }
    case 'did_not_finish':
      return { tone: 'failed', label: state.label }
    case 'stopped':
      return { tone: 'partial', label: STOPS[state.reason] }
    default:
      return assertNever(state)
  }
}

const STOPS = {
  run_stopped: 'stopped with the run',
  budget_spent: 'stopped: budget spent',
} as const

function groupStatus(state: GroupState | LoopSpan): RowStatus {
  if (state.kind !== 'recorded') return { tone: 'none', label: state.label }
  const { outcome } = state
  switch (outcome) {
    case 'running':
      return { tone: 'running', label: 'running' }
    case 'succeeded':
      return { tone: 'ok', label: 'ok' }
    case 'failed':
      return { tone: 'failed', label: 'has failure' }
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
    case 'stopped':
      return { kind: 'recorded', startedAt, end: { kind: 'at', at: startedAt + state.durationMs } }
    case 'did_not_finish':
      return { kind: 'recorded', startedAt, end: { kind: 'unknown', lastSeenAt: startedAt } }
    default:
      return assertNever(state)
  }
}

function groupTime(state: GroupState, atoms: readonly Atom[]): RowTime {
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
    time: atomTime(atom),
    action: { kind: 'open_step', stepId: atom.stepId },
  }))
}

/** Rows fetched when their parent is opened, by the parent's ID. */
export type Fetched<T> =
  | { readonly kind: 'ready'; readonly data: T }
  | { readonly kind: 'failed'; readonly message: string }
export interface LoopRows {
  readonly turnsOf: ReadonlyMap<string, Fetched<AgentTurns>>
  readonly stepsOf: ReadonlyMap<string, Fetched<TurnSteps>>
}
export const NO_LOOP_ROWS: LoopRows = { turnsOf: new Map(), stepsOf: new Map() }

/** What to fetch for the open loop rows: the turns of each open agent, then the steps of each of its open turns. */
export function loopRequests(
  phases: RunTimeline['phases'],
  open: ReadonlySet<string>,
  { turnsOf }: LoopRows,
): { readonly agentIds: readonly string[]; readonly turnIds: readonly string[] } {
  const agentIds = phases.flatMap(phase =>
    phase.kind === 'loop' && open.has(phase.key)
      ? phase.agents.map(agent => agent.id).filter(id => open.has(id))
      : [],
  )
  const turnIds = agentIds.flatMap(id => {
    const turns = turnsOf.get(id)
    return turns?.kind === 'ready'
      ? turns.data.turns.map(turn => turn.id).filter(turnId => open.has(turnId))
      : []
  })
  return { agentIds, turnIds }
}

const spanTime = (state: LoopPhase['state']): RowTime =>
  state.kind === 'recorded'
    ? { kind: 'recorded', startedAt: state.startedAt, end: state.end }
    : { kind: 'none' }

function loopRows(phase: LoopPhase, open: ReadonlySet<string>, fetched: LoopRows): TimelineRow[] {
  const group = (
    row: { readonly id: string; readonly name: string; readonly state: LoopPhase['state'] },
    level: 1 | 2 | 3,
    parentId: string | null,
  ): TimelineRow => ({
    ...{ id: row.id, level, parentId, name: row.name },
    ...{ status: groupStatus(row.state), time: spanTime(row.state) },
    action: toggleOf(row.id, row.state.kind === 'recorded' ? 1 : 0, open),
  })
  /** The children of an open row, or one row saying why they are not here. */
  const under = <T>(
    parentId: string,
    level: 3 | 4,
    children: Fetched<T> | undefined,
    rowsOf: (data: T) => TimelineRow[],
  ): TimelineRow[] => {
    if (children?.kind === 'ready') return rowsOf(children.data)
    const status: RowStatus = children
      ? { tone: 'failed', label: 'could not load' }
      : { tone: 'none', label: 'loading' }
    const name = children ? children.message : 'Loading…'
    const none = { time: { kind: 'none' }, action: { kind: 'none' } } as const
    return [{ id: `${parentId}-pending`, level, parentId, name, status, ...none }]
  }
  const stepRow = (turnId: string, step: LoopStepRow): TimelineRow => ({
    ...{ id: step.stepId, level: 4, parentId: turnId, name: step.name },
    ...{ status: atomStatus(step), time: atomTime(step) },
    action: { kind: 'open_step', stepId: step.stepId },
  })
  const { key, name, state, agents } = phase
  const phaseRow = group({ id: key, name, state }, 1, null)
  if (!open.has(key)) return [phaseRow]
  const agentRows = agents.flatMap(agent => [
    group(agent, 2, key),
    ...(open.has(agent.id)
      ? under(agent.id, 3, fetched.turnsOf.get(agent.id), ({ turns }) =>
          turns.flatMap(turn => [
            group(turn, 3, agent.id),
            ...(open.has(turn.id)
              ? under(turn.id, 4, fetched.stepsOf.get(turn.id), ({ steps }) =>
                  steps.map(step => stepRow(turn.id, step)),
                )
              : []),
          ]),
        )
      : []),
  ])
  return [phaseRow, ...agentRows]
}

/** The visible rows, top to bottom. */
export function timelineRows(
  phases: RunTimeline['phases'],
  open: ReadonlySet<string>,
  fetched: LoopRows = NO_LOOP_ROWS,
): TimelineRow[] {
  return phases.flatMap((phase): TimelineRow[] => {
    if (phase.kind === 'loop') return loopRows(phase, open, fetched)
    if (phase.kind === 'not_built')
      return [
        {
          id: phase.key,
          level: 1,
          parentId: null,
          name: phase.name,
          status: { tone: 'none', label: phase.label },
          time: { kind: 'none' },
          action: { kind: 'none' },
        },
      ]
    const phaseRow: TimelineRow = {
      id: phase.key,
      level: 1,
      parentId: null,
      name: phase.name,
      status: groupStatus(phase.state),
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
        time: groupTime(step.state, step.steps),
        action: toggleOf(step.key, step.steps.length, open),
      },
      ...(open.has(step.key) ? atomRows(step) : []),
    ])
    return [phaseRow, ...steps]
  })
}

const phaseTime = (phase: Extract<Phase, { kind: 'built' }>): RowTime =>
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
  const times = phases.flatMap(phase => {
    if (phase.kind === 'not_built') return []
    return [phase.kind === 'loop' ? spanTime(phase.state) : phaseTime(phase)]
  })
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
  return Math.max(0, (time.end.kind === 'running' ? now : time.end.at) - time.startedAt)
}

export const hasRunningRow = (phases: RunTimeline['phases']): boolean =>
  phases.some(phase => {
    if (phase.kind === 'loop')
      return phase.state.kind === 'recorded' && phase.state.end.kind === 'running'
    return (
      phase.kind === 'built' &&
      phase.steps.some(step => step.steps.some(atom => atom.state.kind === 'running'))
    )
  })

export type KeyAction =
  | { readonly kind: 'focus'; readonly id: string }
  | { readonly kind: 'set_open'; readonly id: string; readonly open: boolean }
  | { readonly kind: 'open_step'; readonly stepId: string }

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
      if (action.kind !== 'toggle') return null
      return action.expanded ? focus(rows[index + 1]) : { kind: 'set_open', id: row.id, open: true }
    case 'ArrowLeft':
      if (action.kind === 'toggle' && action.expanded)
        return { kind: 'set_open', id: row.id, open: false }
      return focus(rows.find(candidate => candidate.id === row.parentId))
    case 'Enter':
      if (action.kind === 'open_step') return action
      if (action.kind === 'toggle') return { kind: 'set_open', id: row.id, open: !action.expanded }
      return null
    default:
      return null
  }
}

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
