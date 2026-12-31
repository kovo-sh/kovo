/**
 * The timeline as a network-panel-style tree: one row per phase, step and atomic step (in the
 * continuous loop: phase and agent, whose turns open as a chat), over one shared time axis.
 */
import { Fragment, useEffect, useRef, useState } from 'react'
import type { KeyboardEvent, MouseEvent } from 'react'
import type { RunTimeline } from '../../../../src/actions/run-timeline.ts'
import { Icon } from '../../../../src/components/run/icons.tsx'
import type { IconName } from '../../../../src/components/run/icons.tsx'
import { cn } from '../../../../src/components/run/tw.ts'
import { CopyPromptButton } from '../copy-prompt-button.tsx'
import { ColumnHeaderRow, ColumnName, useResizableColumns } from '../resizable-columns.tsx'
import { barMarksOf, NARROWEST_TRACK, THINNEST_BAR } from './failed-turn-marks.ts'
import { failedTurnsText } from './failed-turn-reasons.ts'
import type { FailedTurnLine } from './failed-turn-reasons.ts'
import {
  barOf,
  barPartsOf,
  expandedOf,
  fmtClock,
  fmtSpan,
  keyAction,
  timeAxis,
  timelineRows,
  timeText,
  withRowOpen,
} from './model.ts'
import { failedTurnSubject } from './prompt-subjects.ts'
import type { ChatPlace, RowStatus, TimeAxis, TimelineRow } from './model.ts'

/** The minimum widths fit beside the side panel's default width in a 1440px window (`side-panel.tsx`). */
const COLUMNS =
  'grid min-w-[852px] grid-cols-[minmax(200px,1.5fr)_minmax(156px,.6fr)_minmax(150px,.8fr)_104px_92px_minmax(150px,2fr)]'
/** Time fits "13 min work (8 min reading code), 12 min waiting" in a 1440px window, and no more: Result gets the rest. */
const SPLIT_COLUMNS =
  'grid min-w-[852px] grid-cols-[minmax(200px,1.5fr)_minmax(156px,.5fr)_minmax(150px,1fr)_104px_minmax(92px,1.5fr)_minmax(150px,1.5fr)]'
/** Once the reader has set the widths: Waterfall gets the rest, and the table scrolls sideways when that is too little. */
const RESIZED_COLUMNS =
  'in-data-resized:min-w-[calc(var(--columns-width)+150px)] ' +
  'in-data-resized:grid-cols-[var(--column-name)_var(--column-status)_var(--column-result)_var(--column-started)_var(--column-time)_minmax(150px,1fr)]'
const COLUMN_NAMES = {
  name: 'Name',
  status: 'Status',
  result: 'Result',
  started: 'Started',
  time: 'Time',
} as const
type ColumnId = keyof typeof COLUMN_NAMES
const COLUMN_IDS = Object.keys(COLUMN_NAMES) as ColumnId[]
/** The side panel leaves the table less room, so the widths beside it are kept apart. */
const WIDTHS_KEY = 'kovo-run-viewer.timeline-column-widths'
const WIDTHS_BESIDE_PANEL_KEY = 'kovo-run-viewer.timeline-column-widths-beside-panel'
const CELL = 'flex min-w-0 items-center px-2.5'

const WAIT_BAR = 'bg-fg-subtle/35'
const TONES: Record<RowStatus['tone'], { icon: IconName; text: string; bar: string }> = {
  ok: { icon: 'check', text: 'text-ok-text', bar: 'bg-ok' },
  failed: { icon: 'alert', text: 'text-danger', bar: 'bg-danger' },
  has_failure: { icon: 'alert', text: 'text-warn-text', bar: 'bg-ok' },
  running: { icon: 'play', text: 'text-accent-text', bar: 'bg-accent' },
  partial: { icon: 'minus', text: 'text-warn-text', bar: 'bg-fg-subtle' },
  none: { icon: 'minus', text: 'text-fg-subtle', bar: 'bg-fg-subtle' },
  waiting: { icon: 'minus', text: 'text-fg-subtle', bar: WAIT_BAR },
}

export function StatusLabel({ status }: { status: RowStatus }) {
  const tone = TONES[status.tone]
  return (
    <span className={cn('inline-flex min-w-0 items-center gap-1.5', tone.text)}>
      <Icon name={tone.icon} size={12} />
      <span className="truncate" title={status.label}>
        {status.label}
      </span>
    </span>
  )
}

/** The status of an agent with failed turns: it opens and closes their list, and leaves the chat to the rest of the row. */
function StatusButton({
  status,
  failedTurnCount,
  isOpen,
  tabIndex,
  onClick,
}: {
  status: RowStatus
  failedTurnCount: number
  isOpen: boolean
  /** Tab goes from the row the keyboard is on to its status, not through every agent's. */
  tabIndex: 0 | -1
  onClick: (event: MouseEvent) => void
}) {
  return (
    <button
      type="button"
      aria-label={`Show ${failedTurnsText(failedTurnCount)}`}
      aria-expanded={isOpen}
      title={status.label}
      tabIndex={tabIndex}
      className={cn(
        '-mx-1.5 inline-flex h-5 min-w-0 cursor-pointer items-center gap-1 rounded-[4px] border-0',
        'bg-transparent pl-1.5 pr-1 font-normal text-fg-subtle shadow-none hover:bg-press hover:text-fg',
      )}
      onClick={onClick}
      // Enter presses the button; on the row it opens the chat.
      onKeyDown={event => {
        if (event.key === 'Enter') event.stopPropagation()
      }}
    >
      <StatusLabel status={status} />
      <Icon name={isOpen ? 'chevU' : 'chevD'} size={10} className="flex-none" />
    </button>
  )
}

export function TimelineTable({
  timeline,
  open,
  now,
  activeId,
  panelRowId,
  panelTurn,
  isStepOpen,
  isPanelOpen,
  stepHref,
  onActivate,
  onOpenChange,
  onOpenStep,
  onOpenChat,
}: {
  timeline: Pick<RunTimeline, 'phases'>
  open: ReadonlySet<string>
  now: number
  /** The row the keyboard is on; null, or a row that is no longer visible, means the open panel's row, then the first row. */
  activeId: string | null
  /** The row whose chat or details are open beside the table; for a step opened from a chat, the chat's agent. */
  panelRowId: string | null
  /** The turn in view in that chat: its line among the agent's failed turns is marked. */
  panelTurn: number | null
  /** Whether the panel shows a step, which then follows the keyboard from step to step. */
  isStepOpen: boolean
  /** Whether there is a panel beside the table at all. */
  isPanelOpen: boolean
  stepHref: (stepId: string) => string
  onActivate: (id: string) => void
  onOpenChange: (open: ReadonlySet<string>) => void
  onOpenStep: (stepId: string) => void
  /** `place`: the part of the chat to open at; null leaves that to the chat. */
  onOpenChat: (agentId: string, place: ChatPlace | null) => void
}) {
  const rows = timelineRows(timeline.phases, open)
  const isOpenTurn = ({ failedTurn, parentId, action }: TimelineRow): boolean =>
    failedTurn !== undefined &&
    parentId === panelRowId &&
    action.kind === 'open_chat_part' &&
    action.place.turn === panelTurn
  const columns = rows.some(({ time }) => 'waits' in time) ? SPLIT_COLUMNS : COLUMNS
  const resizable = useResizableColumns(
    isPanelOpen ? WIDTHS_BESIDE_PANEL_KEY : WIDTHS_KEY,
    COLUMN_IDS,
  )
  const axis = timeAxis(timeline.phases, now)
  const active =
    rows.find(row => row.id === activeId) ?? rows.find(row => row.id === panelRowId) ?? rows[0]
  // How many pixels the bars have, which says which marks on them would touch.
  const waterfall = useRef<HTMLSpanElement>(null)
  const [trackWidth, setTrackWidth] = useState(NARROWEST_TRACK)
  useEffect(() => {
    const observer = new ResizeObserver(([entry]) => {
      if (entry && entry.contentRect.width > 0) setTrackWidth(entry.contentRect.width)
    })
    observer.observe(waterfall.current!)
    return () => observer.disconnect()
  }, [])
  const elements = useRef(new Map<string, HTMLElement>())
  // The keyboard starts in the table.
  useEffect(() => {
    if (active) elements.current.get(active.id)?.focus()
  }, [])
  // Closing the panel puts it back on the panel's row, or where it was if that row is not visible.
  const lastPanelRow = useRef(panelRowId)
  useEffect(() => {
    if (panelRowId === null && lastPanelRow.current !== null) {
      // A sub-step of the panel's row keeps the keyboard.
      const parentOf = (id: string | null | undefined) => rows.find(row => row.id === id)?.parentId
      const parent = active?.parentId
      const isInside = [parent, parentOf(parent)].includes(lastPanelRow.current)
      const row = isInside ? undefined : elements.current.get(lastPanelRow.current)
      ;(row ?? (active && elements.current.get(active.id)))?.focus()
    }
    lastPanelRow.current = panelRowId
  }, [panelRowId])

  const onKeyDown = (event: KeyboardEvent) => {
    if (!active || event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return
    const action = keyAction(rows, active.id, event.key)
    if (!action) return
    event.preventDefault()
    if (action.kind === 'focus') {
      elements.current.get(action.id)?.focus()
      const target = rows.find(row => row.id === action.id)?.action
      if (isStepOpen && target?.kind === 'open_step') onOpenStep(target.stepId)
    } else if (action.kind === 'set_open') onOpenChange(withRowOpen(open, action.id, action.open))
    else if (action.kind === 'open_chat') onOpenChat(action.agentId, null)
    else if (action.kind === 'open_chat_part') onOpenChat(action.agentId, action.place)
    else onOpenStep(action.stepId)
  }
  const onRowClick = (event: MouseEvent, { id, action }: TimelineRow) => {
    if (event.ctrlKey || event.metaKey || event.shiftKey) return // the browser opens the link in a new tab
    event.preventDefault()
    elements.current.get(id)?.focus() // and not the link in it
    if (action.kind === 'toggle') onOpenChange(withRowOpen(open, id, !action.expanded))
    else if (action.kind === 'open_step') onOpenStep(action.stepId)
    else if (action.kind === 'open_chat') onOpenChat(action.agentId, null)
    else if (action.kind === 'open_chat_part') onOpenChat(action.agentId, action.place)
  }
  /** The status of an agent with failed turns. It keeps the keyboard, so that the same key closes the list again. */
  const onStatusClick = (event: MouseEvent, row: TimelineRow) => {
    event.stopPropagation()
    onOpenChange(withRowOpen(open, row.id, !expandedOf(row)))
  }
  /** The arrow of a row that opens a chat: the rest of that row leaves its sub-steps alone. */
  const onArrowClick = (event: MouseEvent, row: TimelineRow) => {
    event.stopPropagation()
    elements.current.get(row.id)?.focus()
    onOpenChange(withRowOpen(open, row.id, !expandedOf(row)))
  }

  return (
    <div
      ref={element => void (resizable.table.current = element)}
      role="treegrid"
      aria-label="Run timeline"
      className="min-h-0 flex-1 overflow-auto text-[12.5px]"
      onKeyDown={onKeyDown}
    >
      <ColumnHeaderRow
        columns={resizable}
        row={
          <div
            role="row"
            className={cn(
              columns,
              RESIZED_COLUMNS,
              'sticky top-0 z-10 h-7 border-b border-line-2 bg-sunk text-[11.5px] font-medium text-fg-muted',
            )}
          />
        }
      >
        {COLUMN_IDS.map(id => (
          <span
            key={id}
            role="columnheader"
            aria-label={COLUMN_NAMES[id]}
            className={cn(CELL, 'relative border-r border-line')}
          >
            <ColumnName columns={resizable} id={id} name={COLUMN_NAMES[id]} />
          </span>
        ))}
        <span
          ref={waterfall}
          role="columnheader"
          className={cn(CELL, 'justify-between gap-2')}
        >
          Waterfall
          {axis && (
            <span className="font-normal tabular-nums text-fg-subtle">
              {fmtSpan(axis.to - axis.from)}
            </span>
          )}
        </span>
      </ColumnHeaderRow>
      {rows.map(row => (
        <div
          key={row.id}
          ref={element => {
            if (element) elements.current.set(row.id, element)
            else elements.current.delete(row.id)
          }}
          role="row"
          aria-level={row.level}
          aria-expanded={expandedOf(row) ?? undefined}
          aria-selected={
            row.action.kind === 'open_chat' || row.action.kind === 'open_step'
              ? row.id === panelRowId
              : row.failedTurn
                ? isOpenTurn(row)
                : undefined
          }
          tabIndex={row === active ? 0 : -1}
          data-row={row.id}
          className={cn(
            columns,
            RESIZED_COLUMNS,
            'h-[26px] border-b border-line outline-none hover:bg-hover',
            'focus:bg-sel focus-visible:shadow-[inset_0_0_0_1px_var(--sel-line)]',
            row.action.kind !== 'none' && 'cursor-pointer',
            row.failedTurn && 'group/prompt',
            (row.id === panelRowId || isOpenTurn(row)) && 'bg-sel',
            row.status.tone === 'failed' ? 'text-danger' : 'text-fg',
          )}
          onFocus={() => onActivate(row.id)}
          onClick={event => onRowClick(event, row)}
        >
          {row.failedTurn ? (
            <FailedTurnCell row={row} line={row.failedTurn} isOpen={isOpenTurn(row)} />
          ) : (
            <>
              <NameCell
                row={row}
                stepHref={stepHref}
                onArrowClick={event => onArrowClick(event, row)}
              />
              <span
                role="gridcell"
                data-column="status"
                className={cn(CELL, 'border-r border-line')}
              >
                {row.failedTurnCount !== undefined ? (
                  <StatusButton
                    status={row.status}
                    failedTurnCount={row.failedTurnCount}
                    isOpen={expandedOf(row) === true}
                    tabIndex={row === active ? 0 : -1}
                    onClick={event => onStatusClick(event, row)}
                  />
                ) : (
                  row.status.tone !== 'waiting' && <StatusLabel status={row.status} />
                )}
              </span>
              <span
                role="gridcell"
                data-column="result"
                data-result=""
                className={cn(CELL, 'border-r border-line')}
              >
                {row.result !== null && (
                  <span className="truncate" title={row.result}>
                    {row.result}
                  </span>
                )}
              </span>
            </>
          )}
          <span
            role="gridcell"
            data-column="started"
            className={cn(CELL, 'border-r border-line tabular-nums')}
          >
            {row.time.kind === 'recorded' ? fmtClock(row.time.startedAt) : '—'}
          </span>
          <span
            role="gridcell"
            data-column="time"
            className={cn(CELL, 'border-r border-line tabular-nums')}
          >
            <TimeText text={timeText(row, now)} />
          </span>
          <span role="gridcell" className={CELL}>
            <Bar row={row} axis={axis} now={now} trackWidth={trackWidth} />
          </span>
        </div>
      ))}
    </div>
  )
}

const INDENT = { 1: 'pl-2.5', 2: 'pl-7', 3: 'pl-[46px]', 4: 'pl-16', 5: 'pl-[82px]' } as const

const TimeText = ({ text }: { text: string }) => (
  <span className="truncate" title={text}>
    {text}
  </span>
)

/** A failed turn and why, over the Name, Status and Result columns: no single one of them has room for the words. */
function FailedTurnCell({
  row: { level, name, result, action },
  line: { count, causes },
  isOpen,
}: {
  row: TimelineRow
  line: FailedTurnLine
  isOpen: boolean
}) {
  return (
    <span
      role="gridcell"
      aria-colspan={3}
      className={cn(CELL, 'col-span-3 gap-1.5 border-r border-line', INDENT[level])}
    >
      <span className="inline-flex w-3 flex-none justify-center text-warn-text">
        <Icon name={isOpen ? 'chat' : 'alert'} size={12} />
      </span>
      <span className="flex-none font-medium">{name}</span>
      <span className="min-w-0 truncate" title={result ?? undefined}>
        {count !== null && `${count}: `}
        {causes.map(({ text, note }, index) => (
          <Fragment key={index}>
            {index > 0 && ', '}
            {text} <small className="text-[11px] text-fg-subtle">({note})</small>
          </Fragment>
        ))}
      </span>
      {action.kind === 'open_chat_part' && (
        <span className="inline-flex flex-none empty:hidden">
          <CopyPromptButton
            about={`${name} of ${action.agentId}`}
            look="icon"
            subject={(page, signal) => {
              const { agentId, place } = action
              return failedTurnSubject(page, { agentId, turn: place.turn }, signal)
            }}
          />
        </span>
      )}
    </span>
  )
}

function NameCell({
  row,
  stepHref,
  onArrowClick,
}: {
  row: TimelineRow
  stepHref: (stepId: string) => string
  onArrowClick: (event: MouseEvent) => void
}) {
  const { action, name } = row
  // An agent's failed turns open from its status.
  const expanded = row.failedTurnCount === undefined ? expandedOf(row) : null
  const isChatWithSteps = action.kind === 'open_chat' && expanded !== null
  const isChatPlaceWithSteps = action.kind === 'open_chat_part' && expanded !== null
  const arrow = expanded !== null && <Icon name={expanded ? 'chevD' : 'chevR'} size={12} />
  return (
    <span
      role="gridcell"
      data-column="name"
      className={cn(CELL, 'gap-1.5 border-r border-line', INDENT[row.level], {
        'font-medium': row.level === 1,
      })}
    >
      <span className="inline-flex w-3 flex-none justify-center text-fg-subtle">
        {isChatWithSteps || isChatPlaceWithSteps ? (
          // By keyboard, the arrow keys of the row do the same.
          <span
            data-arrow=""
            title={`${expanded ? 'Hide' : 'Show'} the steps of this review`}
            className="-mx-1.5 inline-flex h-[25px] w-6 flex-none items-center justify-center hover:text-fg"
            onClick={onArrowClick}
          >
            {arrow}
          </span>
        ) : (
          arrow
        )}
        {action.kind === 'open_chat' && !isChatWithSteps && <Icon name="chat" size={12} />}
      </span>
      {action.kind === 'open_step' ? (
        <a
          href={stepHref(action.stepId)}
          tabIndex={-1}
          title={name}
          className="truncate text-inherit no-underline hover:underline"
        >
          {name}
        </a>
      ) : (
        <span className="truncate" title={name}>
          {name}
        </span>
      )}
      {isChatWithSteps && <Icon name="chat" size={12} className="flex-none text-fg-subtle" />}
    </span>
  )
}

/** Where a bar is drawn. One that starts at the very end of the axis still shows its minimum width. */
const barStyle = ({ left, width }: ReturnType<typeof barOf>) => ({
  left: `min(${left}%, 100% - ${THINNEST_BAR}px)`,
  width: `${width}%`,
  minWidth: THINNEST_BAR,
})

function Bar({
  row,
  axis,
  now,
  trackWidth,
}: {
  row: TimelineRow
  axis: TimeAxis | null
  now: number
  trackWidth: number
}) {
  if (!axis || row.time.kind !== 'recorded') return null
  const tone = TONES[row.status.tone].bar
  const parts = barPartsOf(row.time, now)
  return (
    <span className="relative h-2.5 w-full" aria-hidden="true">
      {parts ? (
        <span
          data-bar={row.time.end.kind}
          className="absolute h-full overflow-hidden rounded-[2px]"
          style={barStyle(barOf(row.time, axis, now))}
        >
          {parts.map((part, index) => (
            <span
              key={index}
              data-bar-part={part.kind}
              className={cn(
                'absolute h-full',
                part.kind === 'waiting' ? WAIT_BAR : cn(tone, 'opacity-55'),
              )}
              style={{ left: `${part.left}%`, width: `${part.width}%` }}
            />
          ))}
        </span>
      ) : (
        // A failed turn's own line has its mark alone.
        !row.failedTurn && (
          <span
            data-bar={row.time.end.kind}
            className={cn(
              'absolute h-full rounded-[2px]',
              tone,
              row.action.kind !== 'open_step' && row.status.tone !== 'waiting' && 'opacity-55',
            )}
            style={barStyle(barOf(row.time, axis, now))}
          />
        )
      )}
      <Marks row={row} axis={axis} now={now} trackWidth={trackWidth} />
    </span>
  )
}

/** The failed turns on an agent's bar. Each is set off by a line in the page's colour, cut where the bar ends. */
function Marks({
  row: { marks },
  axis,
  now,
  trackWidth,
}: {
  row: TimelineRow
  axis: TimeAxis
  now: number
  trackWidth: number
}) {
  if (marks?.within.kind !== 'recorded') return null
  return (
    <span
      className="pointer-events-none absolute h-full overflow-hidden rounded-[2px]"
      style={barStyle(barOf(marks.within, axis, now))}
    >
      {barMarksOf(marks, axis, now, trackWidth).map(({ left, width, title }) => (
        <span
          key={left}
          data-failed-turn-mark=""
          title={title}
          className="pointer-events-auto absolute h-full bg-warn shadow-[0_0_0_1px_var(--bg)]"
          style={{ left: `${left}%`, width: `${width}%` }}
        />
      ))}
    </span>
  )
}
