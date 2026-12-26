/**
 * The timeline as a network-panel-style tree: one row per phase, step and atomic step (in the
 * continuous loop: phase and agent, whose turns open as a chat), over one shared time axis.
 */
import { useEffect, useRef } from 'react'
import type { KeyboardEvent, MouseEvent } from 'react'
import type { RunTimeline } from '../../../../src/actions/run-timeline.ts'
import { Icon } from '../../../../src/components/run/icons.tsx'
import type { IconName } from '../../../../src/components/run/icons.tsx'
import { cn } from '../../../../src/components/run/tw.ts'
import {
  barOf,
  durationOf,
  fmtClock,
  fmtDuration,
  fmtSpan,
  keyAction,
  timeAxis,
  timelineRows,
  withRowOpen,
} from './model.ts'
import type { RowStatus, TimeAxis, TimelineRow } from './model.ts'

/** The minimum widths fit beside the side panel's default width in a 1440px window (`side-panel.tsx`). */
const COLUMNS =
  'grid min-w-[850px] grid-cols-[minmax(230px,1.5fr)_minmax(124px,.6fr)_minmax(150px,.8fr)_104px_92px_minmax(150px,2fr)]'
const CELL = 'flex min-w-0 items-center px-2.5'

const TONES: Record<RowStatus['tone'], { icon: IconName; text: string; bar: string }> = {
  ok: { icon: 'check', text: 'text-ok-text', bar: 'bg-ok' },
  failed: { icon: 'alert', text: 'text-danger', bar: 'bg-danger' },
  has_failure: { icon: 'alert', text: 'text-danger', bar: 'bg-fg-subtle' },
  running: { icon: 'play', text: 'text-accent-text', bar: 'bg-accent' },
  partial: { icon: 'minus', text: 'text-warn-text', bar: 'bg-fg-subtle' },
  none: { icon: 'minus', text: 'text-fg-subtle', bar: 'bg-fg-subtle' },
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

export function TimelineTable({
  timeline,
  open,
  now,
  activeId,
  panelRowId,
  isStepOpen,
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
  /** Whether the panel shows a step, which then follows the keyboard from step to step. */
  isStepOpen: boolean
  stepHref: (stepId: string) => string
  onActivate: (id: string) => void
  onOpenChange: (open: ReadonlySet<string>) => void
  onOpenStep: (stepId: string) => void
  onOpenChat: (agentId: string) => void
}) {
  const rows = timelineRows(timeline.phases, open)
  const axis = timeAxis(timeline.phases, now)
  const active =
    rows.find(row => row.id === activeId) ?? rows.find(row => row.id === panelRowId) ?? rows[0]
  const elements = useRef(new Map<string, HTMLElement>())
  // The keyboard starts in the table.
  useEffect(() => {
    if (active) elements.current.get(active.id)?.focus()
  }, [])
  // Closing the panel puts it back on the panel's row, or where it was if that row is not visible.
  const lastPanelRow = useRef(panelRowId)
  useEffect(() => {
    if (panelRowId === null && lastPanelRow.current !== null) {
      const row = elements.current.get(lastPanelRow.current)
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
    else if (action.kind === 'open_chat') onOpenChat(action.agentId)
    else onOpenStep(action.stepId)
  }
  const onRowClick = (event: MouseEvent, { id, action }: TimelineRow) => {
    if (event.ctrlKey || event.metaKey || event.shiftKey) return // the browser opens the link in a new tab
    event.preventDefault()
    elements.current.get(id)?.focus() // and not the link in it
    if (action.kind === 'toggle') onOpenChange(withRowOpen(open, id, !action.expanded))
    else if (action.kind === 'open_step') onOpenStep(action.stepId)
    else if (action.kind === 'open_chat') onOpenChat(action.agentId)
  }

  return (
    <div
      role="treegrid"
      aria-label="Run timeline"
      className="min-h-0 flex-1 overflow-auto text-[12.5px]"
      onKeyDown={onKeyDown}
    >
      <div
        role="row"
        className={cn(
          COLUMNS,
          'sticky top-0 z-10 h-7 border-b border-line-2 bg-sunk text-[11.5px] font-medium text-fg-muted',
        )}
      >
        {['Name', 'Status', 'Result', 'Started', 'Time'].map(name => (
          <span key={name} role="columnheader" className={cn(CELL, 'border-r border-line')}>
            {name}
          </span>
        ))}
        <span role="columnheader" className={cn(CELL, 'justify-between gap-2')}>
          Waterfall
          {axis && (
            <span className="font-normal tabular-nums text-fg-subtle">
              {fmtSpan(axis.to - axis.from)}
            </span>
          )}
        </span>
      </div>
      {rows.map(row => (
        <div
          key={row.id}
          ref={element => {
            if (element) elements.current.set(row.id, element)
            else elements.current.delete(row.id)
          }}
          role="row"
          aria-level={row.level}
          aria-expanded={row.action.kind === 'toggle' ? row.action.expanded : undefined}
          aria-selected={
            row.action.kind === 'open_chat' || row.action.kind === 'open_step'
              ? row.id === panelRowId
              : undefined
          }
          tabIndex={row === active ? 0 : -1}
          data-row={row.id}
          className={cn(
            COLUMNS,
            'h-[26px] border-b border-line outline-none hover:bg-hover',
            'focus:bg-sel focus-visible:shadow-[inset_0_0_0_1px_var(--sel-line)]',
            row.action.kind !== 'none' && 'cursor-pointer',
            row.id === panelRowId && 'bg-sel',
            row.status.tone === 'failed' ? 'text-danger' : 'text-fg',
          )}
          onFocus={() => onActivate(row.id)}
          onClick={event => onRowClick(event, row)}
        >
          <NameCell row={row} stepHref={stepHref} />
          <span role="gridcell" className={cn(CELL, 'border-r border-line')}>
            <StatusLabel status={row.status} />
          </span>
          <span role="gridcell" data-result="" className={cn(CELL, 'border-r border-line')}>
            {row.result !== null && (
              <span className="truncate" title={row.result}>
                {row.result}
              </span>
            )}
          </span>
          <span role="gridcell" className={cn(CELL, 'border-r border-line tabular-nums')}>
            {row.time.kind === 'recorded' ? fmtClock(row.time.startedAt) : '—'}
          </span>
          <span role="gridcell" className={cn(CELL, 'border-r border-line tabular-nums')}>
            {fmtDuration(durationOf(row.time, now))}
          </span>
          <span role="gridcell" className={CELL}>
            <Bar row={row} axis={axis} now={now} />
          </span>
        </div>
      ))}
    </div>
  )
}

const INDENT = { 1: 'pl-2.5', 2: 'pl-7', 3: 'pl-[46px]' } as const

function NameCell({ row, stepHref }: { row: TimelineRow; stepHref: (stepId: string) => string }) {
  const { action, name } = row
  return (
    <span
      role="gridcell"
      className={cn(CELL, 'gap-1.5 border-r border-line', INDENT[row.level], {
        'font-medium': row.level === 1,
      })}
    >
      <span className="inline-flex w-3 flex-none justify-center text-fg-subtle">
        {action.kind === 'toggle' && <Icon name={action.expanded ? 'chevD' : 'chevR'} size={12} />}
        {action.kind === 'open_chat' && <Icon name="chat" size={12} />}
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
    </span>
  )
}

function Bar({ row, axis, now }: { row: TimelineRow; axis: TimeAxis | null; now: number }) {
  if (!axis || row.time.kind !== 'recorded') return null
  const { left, width } = barOf(row.time, axis, now)
  return (
    <span className="relative h-2.5 w-full" aria-hidden="true">
      <span
        data-bar={row.time.end.kind}
        className={cn(
          'absolute h-full min-w-[3px] rounded-[2px]',
          TONES[row.status.tone].bar,
          row.action.kind !== 'open_step' && 'opacity-55',
        )}
        // A bar that starts at the very end of the axis still shows its minimum width.
        style={{ left: `min(${left}%, 100% - 3px)`, width: `${width}%` }}
      />
    </span>
  )
}
