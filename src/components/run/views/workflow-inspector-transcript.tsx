// Worker session transcript (split from `workflow-inspector.tsx`): the durable-session poller hook, the turn
// timeline rail with All · Errors · Findings · Slow >10s filters, and the windowed trace of collapsible tool calls.
import { useEffect, useMemo, useRef, useState } from 'react'
import { readWorkerSessionAction } from '../../../actions.ts'
import type { WorkerSessionData } from '../../../shared/worker-session.ts'
import { useRunModel } from '../data.tsx'
import { InlineError } from '../display.tsx'
import { fmtN, fmtRel, fmtTimeS, plural } from '../format.ts'
import { Icon } from '../icons.tsx'
import { buildTurnTimeline, matchesTurnFilter, toolOpenByDefault, traceWindow } from '../model.ts'
import type { Assignment, TimelineRow, ToolStatus, TurnFilter } from '../model.ts'
import { useViewState } from '../nav.tsx'
import { Num } from '../num.tsx'
import { useToast } from '../toast.tsx'
import { cn, runBtn } from '../tw.ts'
import { LocalTime } from '../turn-format.ts'
import { fmtSince, useNowTick } from './workflow.tsx'
import { createWorkerSessionPoller } from './worker-session-poll.ts'
import type { WorkerSessionPoller, WorkerSessionPollState } from './worker-session-poll.ts'
import { WF_CHIP, WF_SPIN, WF_LOAD, WF_NONE, WF_PRE_JSON } from './workflow-inspector-parts.tsx'

type SessionState = WorkerSessionPollState<WorkerSessionData> & { retry?: () => void }
/** Live transcript reads never cancel on SSE ticks; see `createWorkerSessionPoller`. */
export function useWorkerSession(runId: string, a: Assignment | undefined): SessionState {
  const [s, setS] = useState<SessionState>({ loading: true })
  const poller = useRef<WorkerSessionPoller | null>(null)
  useEffect(() => {
    const p = createWorkerSessionPoller(
      workerId => readWorkerSessionAction({ data: { runId, workerId } }),
      setS,
    )
    poller.current = p
    return () => {
      p.dispose()
      poller.current = null
    }
  }, [runId])
  const key = a ? { workerId: a.id, turnsUsed: a.turnsUsed, status: a.status } : undefined
  // re-read as a live worker takes turns
  useEffect(() => {
    if (key) poller.current?.request(key)
  }, [runId, key?.workerId, key?.turnsUsed, key?.status])
  return {
    ...s,
    retry: () => {
      if (key) poller.current?.request(key, true)
    },
  }
}

export function Transcript({ a, s }: { a: Assignment; s: SessionState }) {
  const model = useRunModel()
  const turns = s.data?.turns ?? []
  if (s.loading && !turns.length)
    return (
      <div className={WF_LOAD}>
        <span className={WF_SPIN} />
        Loading the durable session…
      </div>
    )
  if (!turns.length) {
    const msgs = model.detail.messages.filter(
      m => m.threadId === a.id && m.content.trim() !== (a.outcome ?? '').trim(),
    )
    if (msgs.length) {
      return (
        <div className="flex flex-col pt-1">
          {s.error && (
            <InlineError
              className="mt-2"
              title="The session transcript could not be read."
              onRetry={s.retry}
            />
          )}
          {msgs.map(m => (
            <div key={m.id} className="border-b border-line pb-2.5 pt-3 last:border-b-0">
              <div className="mb-1.5 flex items-center gap-2 text-[11.5px] text-fg-subtle">
                <span className="font-semibold capitalize text-fg-muted">{m.role}</span>
                <span className="flex-1" />
                <LocalTime ms={m.createdAt} format={fmtTimeS} className="font-mono text-[11.5px]" />
              </div>
              <p className="m-0 mb-2 whitespace-pre-wrap break-words text-[12.5px] leading-[19px] text-fg">
                {m.content}
              </p>
            </div>
          ))}
        </div>
      )
    }
    if (s.error)
      return (
        <InlineError
          className="my-3"
          title="The session transcript could not be read."
          onRetry={s.retry}
        />
      )
    return (
      <p className={WF_NONE}>
        {a.status === 'queued'
          ? 'This worker has not taken a turn yet.'
          : a.turnsUsed > 0
            ? `${plural(a.turnsUsed, 'turn')} ran, but no durable transcript was recorded.`
            : 'No durable session transcript was recorded for this worker.'}
      </p>
    )
  }
  return <TurnTrace a={a} turns={turns} s={s} />
}

type SessionTurn = WorkerSessionData['turns'][number]
const TURN_FILTERS: [TurnFilter, string][] = [
  ['all', 'All'],
  ['errors', 'Errors'],
  ['findings', 'Findings'],
  ['slow', 'Slow >10s'],
]
const SEG_BG: Record<ToolStatus, string> = {
  ok: 'bg-ok',
  error: 'bg-danger',
  finding: 'bg-accent',
  pending: 'bg-warn',
}
/** Sticky offset under the worker tablist (h-6 + py-2 + 1px border). */
const TRACE_STICKY = 'top-[41px]'
const TOOL_BTN = cn(runBtn({ variant: 'ghost', size: 'xs' }), 'flex-none')

const fmtSecs = (ms: number | null) =>
  ms == null ? 'no timing' : ms < 1000 ? `${fmtN(Math.round(ms))} ms` : `${(ms / 1000).toFixed(1)}s`

/** "updated 12s ago" for the last successful transcript read (nothing until hydrated). */
function UpdatedAgo({ at }: { at?: number }) {
  const now = useNowTick()
  if (!now || at == null) return null
  return (
    <span
      className="whitespace-nowrap text-[11px] tabular-nums text-fg-subtle"
      data-testid="transcript-updated"
      title={'Transcript last read ' + fmtSince(now - at) + ' ago'}
    >
      updated {fmtSince(now - at)} ago
    </span>
  )
}

/** Timeline rail + filtered, windowed trace for a worker session. */
function TurnTrace({
  a,
  turns,
  s,
}: {
  a: Assignment
  turns: readonly SessionTurn[]
  s: SessionState
}) {
  const model = useRunModel()
  const [filter, setFilter] = useViewState<TurnFilter>('wf.turnFilter', 'all')
  const [open, setOpen] = useState<Record<string, boolean>>({})
  const [anchor, setAnchor] = useState(0)
  const [focusTurn, setFocusTurn] = useState<number | null>(null)
  // Follow latest: on by default while the worker is running; any manual navigation turns it off.
  const running = a.status === 'running'
  const [followPref, setFollowPref] = useState<boolean | null>(null)
  const follow = followPref ?? running
  const [pendingJump, setPendingJump] = useState<number | null>(null)
  const refs = useRef(new Map<number, HTMLDivElement>())
  const railRef = useRef<HTMLOListElement>(null)
  const timeline = useMemo(() => buildTurnTimeline(turns), [turns])
  const visible = useMemo(
    () =>
      timeline.rows
        .map((row, i) => ({ row, t: turns[i]! }))
        .filter(x => matchesTurnFilter(x.row, filter)),
    [timeline, turns, filter],
  )
  const effAnchor = follow ? Math.max(0, visible.length - 1) : anchor
  const win = traceWindow(visible.length, effAnchor)
  /** Leave follow mode where the window is now (not back at turn 1). */
  const stopFollow = () => {
    if (follow) setAnchor(effAnchor)
    setFollowPref(false)
  }
  const shown = visible.slice(win.start, win.end)
  const lastTurn = visible.at(-1)?.t.turn
  useEffect(() => {
    setAnchor(0)
  }, [filter])
  // Keep the newest turn in view as a followed worker takes turns (and when Follow is switched on).
  useEffect(() => {
    if (!follow || lastTurn == null) return
    const id = requestAnimationFrame(() => {
      refs.current.get(lastTurn)?.scrollIntoView({ block: 'nearest', behavior: 'auto' })
      if (railRef.current) railRef.current.scrollTop = railRef.current.scrollHeight
    })
    return () => cancelAnimationFrame(id)
  }, [follow, lastTurn])
  const jump = (turn: number) => {
    const idx = visible.findIndex(x => x.t.turn === turn)
    if (idx < 0) return
    stopFollow()
    setFocusTurn(turn)
    setAnchor(idx)
    requestAnimationFrame(() =>
      refs.current.get(turn)?.scrollIntoView({ block: 'start', behavior: 'auto' }),
    )
  }
  // A dimmed (filtered-out) rail turn: show every turn again, then jump once the list re-renders.
  useEffect(() => {
    if (pendingJump == null || filter !== 'all') return
    setPendingJump(null)
    jump(pendingJump)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pendingJump, filter, visible])
  const railJump = (turn: number, dim: boolean) => {
    if (!dim) {
      jump(turn)
      return
    }
    setFollowPref(false)
    setFilter('all')
    setPendingJump(turn)
  }
  const shift = (delta: number) => {
    setFollowPref(false)
    setAnchor(Math.max(0, Math.min(visible.length - 1, effAnchor + delta)))
  }
  return (
    <div className="pt-2" data-testid="turn-trace">
      <div
        className="mb-2 flex flex-wrap items-center gap-1"
        role="group"
        aria-label="Filter turns"
      >
        {TURN_FILTERS.map(([k, label]) => {
          const on = filter === k
          const n = timeline.counts[k]
          return (
            <button
              key={k}
              type="button"
              aria-pressed={on}
              data-turn-filter={k}
              disabled={k !== 'all' && n === 0}
              className={cn(
                'inline-flex h-auto min-h-[22px] cursor-pointer items-center gap-1 whitespace-normal rounded-full border px-2 py-0.5 font-sans text-[11.5px] font-medium shadow-none transition-colors duration-[var(--d1)] disabled:cursor-default disabled:opacity-45',
                on
                  ? 'border-accent-line bg-accent-soft text-accent'
                  : 'border-line bg-transparent text-fg-muted hover:bg-hover hover:text-fg',
              )}
              onClick={() => setFilter(k)}
            >
              {label}
              <span className={cn('tabular-nums', on ? 'text-accent/80' : 'text-fg-subtle')}>
                {fmtN(n)}
              </span>
            </button>
          )
        })}
        <span className="ml-auto flex min-w-0 flex-wrap items-center justify-end gap-x-2 gap-y-1">
          <UpdatedAgo at={s.updatedAt} />
          <button
            type="button"
            aria-pressed={follow}
            data-testid="transcript-follow-live"
            title={
              follow
                ? 'Following the newest turn · click to stop'
                : 'Jump to and follow the newest turn'
            }
            className={cn(
              'inline-flex h-auto min-h-[22px] cursor-pointer items-center gap-1 whitespace-normal rounded-full border px-2 py-0.5 font-sans text-[11.5px] font-medium shadow-none transition-colors duration-[var(--d1)]',
              follow
                ? 'border-accent-line bg-accent-soft text-accent'
                : 'border-line bg-transparent text-fg-muted hover:bg-hover hover:text-fg',
            )}
            onClick={() => (follow ? stopFollow() : setFollowPref(true))}
          >
            <Icon name="chevD" size={11} />
            Follow latest
          </button>
        </span>
      </div>
      <div className="grid grid-cols-[96px_minmax(0,1fr)] gap-3">
        <nav
          className={cn('sticky self-start', TRACE_STICKY)}
          aria-label="Turn timeline"
          data-testid="turn-timeline"
        >
          <ol
            ref={railRef}
            className="m-0 flex max-h-[calc(100vh-220px)] list-none flex-col gap-px overflow-y-auto p-0 pr-0.5"
          >
            {timeline.rows.map(row => {
              const dim = !matchesTurnFilter(row, filter)
              return (
                <li key={row.turn}>
                  <TimelineRailRow
                    row={row}
                    dim={dim}
                    current={focusTurn === row.turn}
                    proportional={timeline.proportional}
                    onJump={() => railJump(row.turn, dim)}
                  />
                </li>
              )
            })}
          </ol>
        </nav>
        <div
          className="min-w-0"
          data-testid="turn-list"
          data-windowed={win.windowed || undefined}
          onWheel={e => {
            if (follow && e.deltaY < 0) stopFollow()
          }}
        >
          {win.start > 0 && (
            <button
              type="button"
              className={cn(WF_CHIP, 'mb-1 h-auto whitespace-normal py-0.5 shadow-none')}
              onClick={() => shift(-24)}
            >
              Show earlier turns ({fmtN(win.start)})
            </button>
          )}
          {shown.map(({ t, row }) => (
            <div
              key={t.turn}
              ref={el => {
                if (el) refs.current.set(t.turn, el)
                else refs.current.delete(t.turn)
              }}
              className={cn(
                'scroll-mt-[44px] border-b border-line pb-2.5 last:border-b-0',
                focusTurn === t.turn && 'bg-accent-soft/25',
              )}
              data-turn={t.turn}
            >
              <div
                className={cn(
                  'sticky z-[1] mb-1 flex items-center gap-2 bg-panel pb-1 pt-2.5 text-[11.5px] text-fg-subtle shadow-[-4px_0_0_var(--panel),4px_0_0_var(--panel)]',
                  TRACE_STICKY,
                )}
                data-turn-head=""
              >
                <span className="font-semibold capitalize text-fg-muted">Turn {t.turn}</span>
                {row.durationMs != null && (
                  <span className={cn('tabular-nums', row.slow && 'font-medium text-warn')}>
                    {fmtSecs(row.durationMs)}
                  </span>
                )}
                {row.errors > 0 && (
                  <span className="text-danger">{plural(row.errors, 'error')}</span>
                )}
                {row.findings > 0 && (
                  <span className="font-medium text-fg">{plural(row.findings, 'finding')}</span>
                )}
                <span className="flex-1" />
                {t.timestamp != null && (
                  <span className="font-mono text-[11.5px]">{fmtRel(t.timestamp, model.base)}</span>
                )}
              </div>
              {t.thinking && (
                <p className="m-0 mb-2 whitespace-pre-wrap break-words border-l-2 border-line-2 pl-2.5 text-[12px] leading-[18px] text-fg-subtle">
                  {t.thinking}
                </p>
              )}
              {t.text && t.text !== a.outcome && (
                <p className="m-0 mb-2 whitespace-pre-wrap break-words text-[12.5px] leading-[19px] text-fg">
                  {t.text}
                </p>
              )}
              {t.tools.map(tc => {
                const k = t.turn + ':' + tc.id
                const isOpen = open[k] ?? toolOpenByDefault(tc.status)
                return (
                  <ToolCallBlock
                    key={tc.id}
                    tc={tc}
                    open={isOpen}
                    onToggle={() => setOpen(o => ({ ...o, [k]: !isOpen }))}
                  />
                )
              })}
            </div>
          ))}
          {win.end < visible.length && (
            <button
              type="button"
              className={cn(WF_CHIP, 'mt-1 h-auto whitespace-normal py-0.5 shadow-none')}
              onClick={() => shift(24)}
            >
              Show later turns ({fmtN(visible.length - win.end)})
            </button>
          )}
          {!visible.length && <p className={WF_NONE}>No turns match this filter.</p>}
          {s.loading && (
            <div className={WF_LOAD}>
              <span className={WF_SPIN} />
              Refreshing…
            </div>
          )}
          {/* Sticky footer: stays in view while following the newest turn at the bottom. */}
          {(s.error || (running && !follow && visible.length > 0)) && (
            <div className="pointer-events-none sticky bottom-2 z-[2] mt-2 flex flex-col items-center gap-1.5">
              {s.error && (
                <div
                  role="status"
                  data-testid="transcript-refresh-error"
                  className="pointer-events-auto flex w-full min-w-0 flex-wrap items-center gap-x-2 gap-y-1 rounded-[7px] bg-panel px-2.5 py-1.5 text-[12px] leading-[18px] text-fg shadow-[inset_0_0_0_1px_var(--warn-line),var(--shadow-card)]"
                >
                  <Icon name="alert" size={12} className="flex-none text-warn" />
                  <span className="min-w-0 flex-1">
                    Couldn’t refresh · showing the last loaded transcript.
                  </span>
                  <button type="button" className={TOOL_BTN} onClick={s.retry} disabled={s.loading}>
                    <Icon name="replay" />
                    Retry
                  </button>
                </div>
              )}
              {running && !follow && visible.length > 0 && (
                <button
                  type="button"
                  data-testid="transcript-jump-latest"
                  className="pointer-events-auto inline-flex h-auto min-h-[24px] cursor-pointer items-center gap-1 whitespace-normal rounded-full border border-line bg-panel px-2.5 py-0.5 font-sans text-[11.5px] font-medium text-fg-muted shadow-[var(--shadow-card)] transition-colors duration-[var(--d1)] hover:bg-hover hover:text-fg"
                  onClick={() => setFollowPref(true)}
                >
                  <Icon name="chevD" size={11} />
                  Follow latest turn
                </button>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  )
}

/** One rail row: turn number + proportional duration bar split into tool-outcome segments. */
function TimelineRailRow({
  row,
  dim,
  current,
  proportional,
  onJump,
}: {
  row: TimelineRow
  dim: boolean
  current: boolean
  proportional: boolean
  onJump: () => void
}) {
  const tip = [
    `Turn ${row.turn}`,
    fmtSecs(row.durationMs),
    row.errors ? plural(row.errors, 'error') : null,
    row.findings ? plural(row.findings, 'finding') : null,
    row.slow ? 'slow (>10s)' : null,
  ]
    .filter(Boolean)
    .join(' · ')
  return (
    <button
      type="button"
      className={cn(
        'flex h-auto min-h-[18px] w-full cursor-pointer items-center gap-1.5 whitespace-normal rounded-[4px] border-0 bg-transparent px-1 py-0.5 text-left font-sans shadow-none transition-[background-color,opacity] duration-[var(--d1)] hover:bg-hover',
        current && 'bg-press hover:bg-press',
        dim && 'opacity-35',
      )}
      title={tip}
      aria-label={tip}
      data-rail-turn={row.turn}
      onClick={onJump}
    >
      <span className="w-[3ch] flex-none text-right text-[10.5px] tabular-nums text-fg-subtle">
        {row.turn}
      </span>
      <span className="relative h-1.5 min-w-0 flex-1 rounded-[2px] bg-line" aria-hidden="true">
        <span
          className="absolute inset-y-0 left-0 flex overflow-hidden rounded-[2px]"
          style={{ width: `${Math.round(row.width * 1000) / 10}%` }}
          data-rail-bar=""
          data-proportional={proportional || undefined}
        >
          {row.segments.length ? (
            row.segments.map(sg => (
              <i
                key={sg.id}
                className={cn(
                  'block h-full border-r border-panel last:border-r-0',
                  SEG_BG[sg.status],
                )}
                style={{ flex: Math.max(0.05, sg.share) }}
                data-seg={sg.status}
              />
            ))
          ) : (
            <i className="block h-full flex-1 bg-fg-subtle" data-seg="text" />
          )}
        </span>
      </span>
    </button>
  )
}

const TOOL_STATUS_LABEL: Record<ToolStatus, string> = {
  ok: 'Succeeded',
  error: 'Failed',
  finding: 'Reported finding',
  pending: 'No result yet',
}
const TOOL_CLAMP_CHARS = 240

/** Copy a preview to the clipboard with a toast either way. */
function CopyBtn({ text, what }: { text: string; what: string }) {
  const toast = useToast()
  const copy = () => {
    if (!navigator.clipboard?.writeText) {
      toast.show('Could not copy to clipboard', { tone: 'error' })
      return
    }
    void navigator.clipboard.writeText(text).then(
      () => toast.show(what + ' copied', { icon: 'copy' }),
      () => toast.show('Could not copy to clipboard', { tone: 'error' }),
    )
  }
  return (
    <button
      type="button"
      className={TOOL_BTN}
      onClick={copy}
      title={'Copy ' + what.toLowerCase()}
      data-tool-copy=""
    >
      <Icon name="copy" />
      Copy
    </button>
  )
}

/** A labelled, clamped tool argument/result preview with Show all and Copy. */
function ToolPreview({ label, text, pre }: { label: string; text: string; pre?: boolean }) {
  const [full, setFull] = useState(false)
  const long = text.length > TOOL_CLAMP_CHARS || text.split('\n').length > 4
  return (
    <div className="mt-1 min-w-0" data-tool-preview={label.toLowerCase()}>
      <div className="flex min-w-0 items-center gap-1.5 text-[11px] text-fg-subtle">
        <span className="font-medium">{label}</span>
        <span className="flex-1" />
        {long && (
          <button
            type="button"
            className={TOOL_BTN}
            aria-expanded={full}
            onClick={() => setFull(f => !f)}
          >
            {full ? 'Show less' : 'Show all'}
          </button>
        )}
        <CopyBtn text={text} what={label} />
      </div>
      {pre ? (
        <pre className={cn(WF_PRE_JSON, full && 'max-h-none')}>{text}</pre>
      ) : (
        <div
          className={cn(
            'mb-0.5 whitespace-pre-wrap font-mono text-[11px] leading-4 text-fg-muted [overflow-wrap:anywhere]',
            !full && 'line-clamp-3',
          )}
        >
          {text}
        </div>
      )}
    </div>
  )
}

/** A tool call: one-line head (click to expand); errors and findings open by default. */
function ToolCallBlock({
  tc,
  open,
  onToggle,
}: {
  tc: SessionTurn['tools'][number]
  open: boolean
  onToggle: () => void
}) {
  return (
    <div
      className={cn(
        'mt-1.5 rounded-[7px]',
        tc.status === 'finding'
          ? 'bg-panel shadow-[inset_0_0_0_1px_var(--line-strong)]'
          : tc.status === 'error'
            ? 'bg-sunk shadow-[inset_0_0_0_1px_var(--bad-line,var(--line-strong))]'
            : 'bg-sunk shadow-[inset_0_0_0_1px_var(--line)]',
      )}
      data-tool-status={tc.status}
      data-tool-open={open || undefined}
    >
      <button
        type="button"
        className="flex h-auto min-h-[26px] w-full min-w-0 cursor-pointer items-center gap-1.5 whitespace-normal rounded-[7px] border-0 bg-transparent px-[9px] py-1 text-left font-sans text-[11.5px] font-normal text-fg-subtle shadow-none hover:bg-hover"
        aria-expanded={open}
        onClick={onToggle}
        data-tool-head=""
      >
        <Icon
          name={tc.status === 'finding' ? 'findings' : tc.status === 'error' ? 'alert' : 'node'}
          size={12}
          className="flex-none"
        />
        <span
          className="min-w-0 flex-1 truncate font-mono text-[11.5px] font-medium text-fg"
          title={tc.name}
        >
          {tc.name}
        </span>
        <span
          className={cn(
            'flex-none text-[11px]',
            tc.status === 'error'
              ? 'text-danger'
              : tc.status === 'finding'
                ? 'font-medium text-fg'
                : tc.status === 'pending'
                  ? 'text-warn'
                  : 'text-fg-subtle',
          )}
          data-tool-status-label=""
        >
          {TOOL_STATUS_LABEL[tc.status] ?? tc.status}
        </span>
        {tc.durationMs != null && <Num value={tc.durationMs} kind="ms" className="flex-none" />}
        <Icon name={open ? 'chevU' : 'chevD'} size={10} className="flex-none" />
      </button>
      {open && (
        <div className="px-[9px] pb-2">
          {tc.argsPreview && <ToolPreview label="Arguments" text={tc.argsPreview} />}
          {tc.resultPreview && <ToolPreview label="Result" text={tc.resultPreview} pre />}
          {!tc.argsPreview && !tc.resultPreview && (
            <p className="m-0 text-[11.5px] text-fg-subtle">No arguments or result recorded.</p>
          )}
        </div>
      )}
    </div>
  )
}
