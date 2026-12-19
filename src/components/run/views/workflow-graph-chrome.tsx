// Workflow-graph chrome (split from workflow-graph.tsx): phase heads and summary lanes on the canvas, the
// phase navigator + follow-live toggle, zoom controls + edge legend, and the replay transport bar.
import type { RefObject } from 'react'
import { plural } from '../format.ts'
import { LiveDot } from '../glyphs.tsx'
import { Icon } from '../icons.tsx'
import { PHASE_LABEL } from '../meta.ts'
import type { RunModel } from '../model.ts'
import { cn, runIconBtn } from '../tw.ts'
import { WF } from './workflow-layout.ts'
import type { replaySpans, WfEdge, WfHead, WfLayout } from './workflow-layout.ts'
import { isCompletedPhaseHead } from './workflow-graph-model.ts'
import type { CollapsedHead } from './workflow-graph-model.ts'

/** Phase column heads on the canvas; collapsed completed phases render as summary lanes with an Expand card. */
export function PhaseHeads({
  L,
  collapsedLanes,
  runPhase,
  report,
  selPhase,
  onSelect,
  onExpand,
  setFollow,
  setPhaseCollapsed,
}: {
  L: WfLayout
  collapsedLanes: ReadonlyMap<string, CollapsedHead>
  runPhase: string
  report: RunModel['report']
  selPhase: string | undefined
  onSelect: (id: string | null) => void
  onExpand: (gid: string, on: boolean) => void
  setFollow: (on: boolean) => void
  setPhaseCollapsed: (phase: string, on: boolean) => void
}) {
  return (
    <>
      {L.heads.map(h => {
        const label = h.phase === 'report' ? 'Report' : (PHASE_LABEL[h.phase] ?? h.phase)
        const lane = collapsedLanes.get(h.phase)
        if (lane) {
          const count = lane.workerCount
          const meta = [
            plural(h.n, 'worker') + ' complete',
            h.earlier ? h.earlier + ' earlier' : '',
            lane.findingsCount ? plural(lane.findingsCount, 'finding') : '',
          ]
            .filter(Boolean)
            .join(' · ')
          return (
            <div
              key={h.phase}
              className="absolute px-0.5"
              style={{ left: h.x, top: 0, width: h.w, height: Math.max(L.H, WF.HH + WF.NH) }}
              data-wf-collapsed-phase={h.phase}
            >
              <span className="flex items-baseline gap-2 whitespace-nowrap text-[13px] font-semibold text-fg">
                {label}
                <span className="text-[12px] font-normal text-fg-subtle tabular-nums">Done</span>
              </span>
              <span className="mt-1.5 block h-[3px] overflow-hidden rounded-[2px] bg-line-2">
                <i className="block h-full w-full bg-fg-subtle" />
              </span>
              <span
                className="pointer-events-none absolute inset-x-0.5 bottom-0 rounded-[9px] border border-dashed border-line-2"
                style={{ top: WF.HH }}
                aria-hidden="true"
              />
              <button
                type="button"
                data-wf-float=""
                data-wf-phase-toggle={h.phase}
                aria-expanded="false"
                aria-label={`Expand ${label}: ${plural(count, 'worker')}, all complete`}
                title="Expand this completed phase"
                className="absolute inset-x-0.5 flex h-auto min-h-[var(--nh)] cursor-pointer flex-col items-start gap-1 whitespace-normal rounded-[9px] border-0 bg-panel px-3 py-2.5 text-left font-sans shadow-surface transition-[box-shadow] duration-[var(--d1)] ease-kovo hover:bg-panel hover:shadow-[0_0_0_1px_var(--line-strong),0_4px_12px_-4px_rgba(0,0,0,.14)]"
                style={{ top: WF.HH }}
                onClick={() => {
                  setFollow(false)
                  setPhaseCollapsed(h.phase, false)
                }}
              >
                <span className="flex w-full min-w-0 items-center gap-1.5 text-[13px] font-medium leading-[18px] text-fg group-data-[lod]/wf:text-[17px] group-data-[lod]/wf:leading-[22px]">
                  <span className="inline-flex flex-none text-ok">
                    <Icon name="check" />
                  </span>
                  <span className="min-w-0 truncate">
                    {label} · <span className="tabular-nums">{count}</span>
                  </span>
                </span>
                <span className="text-[11.5px] leading-4 text-fg-subtle group-data-[lod]/wf:hidden">
                  {meta}
                </span>
                <span className="mt-auto inline-flex items-center gap-1 text-[11.5px] font-medium leading-4 text-accent group-data-[lod]/wf:hidden">
                  Expand
                  <Icon name="chevR" size={11} />
                </span>
              </button>
            </div>
          )
        }
        const isCur = h.live && h.phase === runPhase
        const foldable = isCompletedPhaseHead(h, runPhase)
        return (
          <div
            key={h.phase}
            className="absolute flex flex-col gap-1.5 px-0.5"
            style={{ left: h.x, top: 0, width: h.w }}
          >
            <span className="flex items-baseline gap-2 whitespace-nowrap text-[13px] font-semibold text-fg">
              {label}
              <span className="text-[12px] font-normal text-fg-subtle tabular-nums">
                {h.phase === 'report'
                  ? 'v' + (report?.version ?? '')
                  : h.n
                    ? h.done + ' of ' + h.n + ' complete'
                    : 'No workers'}
                {h.earlier ? ' · ' + h.earlier + ' earlier' : ''}
              </span>
              {isCur && <span className="ml-0.5 text-[11px] font-medium text-accent">Current</span>}
              {foldable && (
                <button
                  type="button"
                  data-wf-float=""
                  data-wf-phase-toggle={h.phase}
                  aria-expanded="true"
                  aria-label={`Collapse ${label}`}
                  title="Fold this completed phase into a summary lane"
                  className="ml-auto inline-flex h-5 flex-none cursor-pointer items-center gap-1 self-center rounded-[5px] border-0 bg-transparent px-1.5 font-sans text-[11px] font-normal text-fg-subtle shadow-none transition-colors duration-[var(--d1)] hover:bg-hover hover:text-fg"
                  onClick={() => {
                    if (selPhase === h.phase) onSelect(null)
                    setPhaseCollapsed(h.phase, true)
                  }}
                >
                  <Icon name="minus" size={11} />
                  Collapse
                </button>
              )}
            </span>
            <span className="h-[3px] overflow-hidden rounded-[2px] bg-line-2">
              <i
                className={cn(
                  'block h-full origin-left transition-transform duration-[var(--d3)] ease-kovo',
                  isCur ? 'bg-accent' : 'bg-fg-subtle',
                )}
                style={{ transform: `scaleX(${h.n ? h.done / h.n : 0})` }}
              />
            </span>
            {h.expanded.map(g => (
              <button
                key={g.id}
                type="button"
                data-wf-float=""
                className="mt-0.5 inline-flex h-5 cursor-pointer items-center gap-[5px] self-start rounded-[5px] border-0 bg-panel pl-[5px] pr-[7px] font-sans text-[11px] font-normal text-fg-muted shadow-hairline transition-colors duration-[var(--d1)] hover:bg-panel hover:text-fg"
                onClick={() => onExpand(g.id, false)}
              >
                <Icon name="minus" size={11} />
                Collapse {g.title.toLowerCase()} · {g.members.length}
              </button>
            ))}
          </div>
        )
      })}
    </>
  )
}

/** Floating top bar: the phase navigator and the follow-live toggle. */
export function PhaseNavBar({
  heads,
  phaseCur,
  collapsed,
  onJump,
  followLive,
  onToggleFollow,
}: {
  heads: readonly WfHead[]
  phaseCur: number
  collapsed: ReadonlySet<string>
  onJump: (phase: string) => void
  followLive: boolean
  onToggleFollow: () => void
}) {
  return (
    <div
      className="pointer-events-none absolute left-3 right-[calc(var(--pane-inset,0px)+12px)] top-2.5 z-[3] flex items-center justify-between gap-2"
      data-wf-topbar=""
    >
      <div
        data-wf-float=""
        className="pointer-events-auto flex h-7 min-w-0 items-center gap-0 overflow-x-auto overflow-y-hidden rounded-lg bg-raise px-[3px] shadow-popover [scrollbar-width:none]"
        role="navigation"
        aria-label="Phases"
      >
        {heads.map((h, i) => (
          <span key={h.phase} className="contents">
            {i > 0 && (
              <span className="flex flex-none text-fg-faint">
                <Icon name="chevR" />
              </span>
            )}
            <button
              type="button"
              className={cn(
                'inline-flex h-[22px] flex-none cursor-pointer items-center gap-[5px] whitespace-nowrap rounded-[5px] border-0 px-[7px] font-sans text-[12px] font-normal shadow-none transition-[background-color,color] duration-[var(--d1)]',
                i === phaseCur
                  ? 'bg-press text-fg hover:bg-press'
                  : 'bg-transparent text-fg-subtle hover:bg-hover hover:text-fg',
              )}
              data-wf-phase-nav={h.phase}
              data-wf-phase-collapsed={collapsed.has(h.phase) ? '' : undefined}
              onClick={() => onJump(h.phase)}
            >
              {h.phase === 'report' ? 'Report' : (PHASE_LABEL[h.phase] ?? h.phase)}
              {h.phase !== 'report' && (
                <span
                  className={cn(
                    'text-[11px] tabular-nums',
                    i === phaseCur ? 'text-fg-subtle' : 'text-fg-faint',
                  )}
                >
                  {h.n + h.earlier}
                </span>
              )}
            </button>
          </span>
        ))}
      </div>
      <button
        type="button"
        data-wf-float=""
        data-testid="wf-follow-live"
        aria-pressed={followLive}
        title={
          followLive
            ? 'Following the newest live worker · pan or zoom to stop'
            : 'Follow the newest live worker'
        }
        className={cn(
          'pointer-events-auto inline-flex h-7 flex-none cursor-pointer items-center gap-2 whitespace-nowrap rounded-lg border-0 px-2.5 font-sans text-[12px] font-medium transition-[background-color,color,box-shadow] duration-[var(--d1)] ease-kovo',
          followLive
            ? 'bg-accent-soft text-accent shadow-[inset_0_0_0_1px_var(--accent-line),var(--shadow-pop)] hover:bg-accent-soft'
            : 'bg-raise text-fg-muted shadow-popover hover:bg-raise hover:text-fg',
        )}
        onClick={onToggleFollow}
      >
        {followLive ? (
          <>
            <LiveDot />
            Following live
          </>
        ) : (
          <>
            <Icon name="follow" />
            Follow live
          </>
        )}
      </button>
    </div>
  )
}

/** Bottom-left zoom controls and the edge legend (hidden while replaying). */
export function ZoomLegend({
  zlRef,
  onZoom,
  onFit,
  edges,
  steps,
}: {
  zlRef: RefObject<HTMLSpanElement | null>
  onZoom: (f: number) => void
  onFit: () => void
  edges: readonly WfEdge[]
  steps: RunModel['detail']['chainSteps']
}) {
  const nLinks = edges.filter(e => e.kind !== 'report').length
  const stepsDone = steps.filter(s => s.status === 'complete').length
  const zBtn = cn(runIconBtn({ size: 'sm' }), 'px-1.5')
  return (
    <div
      data-wf-float=""
      className="absolute bottom-3 left-3 z-[3] flex items-end gap-1.5 group-data-[replaying]/wf:hidden"
    >
      <div className="flex h-[30px] items-center gap-0.5 rounded-lg bg-raise px-[3px] shadow-popover">
        <button
          type="button"
          className={zBtn}
          title="Zoom out (−)"
          aria-label="Zoom out"
          onClick={() => onZoom(1 / 1.2)}
        >
          <Icon name="minus" />
        </button>
        <span className="min-w-11 text-center text-[12px] text-fg-muted tabular-nums" ref={zlRef}>
          100%
        </span>
        <button
          type="button"
          className={zBtn}
          title="Zoom in (+)"
          aria-label="Zoom in"
          onClick={() => onZoom(1.2)}
        >
          <Icon name="plus" />
        </button>
        <button
          type="button"
          className={zBtn}
          title="Fit graph (0 / ⇧1)"
          aria-label="Fit graph"
          onClick={onFit}
        >
          <Icon name="fit" />
        </button>
      </div>
      <div className="flex h-[30px] items-center gap-3 whitespace-nowrap rounded-lg bg-raise px-2.5 text-[11.5px] text-fg-subtle shadow-popover @max-[560px]/wf:hidden">
        {(
          [
            ['Handoff', undefined],
            ['Causal · facts', '4 3'],
          ] as const
        ).map(([lbl, dash]) => (
          <span key={lbl} className="inline-flex items-center gap-1.5">
            <svg width="22" height="6" aria-hidden="true">
              <path d="M1 3h20" stroke="var(--fg-3)" strokeWidth="1.4" strokeDasharray={dash} />
            </svg>
            {lbl}
          </span>
        ))}
        <span className="text-fg-faint tabular-nums @max-[720px]/wf:hidden">
          {plural(nLinks, 'link')}
          {steps.length > 0 && (
            <>
              {' '}
              · {stepsDone}/{steps.length} steps
            </>
          )}
        </span>
      </div>
    </div>
  )
}

/** Replay transport: play / pause, time, scrubber with worker and verified-finding ticks, stats, speed, close. */
export function ReplayBar(props: {
  showMinimap: boolean
  playing: boolean
  speed: number
  onTogglePlay: () => void
  onSpeed: (s: number) => void
  onScrub: (clientX: number) => void
  onClose: () => void
  timeRef: RefObject<HTMLSpanElement | null>
  scrubRef: RefObject<HTMLDivElement | null>
  statsRef: RefObject<HTMLSpanElement | null>
  rspan: ReturnType<typeof replaySpans>
  verified: readonly number[]
}) {
  const {
    showMinimap,
    playing,
    speed,
    onTogglePlay,
    onSpeed,
    onScrub,
    onClose,
    timeRef,
    scrubRef,
    statsRef,
    rspan,
    verified,
  } = props
  return (
    <div
      data-wf-float=""
      className={cn(
        'absolute bottom-3 left-3 z-[4] flex h-12 items-center gap-2.5 rounded-card bg-raise pl-1.5 pr-2.5 shadow-popover',
        showMinimap
          ? 'right-[calc(var(--pane-inset,0px)+224px)] @max-[720px]/wf:right-[calc(var(--pane-inset,0px)+174px)]'
          : 'right-[calc(var(--pane-inset,0px)+12px)]',
      )}
      role="group"
      aria-label="Replay"
    >
      <button
        type="button"
        className="flex size-8 flex-none cursor-pointer items-center justify-center rounded-lg border-0 bg-transparent text-fg shadow-none transition-colors duration-[var(--d1)] hover:bg-hover"
        title="Play / pause (Space)"
        aria-label={playing ? 'Pause' : 'Play'}
        onClick={onTogglePlay}
      >
        <Icon name={playing ? 'pause' : 'play'} />
      </button>
      <span className="min-w-[58px] font-mono text-[12px] text-fg tabular-nums" ref={timeRef}>
        +00:00
      </span>
      <div
        className="relative h-8 min-w-[120px] flex-1 cursor-pointer"
        ref={scrubRef}
        onPointerDown={e => {
          e.currentTarget.setPointerCapture(e.pointerId)
          onScrub(e.clientX)
        }}
        onPointerMove={e => {
          if (e.buttons & 1) onScrub(e.clientX)
        }}
      >
        <span className="absolute inset-x-0 top-[15px] h-[3px] rounded-[2px] bg-line-2" />
        <span
          className="absolute left-0 top-[15px] h-[3px] w-full origin-left rounded-[2px] bg-fg-muted"
          style={{ transform: 'scaleX(var(--p, 0))' }}
        />
        {[...rspan.spans.entries()]
          .filter(([id]) => id !== 'report')
          .map(([id, s]) => (
            <i
              key={id}
              className="absolute top-2 h-1 w-px bg-fg-faint"
              style={{
                left: (((s.t0 - rspan.t0) / (rspan.t1 - rspan.t0 || 1)) * 100).toFixed(2) + '%',
              }}
            />
          ))}
        {verified.map((t, i) => (
          <i
            key={'f' + i}
            className="absolute top-5 h-[7px] w-px bg-fg-muted"
            title="Finding verified"
            style={{ left: (((t - rspan.t0) / (rspan.t1 - rspan.t0 || 1)) * 100).toFixed(2) + '%' }}
          />
        ))}
        <span
          className="absolute top-2.5 -ml-[6.5px] size-[13px] rounded-full bg-panel shadow-[0_0_0_1.5px_var(--fg),0_1px_3px_rgba(0,0,0,.2)]"
          style={{ left: 'calc(var(--p, 0) * 100%)' }}
        />
      </div>
      <span
        className="flex gap-2.5 whitespace-nowrap text-[11.5px] text-fg-subtle tabular-nums [&_b]:font-medium [&_b]:text-fg-muted @max-[720px]/wf:[&>span:nth-child(n+2)]:hidden @max-[560px]/wf:hidden"
        ref={statsRef}
      />
      <div className="inline-flex h-[26px] flex-none items-center rounded-control bg-sunk p-0.5 text-[11.5px] shadow-[inset_0_0_0_1px_var(--line)]">
        {[1, 2, 4].map(s => (
          <button
            key={s}
            type="button"
            className={cn(
              'inline-flex h-[22px] cursor-pointer items-center justify-center rounded-[4px] border-0 px-2 font-sans text-[11.5px] font-medium transition-[background-color,color,box-shadow] duration-[var(--d1)]',
              speed === s
                ? 'bg-raise text-fg shadow-[0_0_0_1px_var(--line-2),0_1px_2px_rgba(0,0,0,.05)] hover:bg-raise'
                : 'bg-transparent text-fg-muted shadow-none hover:bg-transparent hover:text-fg',
            )}
            onClick={() => onSpeed(s)}
          >
            {s}×
          </button>
        ))}
      </div>
      <button
        type="button"
        className={runIconBtn()}
        title="Close replay (⇧R)"
        aria-label="Close replay"
        onClick={onClose}
      >
        <Icon name="close" />
      </button>
    </div>
  )
}
