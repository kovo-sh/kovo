// Workflow-graph node cards and edges (split from workflow-graph.tsx): memoized HTML cards and SVG edge paths.
import { memo } from 'react'
import type { CSSProperties } from 'react'
import { fmtDate, fmtN, plural } from '../format.ts'
import { LiveDot, LiveGlyph, SevGlyph } from '../glyphs.tsx'
import { Icon } from '../icons.tsx'
import { stLabel } from '../meta.ts'
import { worstSeverity } from '../model.ts'
import { cn } from '../tw.ts'
import { fmtTurns, LocalTime } from '../turn-format.ts'
import type { WfEdge, WfNode } from './workflow-layout.ts'
import { DevNodeOverlay, type WorkflowOverlay } from './dev-workflow-overlay.tsx'
import type { NodeInfo } from './workflow-graph-model.ts'
import { LastActivity } from './workflow.tsx'

const titleOf = (n: WfNode) =>
  n.kind === 'worker'
    ? n.a!.title
    : n.kind === 'stack'
      ? n.g!.title
      : n.kind === 'queue'
        ? 'Queued chain steps'
        : 'Report'

/**
 * Status glyph, or a live dot for running (accent) / paused (amber). Only the selected
 * node pulses; every other live node shows a static dot so the canvas carries one ping (A-130).
 */
/** Live glyph plus the replay variant (shown while the replay frontier passes the node). */
function Lv({ status, pulse }: { status: string; pulse?: boolean }) {
  return (
    <span className="inline-flex size-3.5 flex-none items-center justify-center">
      <span className="contents group-data-[rp=live]/node:hidden">
        <LiveGlyph status={status} pulse={pulse} />
      </span>
      <span className="hidden group-data-[rp=live]/node:contents">
        <LiveDot />
      </span>
    </span>
  )
}

function tickBgClass(status: string): string {
  switch (status) {
    case 'paused':
    case 'waiting_approval':
      return 'bg-warn'
    case 'failed':
      return 'bg-danger'
    case 'running':
      return 'bg-accent'
    case 'queued':
      return 'bg-line-strong'
    case 'ready':
      return 'bg-fg-subtle'
    case 'canceled':
      return 'bg-line-2'
    default:
      return 'bg-fg-faint'
  }
}

const NODE_BASE =
  'group/node absolute flex h-[var(--nh)] w-[var(--nw)] cursor-pointer select-none flex-col gap-[3px] rounded-[9px] px-[11px] pb-2 pt-[9px] transition-[opacity,box-shadow,scale] duration-[var(--d2)] ease-kovo group-data-[lod]/wf:flex-row group-data-[lod]/wf:items-center group-data-[lod]/wf:gap-3 group-data-[lod]/wf:px-3.5 group-data-[lod]/wf:py-2.5 data-[rp=hidden]:pointer-events-none data-[rp=hidden]:scale-[.94] data-[rp=hidden]:opacity-0!'
const NODE_STACK_LAYERS =
  "before:content-[''] before:absolute before:inset-x-1.5 before:-bottom-[5px] before:-z-[1] before:h-2 before:rounded-b-[9px] before:bg-panel before:shadow-surface after:content-[''] after:absolute after:inset-x-3 after:-bottom-2.5 after:-z-[2] after:h-2 after:rounded-b-[9px] after:bg-panel after:opacity-70 after:shadow-surface"
const NODE_TOP =
  'flex h-4 min-w-0 items-center gap-1.5 whitespace-nowrap text-[11.5px] tabular-nums group-data-[lod]/wf:hidden'
const NODE_TITLE =
  'line-clamp-2 min-h-[34px] text-[12.5px] font-medium leading-[17px] group-data-[lod]/wf:min-h-0 group-data-[lod]/wf:min-w-0 group-data-[lod]/wf:flex-1 group-data-[lod]/wf:text-[18px] group-data-[lod]/wf:font-semibold group-data-[lod]/wf:leading-[22px]'
/** Status glyph shown beside the title only in the semantic-zoom compact tier. */
const NODE_LOD_GLYPH =
  'hidden size-5 flex-none items-center justify-center [&>*]:scale-[1.45] group-data-[lod]/wf:inline-flex'
const NODE_BOT =
  'mt-auto flex items-center gap-2 whitespace-nowrap text-[11px] tabular-nums group-data-[lod]/wf:hidden'
const NODE_BADGE_BASE =
  'inline-flex h-[17px] items-center gap-1 rounded-[9px] px-1.5 text-[11px] font-medium shadow-[inset_0_0_0_1px_var(--line-2)]'
const NODE_BADGE = `${NODE_BADGE_BASE} bg-sunk text-fg-muted`
const NODE_BADGE_F = `${NODE_BADGE_BASE} bg-panel text-fg`
const NODE_HOVER = 'hover:shadow-[0_0_0_1px_var(--line-strong),0_4px_12px_-4px_rgba(0,0,0,.14)]'
const NODE_ICON = 'inline-flex size-3.5 flex-none items-center justify-center'
const REPORT_MUTE = 'text-[color-mix(in_srgb,var(--panel)_60%,transparent)]'

export interface NodeFlags {
  sel: boolean
  hot: boolean
  nomatch: boolean
  member: boolean
  hist: boolean
}

export const NodeCard = memo(function NodeCard({
  n,
  info,
  flags,
  reportSub,
  devOverlay,
}: {
  n: WfNode
  info?: NodeInfo
  flags: NodeFlags
  reportSub?: string
  devOverlay: WorkflowOverlay
}) {
  const style: CSSProperties = { left: n.x, top: n.y }
  const opacityCls = flags.hot
    ? 'opacity-100'
    : flags.nomatch
      ? 'opacity-25'
      : 'group-data-[focus]/wf:opacity-40'
  const status = info?.status ?? 'complete'
  const paused = status === 'paused' || status === 'waiting_approval'
  const shadowCls = flags.sel
    ? 'shadow-[0_0_0_1.5px_var(--accent),0_0_0_4px_var(--accent-soft),0_6px_16px_-6px_rgba(0,0,0,.18)]'
    : paused
      ? `shadow-[0_0_0_1px_var(--warn-line),var(--shadow-card)] ${NODE_HOVER}`
      : `shadow-surface ${NODE_HOVER}`

  if (n.kind === 'report') {
    return (
      <div
        className={cn(NODE_BASE, 'border-0 bg-fg text-panel', shadowCls, opacityCls)}
        data-n="report"
        data-wf-kind="report"
        style={style}
        role="button"
        aria-label="Open the report"
      >
        <div className={cn(NODE_TOP, REPORT_MUTE)}>
          <span className={NODE_ICON}>
            <Icon name="report" />
          </span>
          <span className="flex-none">Report</span>
          <LocalTime
            ms={n.createdAt}
            format={fmtDate}
            className="ml-auto min-w-0 truncate text-[11px]"
          />
        </div>
        <span className={NODE_LOD_GLYPH}>
          <Icon name="report" />
        </span>
        <div className={cn(NODE_TITLE, 'text-panel')}>{reportSub}</div>
        <div className={cn(NODE_BOT, REPORT_MUTE)}>
          <span>Open the report</span>
          <span className="flex-1" />
          <Icon name="arrowR" />
        </div>
      </div>
    )
  }
  const i = info!
  const nf = i.findings.length
  const badge = nf > 0 && (
    <span className={NODE_BADGE_F}>
      <SevGlyph sev={worstSeverity(i.findings)} />
      {nf}
    </span>
  )
  const lodBadge = nf > 0 && (
    <div className="absolute -right-[7px] -top-[7px] hidden gap-[3px] group-data-[lod]/wf:flex">
      <span className="flex h-[22px] min-w-[22px] items-center justify-center rounded-[11px] bg-fg px-1.5 text-[13px] font-semibold text-panel">
        {nf}
      </span>
    </div>
  )

  if (n.kind === 'stack' || n.kind === 'queue') {
    const ticks =
      n.kind === 'stack'
        ? n.members!.slice(0, 40).map(a => a.status)
        : n.steps!.slice(0, 40).map(s => (s.status === 'ready' ? 'ready' : 'queued'))
    return (
      <div
        className={cn(
          NODE_BASE,
          NODE_STACK_LAYERS,
          n.kind === 'queue' ? 'bg-[color-mix(in_srgb,var(--panel)_70%,var(--sunk))]' : 'bg-panel',
          shadowCls,
          opacityCls,
        )}
        data-n={n.id}
        data-wf-kind={n.kind}
        style={style}
        role="button"
        aria-label={titleOf(n)}
      >
        <div className={cn(NODE_TOP, 'text-fg-subtle')}>
          {n.kind === 'stack' ? (
            <Lv status={i.status} pulse={flags.sel} />
          ) : (
            <span className={cn(NODE_ICON, 'text-fg-subtle')}>
              <Icon name="queue" />
            </span>
          )}
          <span
            className="flex-none tabular-nums"
            data-wf-id=""
            data-def={n.kind === 'stack' ? i.idLabel + ' · ' + plural(i.hosts, 'host') : undefined}
          >
            {n.kind === 'stack'
              ? i.idLabel + ' · ' + plural(i.hosts, 'host')
              : i.idLabel + ' waiting'}
          </span>
          {n.kind === 'stack' && (
            <button
              type="button"
              className="ml-auto inline-flex h-[18px] flex-none cursor-pointer items-center rounded-[5px] border-0 bg-panel px-1.5 font-sans text-[11px] font-normal text-fg-muted shadow-[inset_0_0_0_1px_var(--line-2)] transition-[background-color,color] duration-[var(--d1)] hover:bg-sunk hover:text-fg"
              data-wfexpand={n.id}
              title="Expand the stack (double-click)"
            >
              Expand
            </button>
          )}
        </div>
        <span className={NODE_LOD_GLYPH}>
          {n.kind === 'stack' ? <Lv status={i.status} /> : <Icon name="queue" />}
        </span>
        <div
          className={cn(
            NODE_TITLE,
            n.kind === 'queue'
              ? 'text-fg-muted'
              : i.status === 'failed'
                ? 'text-danger'
                : 'text-fg',
          )}
        >
          {n.kind === 'stack' ? n.g!.title : 'Queued chain steps'}
        </div>
        <div className={cn(NODE_BOT, 'text-fg-subtle')}>
          <span className="flex items-center gap-[1.5px]" data-wf-ticks="">
            {ticks.map((s, k) => (
              <i
                key={k}
                className={cn(
                  'h-[9px] w-[3px] rounded-[1px] transition-opacity duration-[var(--d2)]',
                  tickBgClass(s),
                )}
              />
            ))}
          </span>
          {n.kind === 'stack' ? <span>{fmtN(i.reqs)} req</span> : <span>Not yet dispatched</span>}
          <span className="flex-1" />
          {i.facts > 0 && <span className={NODE_BADGE}>{fmtN(i.facts)} facts</span>}
          {badge}
        </div>
        {lodBadge}
        <DevNodeOverlay n={n} overlay={devOverlay} />
      </div>
    )
  }
  const a = n.a!
  const turns = fmtTurns(a.turnsUsed, a.maxTurns)
  return (
    <div
      className={cn(
        NODE_BASE,
        flags.member ? 'bg-[color-mix(in_srgb,var(--panel)_88%,var(--sunk))]' : 'bg-panel',
        flags.hist &&
          '[background-image:repeating-linear-gradient(135deg,transparent_0_6px,color-mix(in_srgb,var(--fg)_3%,transparent)_6px_7px)]',
        shadowCls,
        opacityCls,
      )}
      data-n={n.id}
      data-wf-kind="worker"
      style={style}
      role="button"
      aria-label={a.title + ', ' + stLabel(a.status)}
    >
      <div className={cn(NODE_TOP, 'text-fg-subtle')}>
        <Lv status={a.status} pulse={flags.sel} />
        <span className="flex-none font-mono text-[11.5px]" data-wf-id="">
          {i.idLabel}
        </span>
        {i.hist ? (
          <span className="ml-auto min-w-0 truncate font-sans text-[11px] text-warn">{i.hist}</span>
        ) : (
          <span className="ml-auto min-w-0 truncate font-mono text-[11px]">{i.host}</span>
        )}
      </div>
      <span className={NODE_LOD_GLYPH}>
        <Lv status={a.status} pulse={flags.sel} />
      </span>
      <div
        className={cn(
          NODE_TITLE,
          a.status === 'failed' ? 'text-danger' : flags.hist ? 'text-fg-muted' : 'text-fg',
        )}
      >
        {a.title}
      </div>
      <div className={cn(NODE_BOT, 'text-fg-subtle')}>
        {i.round0 ? (
          <>
            <span
              data-wf-round0-stage=""
              className={cn(
                NODE_BADGE,
                i.round0.live &&
                  'bg-accent-soft text-accent shadow-[inset_0_0_0_1px_var(--accent-line)]',
              )}
            >
              {i.round0.stageShort}
            </span>
            {i.round0.totalHosts > 0 && (
              <span>
                {i.round0.mappedHosts}/{i.round0.totalHosts} hosts
              </span>
            )}
            <span>{fmtN(i.round0.reqs)} req</span>
          </>
        ) : (
          <>
            <span
              className={cn('min-w-0 truncate', turns.over && 'font-medium text-warn')}
              title={turns.text}
              data-wf-turns=""
              data-over={turns.over ? '' : undefined}
            >
              {turns.text}
            </span>
            <span>{fmtN(a.requestsUsed)} req</span>
          </>
        )}
        {i.activity && <LastActivity at={i.activity.at} since={i.activity.since} />}
        <span className="flex-1" />
        {!i.round0 && i.facts > 0 && <span className={NODE_BADGE}>{plural(i.facts, 'fact')}</span>}
        {badge}
      </div>
      {lodBadge}
      <DevNodeOverlay n={n} overlay={devOverlay} />
    </div>
  )
})

export const Edge = memo(function Edge({ d, e, hot }: { d: string; e: WfEdge; hot: boolean }) {
  return (
    <path
      className={cn(
        'fill-none transition-[opacity,stroke,stroke-width] duration-[var(--d2)] ease-kovo data-[rp=hidden]:hidden',
        e.kind === 'causal' && '[stroke-dasharray:4_3]',
        hot
          ? cn(
              'opacity-100 stroke-accent',
              e.kind === 'causal' ? '[stroke-width:1.6]' : '[stroke-width:1.8]',
            )
          : cn(
              '[stroke-width:1.3] group-data-[focus]/wf:opacity-[.12]',
              e.kind === 'report' ? 'stroke-[var(--edge-2)]' : 'stroke-[var(--edge)]',
            ),
      )}
      data-e={e.key}
      d={d}
      pathLength={e.kind !== 'causal' ? 1 : undefined}
      markerEnd={hot ? 'url(#rw-wf-ahh)' : 'url(#rw-wf-ah)'}
    />
  )
})
