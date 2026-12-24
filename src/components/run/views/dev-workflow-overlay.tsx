// `AnnotationOverlayV1` on the workflow graph (`kovo inspect serve --overlay` only): which expected targets each worker
// reached and how the operator labelled the findings it contributed to, attributed by the server over the whole run DB
// (`workers` of `inspectApi.overlayCoverage`). `useWorkflowOverlay` stays `off` unless inspect dev mode is on AND an
// overlay is loaded; every component here then renders `null`, so normal `kovo serve` keeps the graph unchanged.
import type { ReactNode } from 'react'
import {
  inspectApi,
  useInspectOverlay,
  useInspectQuery,
  type InspectExpectedTarget,
  type InspectTargetCoverage,
  type InspectWorkerOverlay,
} from '../dev-mode.tsx'
import { fmtN, plural } from '../format.ts'
import { useNav } from '../nav.tsx'
import { cn } from '../tw.ts'
import { originOf } from '../../../shared/inspect-view.ts'
import { useOpenSession } from './dev-overlay.tsx'
import { requestCamera } from './workflow-layout.ts'
import type { WfLayout, WfNode } from './workflow-layout.ts'

export type WorkflowOverlay =
  | { kind: 'off' }
  | { kind: 'error'; detail: string }
  | {
      kind: 'on'
      label: string | null
      targets: InspectTargetCoverage[]
      workers: Record<string, InspectWorkerOverlay>
    }

const OFF: WorkflowOverlay = { kind: 'off' }

/** The graph's one overlay read, shared by the bar and every node card. */
export function useWorkflowOverlay(runId: string): WorkflowOverlay {
  const overlay = useInspectOverlay(runId)
  const loaded = overlay.kind === 'annotation'
  const q = useInspectQuery(loaded ? `graph-overlay:${runId}` : null, () =>
    inspectApi.overlayCoverage(runId),
  )
  if (!loaded || q.kind === 'idle' || q.kind === 'loading') return OFF
  if (q.kind === 'error') return { kind: 'error', detail: q.detail }
  if (q.kind === 'missing') return { kind: 'error', detail: 'Run not found in the run DB.' }
  if (q.result.kind === 'none') return OFF
  const { targets, workers } = q.result
  return { kind: 'on', label: overlay.annotation.label, targets, workers }
}

const targetLabel = (t: InspectExpectedTarget) =>
  `${t.method} ${t.origin === null ? '' : originOf(t.origin)}${t.pathAndQuery}`

const PILL =
  'inline-flex h-[13px] flex-none items-center rounded-[8px] px-[5px] text-[10.5px] font-semibold leading-none tabular-nums'

/** Finding labels in display order; a false positive is the only red pill. */
const FINDING_PILLS = [
  { key: 'truePositive', short: 'TP', name: 'true positive', cls: 'bg-accent text-panel' },
  { key: 'falsePositive', short: 'FP', name: 'false positive', cls: 'bg-danger text-panel' },
  { key: 'needsReview', short: 'Review', name: 'to review', cls: 'bg-warn-soft text-warn' },
  { key: 'unlabeled', short: 'No label', name: 'without a label', cls: 'bg-sunk text-fg-muted' },
] as const

/** One worker's coverage, or a stack's: its members' reached targets merged, their finding counts summed. */
function nodeCoverage(
  n: WfNode,
  workers: Record<string, InspectWorkerOverlay>,
): InspectWorkerOverlay | null {
  const ids =
    n.kind === 'worker' ? [n.id] : n.kind === 'stack' ? (n.members ?? []).map(a => a.id) : []
  const found = ids.flatMap(id => workers[id] ?? [])
  if (found.length === 0) return null
  const reached = new Map<number, InspectWorkerOverlay['reachedTargets'][number]>()
  for (const t of found.flatMap(w => w.reachedTargets)) {
    const seen = reached.get(t.targetIndex)
    reached.set(t.targetIndex, seen ? { ...seen, hits: seen.hits + t.hits } : t)
  }
  const sum = (key: keyof InspectWorkerOverlay['findings']) =>
    found.reduce((total, w) => total + w.findings[key], 0)
  return {
    reachedTargets: [...reached.values()].sort((a, b) => a.targetIndex - b.targetIndex),
    findings: {
      truePositive: sum('truePositive'),
      falsePositive: sum('falsePositive'),
      needsReview: sum('needsReview'),
      unlabeled: sum('unlabeled'),
    },
  }
}

/** Badge strip on the bottom edge of a worker (or stack) card: reached targets, then findings by overlay label. */
export function DevNodeOverlay({ n, overlay }: { n: WfNode; overlay: WorkflowOverlay }) {
  if (overlay.kind !== 'on') return null
  const c = nodeCoverage(n, overlay.workers)
  if (c === null) return null
  const reached = c.reachedTargets
  const pills = FINDING_PILLS.filter(p => c.findings[p.key] > 0)
  const perWorker = n.kind === 'stack' ? ' (counted once per worker)' : ''
  const title = [
    `Reached ${reached.length} of ${plural(overlay.targets.length, 'expected target')}`,
    ...reached.map(t =>
      [targetLabel(t.target), plural(t.hits, 'exchange'), t.target.note]
        .filter(Boolean)
        .join(' · '),
    ),
    ...pills.map(p => `${plural(c.findings[p.key], 'finding')} ${p.name}${perWorker}`),
  ].join('\n')
  return (
    <span
      data-testid="dev-node-overlay"
      data-reached={reached.length}
      title={title}
      className="absolute -bottom-[12px] left-2 z-[1] flex h-[17px] items-center gap-0.5 rounded-[10px] bg-raise px-0.5 shadow-[0_0_0_1px_var(--line-2)]"
    >
      <span
        data-testid="dev-node-targets"
        className={cn(PILL, reached.length > 0 ? 'bg-accent-soft text-accent' : 'text-fg-subtle')}
      >
        {reached.length}/{overlay.targets.length} targets
      </span>
      {pills.map(p => (
        <span key={p.key} data-finding-label={p.key} className={cn(PILL, p.cls)}>
          {p.short} {fmtN(c.findings[p.key])}
        </span>
      ))}
    </span>
  )
}

const CHIP =
  'inline-flex h-[22px] min-w-0 max-w-[280px] flex-none items-center gap-1.5 rounded-[6px] border-0 px-2 font-sans text-[11.5px] font-normal'

/**
 * Strip above the canvas: reached / missed totals and one chip per expected target. A reached chip selects the worker
 * with the most hits (again: the next worker that reached it); a worker the graph does not show opens its session.
 */
export function DevGraphOverlayBar({
  overlay,
  L,
  onSelect,
}: {
  overlay: WorkflowOverlay
  L: WfLayout
  onSelect: (id: string) => void
}) {
  const { sel } = useNav()
  const openSession = useOpenSession()
  if (overlay.kind === 'off') return null
  const bar = (children: ReactNode) => (
    <div
      data-testid="dev-graph-overlay-bar"
      className="flex max-h-[84px] flex-none flex-wrap items-center gap-1.5 overflow-y-auto border-b border-line bg-panel py-1.5 pl-3 pr-[calc(var(--pane-inset,0px)+12px)] text-[12px]"
    >
      {children}
    </div>
  )
  if (overlay.kind === 'error') return bar(<span className="text-danger">{overlay.detail}</span>)
  const reachedBy = (index: number) =>
    Object.entries(overlay.workers)
      .flatMap(([id, w]) =>
        w.reachedTargets.filter(t => t.targetIndex === index).map(t => ({ id, hits: t.hits })),
      )
      .sort((a, b) => b.hits - a.hits)
      .map(w => w.id)
  const focus = (ids: readonly string[]) => {
    const current = sel?.kind === 'worker' ? sel.id : null
    const next = ids[(current === null ? 0 : ids.indexOf(current) + 1) % ids.length]!
    const node = L.byId.has(next) ? next : L.stacks.of.get(next)
    if (node === undefined) return openSession(next)
    if (next === current) return requestCamera({ type: 'center', id: node })
    onSelect(next)
  }
  const reached = overlay.targets.filter(t => t.hits > 0).length
  return bar(
    <>
      <span className="flex-none text-fg-muted" title={overlay.label ?? undefined}>
        <b className="font-medium text-accent">{reached} reached</b> ·{' '}
        <b className="font-medium text-warn">{overlay.targets.length - reached} missed</b>
      </span>
      {overlay.targets.map((t, i) => {
        const ids = reachedBy(i)
        const label = targetLabel(t.target)
        const name = (
          <span className="min-w-0 truncate font-mono">
            {t.target.method} {t.target.pathAndQuery}
          </span>
        )
        const facts = [label, t.target.note]
        return ids.length > 0 ? (
          <button
            key={i}
            type="button"
            data-testid="dev-graph-target"
            data-state="reached"
            className={cn(CHIP, 'cursor-pointer bg-accent-soft text-accent hover:bg-hover')}
            title={[...facts, `Reached by ${plural(ids.length, 'worker')}. Click to show.`]
              .filter(Boolean)
              .join('\n')}
            onClick={() => focus(ids)}
          >
            {name}
            <span className="flex-none tabular-nums">{fmtN(t.hits)}×</span>
          </button>
        ) : (
          <span
            key={i}
            data-testid="dev-graph-target"
            data-state="missed"
            className={cn(CHIP, 'bg-warn-soft text-warn')}
            title={[...facts, 'No worker reached this target.'].filter(Boolean).join('\n')}
          >
            {name}
            <span className="flex-none">Missed</span>
          </span>
        )
      })}
    </>,
  )
}
