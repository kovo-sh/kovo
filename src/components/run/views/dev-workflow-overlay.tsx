// `AnnotationOverlayV1` on the workflow graph (`kovo inspect serve --overlay` only): which expected vulnerabilities (or,
// for an overlay that names none, expected targets) each worker reached and how the operator labelled the findings it contributed to, attributed by the server over the whole run DB
// (`workers` of `inspectApi.overlayCoverage`). `useWorkflowOverlay` stays `off` unless inspect dev mode is on AND an
// overlay is loaded; every component here then renders `null`, so normal `kovo serve` keeps the graph unchanged.
import type { ReactNode } from 'react'
import {
  inspectApi,
  readRunSummaryCached,
  useInspectOverlay,
  useInspectQuery,
  type InspectExpectedTarget,
  type InspectTargetCoverage,
  type InspectVulnerabilityCoverage,
  type InspectWorkerOverlay,
  type InspectWorkerVulnerability,
} from '../dev-mode.tsx'
import { fmtN, plural } from '../format.ts'
import { useNav } from '../nav.tsx'
import { cn } from '../tw.ts'
import { originOf, primaryWorkerOf } from '../../../shared/inspect-view.ts'
import { VULN_STAGES, VulnStagePill } from './dev-overlay-targets.tsx'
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
      /** Non-empty: the graph shows these instead of `targets`. */
      vulnerabilities: InspectVulnerabilityCoverage[]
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
  const { targets, vulnerabilities, workers } = q.result
  return { kind: 'on', label: overlay.annotation.label, targets, vulnerabilities, workers }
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

const stageRank = (v: InspectWorkerVulnerability) => VULN_STAGES.findIndex(s => s.stage === v.stage)

/** One worker's coverage, or a stack's: its members' targets and vulnerabilities merged, finding counts summed. */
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
  const vulns = new Map<number, InspectWorkerVulnerability>()
  for (const v of found.flatMap(w => w.vulnerabilities)) {
    const seen = vulns.get(v.vulnerabilityIndex)
    const best = seen && stageRank(seen) < stageRank(v) ? seen : v
    vulns.set(v.vulnerabilityIndex, { ...best, hits: v.hits + (seen?.hits ?? 0) })
  }
  const sum = (key: keyof InspectWorkerOverlay['findings']) =>
    found.reduce((total, w) => total + w.findings[key], 0)
  return {
    reachedTargets: [...reached.values()].sort((a, b) => a.targetIndex - b.targetIndex),
    vulnerabilities: [...vulns.values()].sort(
      (a, b) => a.vulnerabilityIndex - b.vulnerabilityIndex,
    ),
    findings: {
      truePositive: sum('truePositive'),
      falsePositive: sum('falsePositive'),
      needsReview: sum('needsReview'),
      unlabeled: sum('unlabeled'),
    },
  }
}

/** What a card's badge counts, and one tooltip line per counted (or, for a vulnerability, only read) item. */
function nodeReach(c: InspectWorkerOverlay, overlay: Extract<WorkflowOverlay, { kind: 'on' }>) {
  const total = overlay.vulnerabilities.length
  if (total === 0)
    return {
      testId: 'dev-node-targets',
      unit: 'targets',
      reached: c.reachedTargets.length,
      total: overlay.targets.length,
      lines: [
        `Reached ${c.reachedTargets.length} of ${plural(overlay.targets.length, 'expected target')}`,
        ...c.reachedTargets.map(t =>
          [targetLabel(t.target), plural(t.hits, 'exchange'), t.target.note]
            .filter(Boolean)
            .join(' · '),
        ),
      ],
    }
  const reached = c.vulnerabilities.filter(v => v.stage !== 'source_read').length
  return {
    testId: 'dev-node-vulns',
    unit: 'vulns',
    reached,
    total,
    lines: [
      `Reached ${reached} of ${plural(total, 'expected vulnerability', 'expected vulnerabilities')}`,
      ...c.vulnerabilities.map(v =>
        [
          v.id,
          overlay.vulnerabilities[v.vulnerabilityIndex]!.vulnerability.title,
          VULN_STAGES[stageRank(v)]!.label,
          v.hits > 0 && plural(v.hits, 'exchange'),
        ]
          .filter(Boolean)
          .join(' · '),
      ),
    ],
  }
}

/** Badge strip on the bottom edge of a worker (or stack) card: what it reached, then findings by overlay label. */
export function DevNodeOverlay({ n, overlay }: { n: WfNode; overlay: WorkflowOverlay }) {
  if (overlay.kind !== 'on') return null
  const c = nodeCoverage(n, overlay.workers)
  if (c === null) return null
  const reach = nodeReach(c, overlay)
  const pills = FINDING_PILLS.filter(p => c.findings[p.key] > 0)
  const perWorker = n.kind === 'stack' ? ' (counted once per worker)' : ''
  const title = [
    ...reach.lines,
    ...pills.map(p => `${plural(c.findings[p.key], 'finding')} ${p.name}${perWorker}`),
  ].join('\n')
  return (
    <span
      data-testid="dev-node-overlay"
      data-reached={reach.reached}
      title={title}
      className="absolute -bottom-[12px] left-2 z-[1] flex h-[17px] items-center gap-0.5 rounded-[10px] bg-raise px-0.5 shadow-[0_0_0_1px_var(--line-2)]"
    >
      <span
        data-testid={reach.testId}
        className={cn(PILL, reach.reached > 0 ? 'bg-accent-soft text-accent' : 'text-fg-subtle')}
      >
        {reach.reached}/{reach.total} {reach.unit}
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

/** Stage tally and one chip per expected vulnerability; a chip no worker owns opens the Autopsy (`autopsy`). */
function VulnChips({
  overlay,
  onFocus,
  autopsy,
}: {
  overlay: Extract<WorkflowOverlay, { kind: 'on' }>
  onFocus: (workerIds: readonly string[]) => void
  autopsy: (() => void) | null
}) {
  const ownersOf = (index: number) =>
    Object.entries(overlay.workers)
      .flatMap(([id, w]) =>
        w.vulnerabilities.filter(v => v.vulnerabilityIndex === index).map(v => ({ id, v })),
      )
      .sort((a, b) => stageRank(a.v) - stageRank(b.v) || b.v.hits - a.v.hits)
      .map(w => w.id)
  const tally = VULN_STAGES.map(s => ({
    ...s,
    n: overlay.vulnerabilities.filter(v => v.stage === s.stage).length,
  }))
  return (
    <>
      <span
        data-testid="dev-graph-vuln-tally"
        className="flex-none text-fg-muted"
        title={overlay.label ?? undefined}
      >
        {tally.map(s => `${fmtN(s.n)} ${s.label.toLowerCase()}`).join(' · ')}
      </span>
      {overlay.vulnerabilities.map((c, i) => {
        const { id, title, severity, note } = c.vulnerability
        const ids = ownersOf(i)
        const open = ids.length > 0 ? () => onFocus(ids) : autopsy
        const action =
          ids.length > 0
            ? `${plural(ids.length, 'worker')} worked on it. Click to show.`
            : autopsy && 'No worker reached it. Click to open the Autopsy.'
        return (
          <button
            key={id}
            type="button"
            data-testid="dev-graph-vuln"
            data-vuln-id={id}
            data-stage={c.stage}
            className={cn(
              CHIP,
              'max-w-[340px] bg-sunk text-fg shadow-none enabled:cursor-pointer enabled:hover:bg-hover',
            )}
            disabled={open === null}
            title={[
              `${id} · ${title}`,
              severity,
              ...c.routes.map(r => targetLabel(r.target)),
              note,
              action,
            ]
              .filter(Boolean)
              .join('\n')}
            onClick={() => open?.()}
          >
            <span className="min-w-0 truncate">
              <span className="font-mono">{id}</span> · {title}
            </span>
            <VulnStagePill stage={c.stage} />
            {c.hits > 0 && <span className="flex-none tabular-nums">{fmtN(c.hits)}×</span>}
          </button>
        )
      })}
    </>
  )
}

/**
 * Strip above the canvas: one chip per expected vulnerability, or (when the overlay names none) reached / missed totals
 * and one chip per expected target. A reached chip selects the worker that got furthest with the most hits (again: the
 * next worker that reached it); a worker the graph does not show opens its session.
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
  const { sel, runId } = useNav()
  const openSession = useOpenSession()
  const hasVulns = overlay.kind === 'on' && overlay.vulnerabilities.length > 0
  const summary = useInspectQuery(hasVulns ? `summary:${runId}` : null, () =>
    readRunSummaryCached(runId),
  )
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
  if (hasVulns) {
    const run =
      summary.kind === 'ok' && summary.result.kind === 'found' ? summary.result.value : null
    const primary = run && primaryWorkerOf(run.workers)
    return bar(
      <VulnChips
        overlay={overlay}
        onFocus={focus}
        autopsy={primary && (() => openSession(primary.workerId))}
      />,
    )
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
