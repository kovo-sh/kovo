import { Link, useNavigate } from '@tanstack/react-router'
import { useMemo, useState } from 'react'
import type { ApprovalPolicy, CapabilityTier } from '../../domain.ts'
import { cn } from '../../lib/cn.ts'
import { assertNever, isRunInProgress } from '../../shared/run-status.ts'
import type { RunActivity } from '../../shared/run-status.ts'
import { fmtDur } from '../run/format.ts'
import { StatusGlyph } from '../run/glyphs.tsx'
import { Icon } from '../run/icons.tsx'
import { runStatusLabel } from '../run/meta.ts'
import { formatCount, formatUsd, lifecycleBreakdown, phaseNames, runLifecycleMeta, runLifecycleOf, runModeMeta, runModeOf } from '../run-state.ts'
import { formatFullDateTime, formatRelativeTime, useNow } from '../shell/AppShell.tsx'
import { Badge } from '../ui/badge.tsx'
import { Button, buttonVariants } from '../ui/button.tsx'
import { EmptyState } from '../ui/empty-state.tsx'
import { Input } from '../ui/input.tsx'
import { SOURCE_REQUIRED_TITLE } from './project-source-status.ts'
import { RunLifecycleBadge, useProjectRunActions } from './RunRowActions.tsx'
import type { ProjectLoaderData } from './types.ts'
import { confirmedLeadsLabel, runLeadsCount } from '../../report-summary.ts'

export type RunStatusFilter = 'all' | 'running' | 'completed' | 'stopped' | 'failed'

export const RUN_STATUS_FILTERS: readonly { id: RunStatusFilter; label: string }[] = [
  { id: 'all', label: 'All' },
  { id: 'running', label: 'Running' },
  { id: 'completed', label: 'Completed' },
  { id: 'stopped', label: 'Stopped' },
  { id: 'failed', label: 'Failed' },
]

export type ProjectRunSummary = ProjectLoaderData['runs'][number]

export function matchesRunStatusFilter(
  run: Pick<ProjectRunSummary, 'status' | 'isActive'> & { activity?: RunActivity },
  filter: RunStatusFilter,
): boolean {
  const lifecycle = run.activity?.lifecycle ?? run.status
  switch (filter) {
    case 'all':
      return true
    case 'running':
      return Boolean(run.isActive) || isRunInProgress(run.activity ?? lifecycle)
    case 'completed':
      return lifecycle === 'complete'
    case 'stopped':
      return lifecycle === 'stopped'
    case 'failed':
      return lifecycle === 'failed'
    default:
      return assertNever(filter, 'Unhandled RunStatusFilter')
  }
}

/** Mode badge tone + long label for a run, read from the canonical `runModeMeta` table. */
export function scanModeBadgeInfo(
  run: { capabilityTier: CapabilityTier; approvalPolicy: ApprovalPolicy },
): { label: string; variant: 'neutral' | 'accent' | 'warn' } {
  const meta = runModeMeta[runModeOf(run)]
  return { label: meta.scanLabel, variant: meta.tone }
}

export function filterProjectRuns<
  T extends Pick<ProjectRunSummary, 'id' | 'goal' | 'status' | 'phase' | 'capabilityTier' | 'approvalPolicy' | 'isActive'>,
>(
  runs: readonly T[],
  options: { statusFilter: RunStatusFilter; query: string; labels?: Record<string, string | null> },
): T[] {
  const q = options.query.trim().toLowerCase()
  return runs.filter(run => {
    if (!matchesRunStatusFilter(run, options.statusFilter)) return false
    if (!q) return true
    const runLabel = (options.labels?.[run.id] ?? '').toLowerCase()
    const modeLabel = scanModeBadgeInfo(run).label.toLowerCase()
    const statusLabel = runStatusLabel(run.status).toLowerCase()
    const phaseLabel = (phaseNames[run.phase] ?? run.phase).toLowerCase()
    return (
      runLabel.includes(q)
      || run.goal.toLowerCase().includes(q)
      || run.id.toLowerCase().includes(q)
      || modeLabel.includes(q)
      || statusLabel.includes(q)
      || phaseLabel.includes(q)
    )
  })
}

interface Props {
  data: ProjectLoaderData
  onNewRun?: () => void
}

export function ProjectRunsTab({ data, onNewRun }: Props) {
  const { project, runs } = data
  const navigate = useNavigate()
  const now = useNow()
  const runActions = useProjectRunActions(data)
  const sourceMissing = runActions.source.kind === 'missing'

  const [statusFilter, setStatusFilter] = useState<RunStatusFilter>('all')
  const [query, setQuery] = useState('')

  const statusCounts = useMemo(() => {
    const counts: Record<RunStatusFilter, number> = {
      all: runs.length,
      running: 0,
      completed: 0,
      stopped: 0,
      failed: 0,
    }
    for (const run of runs) {
      if (matchesRunStatusFilter(run, 'running')) counts.running += 1
      if (matchesRunStatusFilter(run, 'completed')) counts.completed += 1
      if (matchesRunStatusFilter(run, 'stopped')) counts.stopped += 1
      if (matchesRunStatusFilter(run, 'failed')) counts.failed += 1
    }
    return counts
  }, [runs])

  const breakdown = useMemo(() => lifecycleBreakdown(runs), [runs])
  const liveBreakdown = useMemo(() => lifecycleBreakdown(runs.filter(run => matchesRunStatusFilter(run, 'running')), { liveOnly: true }), [runs])
  const filteredRuns = useMemo(
    () => filterProjectRuns(runs, { statusFilter, query, labels: runActions.runLabels }),
    [runs, statusFilter, query, runActions.runLabels],
  )

  function handleNewRun() {
    if (onNewRun) {
      onNewRun()
      return
    }
    void navigate({
      to: '/projects/$projectId',
      params: { projectId: project.id },
      search: { tab: 'runs', newRun: '1' },
    })
  }

  const hasFilters = statusFilter !== 'all' || query.trim().length > 0

  return (
    <section aria-label="Project runs">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-baseline gap-2">
          <h2 className="m-0 text-[14px] font-semibold text-fg">Runs</h2>
          <span className="text-[12px] tabular-nums text-fg-subtle">
            {hasFilters ? `${filteredRuns.length} of ${runs.length}` : runs.length}
          </span>
          {breakdown.text && (
            <span className="min-w-0 truncate text-[12px] tabular-nums text-fg-subtle" data-slot="runs-lifecycle-breakdown" title={breakdown.text}>
              · {breakdown.text}
            </span>
          )}
        </div>
        <div className="flex items-center gap-3">
          {/* The page header owns the single filled "New run"; the empty state below offers its own. */}
          {runActions.actionError && <span className="text-[12px] text-danger" role="alert">{runActions.actionError}</span>}
        </div>
      </div>

      {runs.length > 0 && (
        <div className="mt-3 flex flex-wrap items-center justify-between gap-2.5">
          <div className="flex flex-wrap items-center gap-1" role="group" aria-label="Filter runs by status">
            {RUN_STATUS_FILTERS.map(filter => {
              const active = statusFilter === filter.id
              const count = statusCounts[filter.id]
              return (
                <button
                  key={filter.id}
                  type="button"
                  aria-pressed={active}
                  title={filter.id === 'running' && liveBreakdown.text ? liveBreakdown.text : undefined}
                  onClick={() => setStatusFilter(filter.id)}
                  className={cn(
                    'inline-flex h-[26px] cursor-pointer items-center gap-1.5 rounded-full border px-2.5 text-[12px] font-medium shadow-none transition-colors',
                    active
                      ? 'border-accent-line bg-accent-soft text-accent'
                      : 'border-line bg-transparent text-fg-muted hover:bg-hover hover:text-fg',
                  )}
                >
                  <span>{filter.label}</span>
                  <span className={cn('text-[11px] tabular-nums', active ? 'text-accent/80' : 'text-fg-subtle')}>
                    {count}
                  </span>
                </button>
              )
            })}
          </div>

          <div className="relative min-w-[200px] flex-1 sm:max-w-[280px]">
            <Icon
              name="search"
              size={13}
              className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-fg-subtle"
            />
            <Input
              type="search"
              value={query}
              onChange={e => setQuery(e.target.value)}
              placeholder="Search runs…"
              aria-label="Search runs"
              className="h-[28px] w-full pl-7 pr-2.5 text-[12.5px]"
            />
          </div>
        </div>
      )}

      {runs.length === 0 ? (
        <div className="mt-4 rounded-card border border-line bg-sunk">
          <EmptyState
            icon={<Icon name="play" size={20} />}
            title="No runs yet"
            description={sourceMissing
              ? `${SOURCE_REQUIRED_TITLE}.`
              : [
                `Start a ${runModeMeta.passive.scanLabel} to map your surface (add test accounts to check access controls),`,
                `or a ${runModeMeta.supervised.scanLabel} for active checks across ${project.name}.`,
              ].join(' ')}
            action={sourceMissing ? (
              <Link
                to="/projects/$projectId"
                params={{ projectId: project.id }}
                search={{ tab: 'sources' }}
                className={cn(buttonVariants({ variant: 'default' }), 'no-underline')}
              >
                Link source code
              </Link>
            ) : (
              <Button type="button" variant="default" onClick={handleNewRun}>
                <Icon name="plus" size={13} />
                New run
              </Button>
            )}
            className="max-w-[440px] py-9 [overflow-wrap:anywhere]"
          />
        </div>
      ) : filteredRuns.length === 0 ? (
        <div className="mt-4 rounded-card border border-line bg-sunk">
          <EmptyState
            icon={<Icon name="search" size={18} />}
            title="No matching runs"
            description="Try a different status filter or clear your search query."
            action={
              <Button
                type="button"
                variant="outline"
                onClick={() => {
                  setStatusFilter('all')
                  setQuery('')
                }}
              >
                Clear filters
              </Button>
            }
            className="max-w-[400px] py-8"
          />
        </div>
      ) : (
        <div className="mt-3 border-t border-line">
          {filteredRuns.map(run => {
            const modeBadge = scanModeBadgeInfo(run)
            const active = run.activity.hasLiveWork
            const durationLabel = active ? fmtDur(Math.max(0, now - run.createdAt)) : null
            const runTitle = runActions.displayRunLabel(run)

            return (
              <div
                key={run.id}
                className="group flex items-center gap-1 border-b border-line transition-colors hover:bg-hover"
                data-slot="project-run-row"
              >
                {/* Below 480px the status + time drop under the title, indented to the text column. */}
                <Link
                  to="/runs/$runId"
                  params={{ runId: run.id }}
                  className="flex min-h-[48px] min-w-0 flex-1 items-center gap-3 px-2 py-2 text-inherit no-underline max-[480px]:flex-wrap max-[480px]:gap-y-1"
                >
                  <span className="inline-flex size-3.5 flex-none items-center justify-center">
                    <StatusGlyph status={runLifecycleMeta[runLifecycleOf(run.status)].glyph} />
                  </span>
                  <span className="flex min-w-0 flex-1 flex-col gap-0.5">
                    <span className="flex min-w-0 flex-wrap items-center gap-2">
                      <span className="truncate font-medium text-fg" title={runTitle !== run.goal ? run.goal : undefined}>
                        {runTitle}
                      </span>
                      <Badge variant={modeBadge.variant} title={modeBadge.label}>{runModeMeta[runModeOf(run)].label}</Badge>
                    </span>
                    <span className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-[12px] tabular-nums text-fg-subtle">
                      <span>{phaseNames[run.phase]}</span>
                      <span aria-hidden="true">·</span>
                      <span>
                        {confirmedLeadsLabel(run.confirmedCount, runLeadsCount(run))}
                      </span>
                      <span aria-hidden="true">·</span>
                      <span>{formatCount(run.turnsUsed)} turns</span>
                      <span aria-hidden="true">·</span>
                      <span>{formatCount(run.spentRequests)} reqs</span>
                      <span aria-hidden="true">·</span>
                      <span>{formatUsd(run.spentUsd)}</span>
                      {durationLabel && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span suppressHydrationWarning>{durationLabel} elapsed</span>
                        </>
                      )}
                    </span>
                  </span>
                  <span className="flex flex-none items-center gap-2.5 max-[480px]:min-w-0 max-[480px]:max-w-full max-[480px]:basis-full max-[480px]:flex-wrap max-[480px]:gap-y-1 max-[480px]:pl-[26px]">
                    <RunLifecycleBadge status={run.status} dot={false} />
                    <time
                      className="text-[12px] tabular-nums text-fg-subtle"
                      dateTime={new Date(run.createdAt).toISOString()}
                      title={formatFullDateTime(run.createdAt)}
                      suppressHydrationWarning
                    >
                      {formatRelativeTime(run.createdAt, { compact: false, now })}
                    </time>
                  </span>
                </Link>
                {run.status === 'complete' && (
                  <Button
                    type="button"
                    variant="ghost"
                    className="h-7 flex-none px-2 text-[12px] text-fg-muted hover:text-fg max-[480px]:w-7 max-[480px]:px-0"
                    disabled={runActions.rerunDisabled}
                    aria-label={`Re-run: ${runTitle}`}
                    title={runActions.rerunHint}
                    onClick={() => runActions.handleRerun(run)}
                  >
                    <Icon name="replay" size={12} />
                    <span className="max-[480px]:sr-only">{runActions.rerunningRunId === run.id ? 'Starting…' : 'Re-run'}</span>
                  </Button>
                )}
                <Button
                  type="button"
                  variant="ghost"
                  size="icon"
                  className="mr-1 flex-none text-fg-subtle opacity-55 transition-opacity group-hover:opacity-100 group-focus-within:opacity-100 focus-visible:opacity-100 data-[slot=button]:hover:bg-danger-soft data-[slot=button]:hover:text-danger"
                  title="Delete run"
                  aria-label={`Delete run: ${runTitle}`}
                  onClick={() => runActions.requestDelete(run)}
                >
                  <Icon name="trash" size={14} />
                </Button>
              </div>
            )
          })}
        </div>
      )}

      {runActions.overlays}
    </section>
  )
}
