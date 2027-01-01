// Start sheet for a waiting run (rendered by Overview): what the scan will test, and the one button that starts it.
import { Link, useLocation } from '@tanstack/react-router'
import { useMemo, useState } from 'react'
import { canApproveDiscovery, canReviewScope } from '../../../domain.ts'
import { capabilityTierMeta, runModeMeta, runModeOf } from '../../run-state.ts'
import {
  CONFIGURE_MODEL_LABEL, MODEL_REQUIRED_TITLE, ModelRequiredCallout, useQuickAddModel,
} from '../../settings/ModelRequiredGate.tsx'
import { useRun } from '../data.tsx'
import type { Command } from '../data.tsx'
import { Kbd } from '../display.tsx'
import { fmtUsd, host, plural, words } from '../format.ts'
import { StatusGlyph } from '../glyphs.tsx'
import { PhaseTrack } from '../header.tsx'
import { Icon } from '../icons.tsx'
import { useShortcuts } from '../keyboard.tsx'
import { PHASE_LABEL, runStatusLabel } from '../meta.ts'
import { awaitingApprovalTitle } from '../model.ts'
import type { Run } from '../model.ts'
import { useToast } from '../toast.tsx'
import { cn, runBtn, RW } from '../tw.ts'
import { LabPanel } from './lab.tsx'
import { consentStickySummary, defaultScopeAssetIds, isCustomRunGoal, shouldShowZeroPersonaWarning } from './start-model.ts'

declare module '@tanstack/react-router' {
  interface HistoryState {
    /** Why the run that was just created still waits for discovery consent. */
    reviewError?: string | null
  }
}

/** Why "Approve & start" is unavailable, or null when the only blocker is an in-flight start. */
export function approveBlockReason(input: {
  reviewable: boolean
  discovery: boolean
  count: number
  phase: string
  status: string
  /** Omitted means "model configured" (pure host/phase reasons only). */
  hasModel?: boolean
}): string | null {
  if (input.hasModel === false) return `${MODEL_REQUIRED_TITLE}.`
  if (!input.discovery && input.count === 0) return 'This project has no host to scan. Add one to the project, then start a new run.'
  if (!input.reviewable) {
    const phase = PHASE_LABEL[input.phase] ?? input.phase
    return [
      'The scan can’t be started from this view',
      phase && `during ${phase.toLowerCase()}`,
      `(run ${runStatusLabel(input.status).toLowerCase()}).`,
    ].filter(Boolean).join(' ')
  }
  return null
}

/** Starts the run with what it was created with: its mode, limits and test accounts. */
function startCommand(r: Run, assetIds: string[]): Command {
  return {
    action: 'scope',
    assetIds,
    expectedScopeRevision: r.scopeRevision,
    consent: true,
    saveProject: false,
    capabilityTier: r.capabilityTier,
    approvalPolicy: r.approvalPolicy ?? 'auto_review',
    approvedPersonaIds: r.capabilityTier >= 2 ? [...r.approvedPersonaIds] : [],
  }
}

/** Overview for a waiting run: "Nothing has been sent yet." */
export function ConsentView() {
  const { detail, send, refresh } = useRun()
  const hasModel = detail.hasModel
  const reviewError = useLocation({ select: location => location.state.reviewError })
  const quickAddModel = useQuickAddModel(() => refresh())
  const toast = useToast()
  const r = detail.run
  const discovery = r.phase === 'consent'
  const [approving, setApproving] = useState(false)
  const assetIds = useMemo(() => defaultScopeAssetIds(r, detail.recommendedScopeAssetIds), [r, detail.recommendedScopeAssetIds])
  const hosts = useMemo(() => {
    if (discovery) return detail.project.seeds
    const origins = new Map(r.candidates.map(c => [c.id, c.origin]))
    return assetIds.map(id => origins.get(id)).filter(origin => origin !== undefined)
  }, [discovery, detail.project.seeds, r.candidates, assetIds])

  const goalWords = (r.goal || '').split(/\s+/).filter(Boolean).length
  const count = hosts.length
  // Discovery consent and scope review are separate server guards (`discover` vs `scope`).
  const reviewable = discovery ? canApproveDiscovery(r.phase, r.status) : canReviewScope(r.phase, r.status)
  const canApprove = hasModel && !approving && reviewable && (discovery || count > 0)
  // A disabled "Approve & start" always says why, in the sticky bar and on the button (A-140).
  const footerNote = approveBlockReason({ reviewable, discovery, count, phase: r.phase, status: r.status, hasModel })

  const approve = async () => {
    if (!canApprove) return
    setApproving(true)
    try {
      await send(discovery ? { action: 'discover', consent: true } : startCommand(r, assetIds))
      toast.show(
        discovery
          ? `Discovery approved for ${plural(count, 'host')}`
          : `Scan started on ${plural(count, 'host')} (${capabilityTierMeta[r.capabilityTier].short})`,
        { icon: 'check' },
      )
    } catch (failure) {
      toast.show(failure instanceof Error ? failure.message : 'Could not start the scan.', { icon: 'alert', tone: 'error' })
    } finally {
      setApproving(false)
    }
  }
  useShortcuts([{ key: 'a', run: () => { if (!canApprove) return false; void approve() } }])

  const customGoal = isCustomRunGoal(r.goal) ? r.goal.trim() : null
  const stickySummary = consentStickySummary({
    discovery, hostCount: count, capabilityTier: r.capabilityTier, approvalPolicy: r.approvalPolicy ?? 'auto_review',
  })

  return <div className="relative flex min-h-0 flex-1 flex-col overflow-y-auto" data-testid="consent-scroll-container">
    <div className="mx-auto w-full max-w-[780px] flex-1 px-6 pb-5 pt-4">
      <header className="mb-3 flex flex-col gap-1">
        <span className="inline-flex items-center gap-2 text-[12px] font-medium text-fg-muted">
          <StatusGlyph status="waiting" />{awaitingApprovalTitle(r.phase)}
        </span>
        <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
          <h1 className="m-0 text-[20px] font-semibold leading-[26px] tracking-[-0.02em] text-fg">
            {discovery ? 'Approve discovery' : 'Start the scan'}
          </h1>
          <p className="num m-0 text-[12.5px] leading-[18px] text-fg-muted" data-testid="consent-subtitle">
            {plural(count, discovery ? 'project seed' : 'host')} ready · Nothing has been sent yet
          </p>
        </div>
        {customGoal && (
          <div className="flex min-w-0 items-center pt-1">
            <span
              data-testid="consent-custom-goal-chip"
              className={cn(
                'inline-flex max-w-full items-center gap-1.5 rounded-control border border-line bg-sunk px-2 py-0.5',
                'text-[11.5px] leading-[16px] text-fg-muted',
              )}
              title={customGoal}
            >
              <span className="flex-none font-medium text-fg-subtle">Goal</span>
              <span className="min-w-0 truncate">{customGoal}</span>
            </span>
          </div>
        )}
      </header>
      {customGoal && goalWords < 6 && <div
        className={cn(
          'mb-3.5 flex items-start gap-2.5 rounded-lg bg-warn-soft px-3 py-2 text-[12px] leading-[18px] text-fg-muted',
          'shadow-[inset_0_0_0_1px_var(--warn-line)]',
        )}
      >
        <Icon name="alert" className="mt-[2px] flex-none text-warn" />
        <div>{[
          `This goal is ${words(goalWords)} word${goalWords === 1 ? '' : 's'} long.`,
          `The coordinator will plan broadly across all ${plural(count, 'host')} with the ${fmtUsd(r.budgetUsd)} budget.`,
          'You can sharpen it in the coordinator chat once the run starts.',
        ].join(' ')}</div>
      </div>}
      {discovery && reviewError && <p
        role="alert"
        className="m-0 mb-3.5 break-words rounded-lg bg-warn-soft px-3 py-2 text-[12px] leading-[18px] text-fg-muted"
      >
        Kovo could not open the scope review by itself: {reviewError}
      </p>}
      {!hasModel && <ModelRequiredCallout className="mb-3.5" onKeySaved={quickAddModel.openSheet} />}
      <PhaseTrack phase={r.phase} variant="stepper" className="mb-4" />
      <section className={RW.sheet} aria-label="Hosts to scan">
        <div className={RW.sheetH}>
          <Icon name="globe" />
          <span>Hosts to scan</span>
          <span className="num ml-auto font-normal text-fg-subtle">
            {[
              runModeMeta[runModeOf(r)].scanLabel,
              `${fmtUsd(r.budgetUsd)} budget`,
              r.capabilityTier >= 2 && r.approvedPersonaIds.length > 0 && plural(r.approvedPersonaIds.length, 'test account'),
            ].filter(Boolean).join(' · ')}
          </span>
        </div>
        <div
          className="grid max-h-[42vh] grid-cols-1 gap-x-1 overflow-y-auto p-2 font-mono text-[12px] sm:grid-cols-2 md:grid-cols-3"
          data-testid="scope-host-list"
        >
          {hosts.map(origin => (
            <span key={origin} className="truncate px-2 py-[3px] text-fg-muted" title={origin}>{host(origin)}</span>
          ))}
          {count === 0 && <span className="px-2 py-[3px] font-sans text-fg-subtle">No hosts.</span>}
        </div>
        {!discovery && shouldShowZeroPersonaWarning(r) && (
          <div
            data-testid="consent-zero-persona-warning"
            role="status"
            className={cn(
              'flex flex-wrap items-center justify-between gap-x-3 gap-y-1 border-t border-line bg-warn-soft px-3 py-1.5',
              'text-xs text-fg-muted',
            )}
          >
            <span className="min-w-0">
              No test accounts in this run — auth, BOLA/BFLA, and race checks will only test public surfaces.
            </span>
            <Link
              to="/projects/$projectId"
              params={{ projectId: detail.project.id }}
              search={{ tab: 'personas' }}
              className="flex-none font-medium text-warn underline underline-offset-2 hover:text-fg"
            >
              Add them, then start a new run →
            </Link>
          </div>
        )}
      </section>
      <LabPanel className="mt-5 border-t border-line" />
    </div>

    <div
      data-testid="consent-sticky-bar"
      className="sticky bottom-0 z-20 mt-auto border-t border-line bg-surface/95 backdrop-blur-sm"
    >
      <div className="mx-auto flex w-full max-w-[780px] items-center justify-between gap-3 px-6 py-2.5">
        <div className="min-w-0 flex-1 truncate text-[12px]" data-testid="consent-bar-summary">
          {footerNote
            ? <span className="inline-flex max-w-full items-center gap-1.5 font-medium text-warn-text">
                <Icon name="alert" size={13} className="flex-none text-warn" />
                <span className="truncate" title={footerNote} data-testid="consent-footer-note">{footerNote}</span>
              </span>
            : <span className="num text-fg-muted">{stickySummary}</span>}
        </div>
        <div className="flex flex-none items-center gap-2">
          <Link
            to="/projects/$projectId"
            params={{ projectId: detail.project.id }}
            className={cn(runBtn({ variant: 'ghost' }), 'no-underline')}
          >
            Cancel
          </Link>
          {!hasModel && <button
            type="button"
            className={runBtn({ variant: 'primary' })}
            data-testid="configure-model"
            disabled={quickAddModel.opening}
            onClick={quickAddModel.openSheet}
          >
            <Icon name="plus" />{CONFIGURE_MODEL_LABEL}
          </button>}
          <button
            type="button"
            className={runBtn({ variant: hasModel ? 'primary' : 'default' })}
            disabled={!canApprove}
            aria-disabled={canApprove ? undefined : true}
            title={canApprove ? undefined : approving ? 'Starting the assessment…' : footerNote ?? undefined}
            data-testid="consent-approve"
            onClick={() => void approve()}
          >
            {approving ? 'Starting…' : <>Approve &amp; start<Kbd inverted={hasModel} className="ml-0.5">A</Kbd></>}
          </button>
        </div>
      </div>
    </div>
    {quickAddModel.sheet}
  </div>
}
