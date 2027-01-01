// Consent sheet for waiting runs (rendered by Overview), and the scope
// editor it shares with the header's "Edit scope" dialog (@base-ui/react Dialog).
import { Link, useLocation } from '@tanstack/react-router'
import { useEffect, useState } from 'react'
import { canApproveDiscovery, canReviewScope, maxRpsPerOriginCeiling, maxScopeHosts } from '../../../domain.ts'
import { CONFIGURE_MODEL_LABEL, MODEL_REQUIRED_TITLE, ModelRequiredCallout, useQuickAddModel } from '../../settings/ModelRequiredGate.tsx'
import { capabilityTierMeta } from '../../run-state.ts'
import { Dialog, DialogContent } from '../../ui/dialog.tsx'
import { useRun } from '../data.tsx'
import type { Command } from '../data.tsx'
import { Kbd } from '../display.tsx'
import { fmtUsd, plural, words } from '../format.ts'
import { StatusGlyph } from '../glyphs.tsx'
import { PhaseTrack } from '../header.tsx'
import { Icon } from '../icons.tsx'
import { useShortcuts } from '../keyboard.tsx'
import { PHASE_LABEL, runStatusLabel } from '../meta.ts'
import { awaitingApprovalTitle } from '../model.ts'
import { useOverlays } from '../overlays.tsx'
import { useToast } from '../toast.tsx'
import { cn, runBtn, RW } from '../tw.ts'
import { CHK, ScopeCard } from './consent-scope-card.tsx'
import {
  consentStickySummary,
  initialDraft,
  isCustomRunGoal,
  PUBLIC_MAX_RPS_CAP,
  scopeCommand,
  useScopeModel,
} from './consent-scope-model.ts'
import type { Draft } from './consent-scope-model.ts'
import { LabPanel } from './lab.tsx'

declare module '@tanstack/react-router' {
  interface HistoryState {
    /** Why the run that was just created still waits for discovery consent. */
    reviewError?: string | null
  }
}

/** Why "Approve & start" is unavailable, or null when the only blocker is an in-flight approval. */
export function approveBlockReason(input: {
  reviewable: boolean
  discovery: boolean
  count: number
  overLimit: boolean
  phase: string
  status: string
  /** Omitted means "model configured" (pure host/phase reasons only). */
  hasModel?: boolean
}): string | null {
  if (input.hasModel === false) return `${MODEL_REQUIRED_TITLE}.`
  if (input.overLimit) return `Choose up to ${maxScopeHosts} hosts.`
  if (!input.discovery && input.count === 0) return 'Select at least one host to start the assessment.'
  if (!input.reviewable) {
    const phase = PHASE_LABEL[input.phase] ?? input.phase
    return [
      'Scope can’t be approved from this view',
      phase && `during ${phase.toLowerCase()}`,
      `(run ${runStatusLabel(input.status).toLowerCase()}).`,
    ].filter(Boolean).join(' ')
  }
  return null
}

/** Overview for a waiting run: "Nothing has been sent yet." */
export function ConsentView() {
  const { detail, send, refresh } = useRun()
  const hasModel = detail.hasModel
  const reviewError = useLocation({ select: location => location.state.reviewError })
  // In-place quick-add: the draft scope below stays mounted; a save refreshes `hasModel` and unlocks approve.
  const quickAddModel = useQuickAddModel(() => refresh())
  const toast = useToast()
  const r = detail.run
  const rpsMax = detail.project.environment === 'local-lab' ? maxRpsPerOriginCeiling : PUBLIC_MAX_RPS_CAP
  const { discovery, hosts, defaults } = useScopeModel()
  // Default directly into editable scope review on `phase === 'review'` (no extra click required).
  const [editing, setEditing] = useState(!discovery)
  const [approving, setApproving] = useState(false)
  const [saveProject, setSaveProject] = useState(false)
  const [userTouchedHosts, setUserTouchedHosts] = useState(false)
  const runSyncKey = `${r.id}:${r.phase}:${r.scopeRevision}`
  const [syncedRunKey, setSyncedRunKey] = useState(runSyncKey)
  const defaultsKey = defaults.join(',')
  const [syncedDefaultsKey, setSyncedDefaultsKey] = useState(defaultsKey)
  const [draft, setDraftState] = useState<Draft>(() => initialDraft(r, defaults, rpsMax))
  const setDraft = (fn: (d: Draft) => Draft) => setDraftState(fn)

  // Reset full draft and default editing state when run/phase/revision transitions.
  if (syncedRunKey !== runSyncKey) {
    setSyncedRunKey(runSyncKey)
    setSyncedDefaultsKey(defaultsKey)
    setUserTouchedHosts(false)
    setSaveProject(false)
    setEditing(!discovery)
    setDraftState(initialDraft(r, defaults, rpsMax))
  } else if (syncedDefaultsKey !== defaultsKey && !userTouchedHosts) {
    // Follow a changed recommendation unless the user has manually toggled hosts,
    // preserving any Scan Mode / Budget / RPS / Persona edits already made in `draft`.
    setSyncedDefaultsKey(defaultsKey)
    setDraftState(prev => ({ ...prev, assetIds: defaults }))
  }

  const nw = (r.goal || '').split(/\s+/).filter(Boolean).length
  const count = discovery ? hosts.length : draft.assetIds.length
  const overLimit = draft.assetIds.length > maxScopeHosts
  // Discovery consent and scope review are separate server guards (`discover` vs `scope`).
  const reviewable = discovery ? canApproveDiscovery(r.phase, r.status) : canReviewScope(r.phase, r.status)
  const canApprove = hasModel && !approving && reviewable && (discovery || (count > 0 && !overLimit))
  // A disabled "Approve & start" always says why, in the sticky bar and on the button (A-140).
  const footerNote = approveBlockReason({ reviewable, discovery, count, overLimit, phase: r.phase, status: r.status, hasModel })

  const approve = async () => {
    if (!canApprove) return
    const command: Command = discovery ? { action: 'discover', consent: true } : scopeCommand(r, draft, { saveProject })
    const message = discovery
      ? `Discovery approved for ${plural(hosts.length, 'host')}`
      : `Scope approved for ${plural(count, 'host')} (${capabilityTierMeta[draft.capabilityTier].short})`
    setApproving(true)
    try {
      await send(command)
      toast.show(message, { icon: 'check' })
    } catch (failure) {
      toast.show(failure instanceof Error ? failure.message : 'Could not approve scope.', { icon: 'alert', tone: 'error' })
    } finally {
      setApproving(false)
    }
  }
  useShortcuts([{ key: 'a', run: () => { if (!canApprove) return false; void approve() } }])

  // Reset touches ONLY the host selection (mode / budget / rate / accounts are kept) and is undoable.
  const resetHosts = () => {
    const previousIds = draft.assetIds
    const previousTouched = userTouchedHosts
    setUserTouchedHosts(false)
    setDraftState(d => ({ ...d, assetIds: defaults }))
    const undo = () => {
      setUserTouchedHosts(previousTouched)
      setDraftState(d => ({ ...d, assetIds: previousIds }))
      toast.dismiss()
    }
    toast.show(
      <span className="flex items-center justify-between gap-3" data-testid="consent-reset-toast">
        <span className="min-w-0">Hosts reset to defaults ({plural(defaults.length, 'host')})</span>
        <button
          type="button"
          data-testid="consent-reset-undo"
          className={cn(
            'h-auto flex-none whitespace-normal rounded-[4px] border-0 bg-transparent px-1.5 py-0.5 font-sans text-[12.5px] font-semibold',
            'text-current underline underline-offset-2 shadow-none hover:bg-transparent hover:opacity-80',
          )}
          onClick={undo}
        >
          Undo
        </button>
      </span>,
      { icon: 'undo', ms: 6000 },
    )
  }

  const eyebrow = awaitingApprovalTitle(r.phase)
  const customGoal = isCustomRunGoal(r.goal) ? r.goal.trim() : null
  const stickySummary = consentStickySummary({
    discovery,
    hostCount: count,
    capabilityTier: draft.capabilityTier,
    approvalPolicy: draft.approvalPolicy,
  })

  return <div className="relative flex min-h-0 flex-1 flex-col overflow-y-auto" data-testid="consent-scroll-container">
    <div className="mx-auto w-full max-w-[780px] flex-1 px-6 pb-5 pt-4">
      <header className="mb-3 flex flex-col gap-1">
        <span className="inline-flex items-center gap-2 text-[12px] font-medium text-fg-muted">
          <StatusGlyph status="waiting" />{eyebrow}
        </span>
        <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
          <h1 className="m-0 text-[20px] font-semibold leading-[26px] tracking-[-0.02em] text-fg">
            {discovery ? 'Approve discovery' : 'Review scope'}
          </h1>
          <p className="num m-0 text-[12.5px] leading-[18px] text-fg-muted" data-testid="consent-subtitle">
            {discovery
              ? `${plural(hosts.length, 'project seed')} ready · Nothing has been sent yet`
              : `${plural(hosts.length, 'candidate host')} found · ${count} selected`}
          </p>
        </div>
        {customGoal && (
          <div className="flex min-w-0 items-center pt-1">
            <span
              data-testid="consent-custom-goal-chip"
              className="inline-flex max-w-full items-center gap-1.5 rounded-control border border-line bg-sunk px-2 py-0.5 text-[11.5px] leading-[16px] text-fg-muted"
              title={customGoal}
            >
              <span className="flex-none font-medium text-fg-subtle">Goal</span>
              <span className="min-w-0 truncate">{customGoal}</span>
            </span>
          </div>
        )}
      </header>
      {customGoal && nw < 6 && <div className="mb-3.5 flex items-start gap-2.5 rounded-lg bg-warn-soft px-3 py-2 text-[12px] leading-[18px] text-fg-muted shadow-[inset_0_0_0_1px_var(--warn-line)]">
        <Icon name="alert" className="mt-[2px] flex-none text-warn" />
        <div>{[
          `This goal is ${words(nw)} word${nw === 1 ? '' : 's'} long.`,
          `The coordinator will plan broadly across all ${plural(count, 'host')} with the ${fmtUsd(draft.budgetUsd)} budget.`,
          'You can sharpen it in the coordinator chat once the run starts.',
        ].join(' ')}</div>
      </div>}
      {discovery && reviewError && <p role="alert" className="m-0 mb-3.5 break-words rounded-lg bg-warn-soft px-3 py-2 text-[12px] leading-[18px] text-fg-muted">
        Kovo could not open the scope review by itself: {reviewError}
      </p>}
      {!hasModel && <ModelRequiredCallout className="mb-3.5" onKeySaved={quickAddModel.openSheet} />}
      <PhaseTrack phase={r.phase} variant="stepper" className="mb-4" />
      <ScopeCard
        editing={editing}
        draft={draft}
        setDraft={setDraft}
        onHostsTouched={() => setUserTouchedHosts(true)}
      />
      <LabPanel className="mt-5 border-t border-line" />
    </div>

    {/* Option 1: Pinned Sticky Bottom Action Bar */}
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
          {!discovery && <label className="flex cursor-pointer select-none items-center gap-1.5 whitespace-nowrap text-[11.5px] text-fg-muted">
            <input data-testid="consent-save-default" className={CHK} type="checkbox" disabled={approving} checked={saveProject} onChange={e => setSaveProject(e.target.checked)} />
            Save hosts as project default
          </label>}
          <Link
            to="/projects/$projectId"
            params={{ projectId: detail.project.id }}
            className={cn(runBtn({ variant: 'ghost' }), 'no-underline')}
          >
            Cancel
          </Link>
          {!discovery && <button
            type="button"
            className={runBtn({ variant: 'ghost' })}
            data-testid="consent-reset-hosts"
            onClick={() => { if (editing) resetHosts(); else setEditing(true) }}
          >{editing ? 'Reset hosts' : 'Edit scope'}</button>}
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

/** Header "Edit scope" dialog for runs past consent: save a scope revision or add a candidate host. */
export function ScopeOverlay() {
  const { detail, send, refresh, pending } = useRun()
  const overlays = useOverlays()
  const toast = useToast()
  const r = detail.run
  const rpsMax = detail.project.environment === 'local-lab' ? maxRpsPerOriginCeiling : PUBLIC_MAX_RPS_CAP
  const { discovery, defaults } = useScopeModel()
  const [draft, setDraftState] = useState<Draft>(() => initialDraft(r, defaults, rpsMax))
  const [draftRevision, setDraftRevision] = useState(r.scopeRevision)
  const [saveProject, setSaveProject] = useState(false)
  const [adding, setAdding] = useState(false)
  const [origin, setOrigin] = useState('')
  const [source, setSource] = useState('')
  const [thirdParty, setThirdParty] = useState(false)
  const [err, setErr] = useState('')
  const [saving, setSaving] = useState(false)
  const [saveErr, setSaveErr] = useState('')
  const [conflict, setConflict] = useState(false)
  const [reloading, setReloading] = useState(false)
  const [pendingReload, setPendingReload] = useState(false)
  const editable = canReviewScope(r.phase, r.status) && !discovery
  const isRevisionConflict = conflict || r.scopeRevision !== draftRevision

  useEffect(() => {
    if (!pendingReload) return
    setDraftState(initialDraft(r, defaults, rpsMax))
    setDraftRevision(r.scopeRevision)
    setPendingReload(false)
  }, [pendingReload, r, defaults, rpsMax])

  useShortcuts([{ key: 'Escape', allowInInput: true, run: () => { if (!saving) overlays.closeScope() } }], { priority: 100, exclusive: true })

  const reloadLatestScope = async () => {
    setReloading(true)
    setSaveErr('')
    setConflict(false)
    try {
      await refresh()
    } finally {
      setReloading(false)
      setPendingReload(true)
    }
  }

  const save = async () => {
    if (saving || !editable) return
    const command = scopeCommand(r, draft, {
      saveProject,
      scopeOnly: true,
      expectedScopeRevision: draftRevision,
    })
    setSaving(true)
    setSaveErr('')
    setConflict(false)
    try {
      await send(command)
      toast.show(`Saved scope revision ${draftRevision + 1} (${plural(draft.assetIds.length, 'host')})`, { icon: 'globe' })
      overlays.closeScope()
    } catch (failure) {
      const msg = failure instanceof Error ? failure.message : 'Could not save scope revision.'
      setSaveErr(msg)
      if (/scope changed|scope_revision|revision/i.test(msg)) {
        setConflict(true)
      }
    } finally {
      setSaving(false)
    }
  }

  return <Dialog open closeOnEscape={!saving} onOpenChange={open => { if (!open && !saving) overlays.closeScope() }}>
    <DialogContent className="max-h-[80vh] max-w-[720px] overflow-auto rounded-2xl border-line-2 p-0" aria-label="Edit scope">
      <ScopeCard
        inDialog
        scopeOnly
        editing={editable}
        draft={draft}
        setDraft={fn => setDraftState(fn)}
        footer={<>
          {adding && <form
            className="flex flex-col gap-2 border-t border-line px-4 pb-3 pt-2.5"
            onSubmit={e => {
              e.preventDefault()
              setErr('')
              send({ action: 'candidate', candidate: { origin, source, thirdParty } }).then(() => { setAdding(false); setOrigin(''); setSource('') }, (x: unknown) => setErr(x instanceof Error ? x.message : 'Could not add the host'))
            }}
          >
            <span className="text-[12px] text-fg-subtle">Add a candidate host for scope review</span>
            <div className="flex gap-1.5">
              <input className={cn(RW.fieldInput, 'flex-1')} required placeholder="docs.example.com" value={origin} onChange={e => setOrigin(e.target.value)} aria-label="Host" />
              <input className={cn(RW.fieldInput, 'flex-1')} required maxLength={160} placeholder="Source (e.g. service inventory)" value={source} onChange={e => setSource(e.target.value)} aria-label="Source" />
            </div>
            <label className="flex cursor-pointer select-none items-center gap-2 text-[12.5px] text-fg-muted">
              <input className={CHK} type="checkbox" checked={thirdParty} onChange={e => setThirdParty(e.target.checked)} />
              Third-party service
            </label>
            {err && <span className="text-[12px] text-danger">{err}</span>}
            <div className="flex justify-end gap-1.5">
              <button type="button" className={runBtn({ variant: 'ghost' })} onClick={() => setAdding(false)}>Cancel</button>
              <button type="submit" className={runBtn()} disabled={pending > 0}>Add for review</button>
            </div>
          </form>}
          {isRevisionConflict && <div className="flex items-center gap-2.5 border-t border-line bg-warn-soft px-4 py-2.5 text-[12px] leading-[17px] text-fg" role="alert">
            <Icon name="alert" className="flex-none text-warn" />
            <span className="min-w-0 flex-1">
              {saveErr || `Scope changed on the server (now revision ${r.scopeRevision}) while you were editing.`} Reload the latest scope before saving.
            </span>
            <button type="button" className={runBtn({ size: 'xs' })} disabled={reloading || saving} onClick={() => void reloadLatestScope()}>
              {reloading ? 'Reloading…' : 'Reload latest scope'}
            </button>
          </div>}
          {!isRevisionConflict && saveErr && <div className="flex items-center gap-2 border-t border-line px-4 py-2 text-[12px] text-danger" role="alert">
            <Icon name="alert" className="flex-none" />
            <span>{saveErr}</span>
          </div>}
          <div className={RW.sheetF}>
            {editable
              ? <label className="mr-auto flex cursor-pointer select-none items-center gap-2 text-[12px] text-fg-subtle">
                <input className={CHK} type="checkbox" disabled={saving} checked={saveProject} onChange={e => setSaveProject(e.target.checked)} />
                Save hosts as project default
              </label>
              : <span className="mr-auto text-[12px] text-fg-subtle">{discovery ? 'Scope is reviewed after discovery.' : `Scope can’t change while the run is ${runStatusLabel(r.status).toLowerCase()}.`}</span>}
            {r.phase !== 'complete' && !discovery && !adding && <button type="button" className={runBtn({ variant: 'ghost' })} disabled={saving} onClick={() => setAdding(true)}><Icon name="plus" />Add host</button>}
            <button type="button" className={runBtn({ variant: 'ghost' })} disabled={saving} onClick={() => overlays.closeScope()}>Close</button>
            {editable && <button type="button" className={runBtn({ variant: 'primary' })} disabled={!detail.hasModel || saving || reloading || isRevisionConflict || !draft.assetIds.length || draft.assetIds.length > maxScopeHosts} title={detail.hasModel ? undefined : `${MODEL_REQUIRED_TITLE}.`} onClick={() => void save()}>{saving ? 'Saving…' : (r.phase === 'review' ? 'Approve scope' : 'Save scope revision')}</button>}
          </div>
        </>}
      />
    </DialogContent>
  </Dialog>
}
