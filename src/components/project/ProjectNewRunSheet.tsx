import { Link, useNavigate, useRouter } from '@tanstack/react-router'
import { useEffect, useRef, useState } from 'react'
import { createRun } from '../../actions.ts'
import type { ApprovalPolicy, BudgetPresetName, CapabilityTier, PublicPersona } from '../../domain.ts'
import {
  budgetPresets,
  defaultBudgetRequests,
  maxBudgetRequests,
  maxRpsPerOriginCeiling,
} from '../../domain.ts'
import { cn } from '../../lib/cn.ts'
import { budgetWarning } from '../../shared/scan-budget.ts'
import { useAction } from '../common.tsx'
import { Icon } from '../run/icons.tsx'
import { CONFIGURE_MODEL_LABEL, ModelRequiredCallout, useQuickAddModel } from '../settings/ModelRequiredGate.tsx'
import { Badge } from '../ui/badge.tsx'
import { Button, buttonVariants } from '../ui/button.tsx'
import { Checkbox } from '../ui/checkbox.tsx'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '../ui/dialog.tsx'
import { Disclosure, DisclosureContent, DisclosureTrigger } from '../ui/disclosure.tsx'
import { Input, Textarea } from '../ui/input.tsx'
import { AccountCombobox } from './AccountCombobox.tsx'
import { PersonaFormModal } from './PersonaFormModal.tsx'
import { SOURCE_REQUIRED_TITLE, useProjectSourceStatus } from './project-source-status.ts'
import type { PersonaTestState, ProjectLoaderData } from './types.ts'

interface Props {
  open: boolean
  onClose: () => void
  data: ProjectLoaderData
  /** At least one enabled model profile exists; without one "Start run" is gated behind quick-add. */
  hasModel: boolean
  selectedPersonaIds: string[]
  setSelectedPersonaIds: React.Dispatch<React.SetStateAction<string[]>>
  personaTests: Record<string, PersonaTestState>
  onTestPersona: (persona: PublicPersona) => void
}

type ScanMode = 'passive' | 'supervised' | 'autonomous'

interface ScanModePreset {
  key: ScanMode
  usdCap: number
  rps: number
  goal: string
  label: string
  badge: string
  desc: string
  badgeVariant: 'neutral' | 'accent' | 'warn'
}

const SCAN_MODES: Record<ScanMode, ScanModePreset> = {
  passive: {
    key: 'passive',
    usdCap: 15,
    rps: 4,
    goal: 'Map endpoints, API routes, and client bundles, and verify read-only exposures and cross-account reads without state-changing requests.',
    label: 'Passive Scan',
    badge: 'Safest',
    desc: 'Read-only discovery and checks; never mutates state.',
    badgeVariant: 'neutral',
  },
  supervised: {
    key: 'supervised',
    usdCap: 25,
    rps: 5,
    goal: 'Run safe active checks, auth/access-control probes, and high-impact proofs while pausing for human approval before risky state-changing actions.',
    label: 'Supervised Scan',
    badge: 'Recommended',
    desc: 'Active checks; writes go only to the local lab.',
    badgeVariant: 'accent',
  },
  autonomous: {
    key: 'autonomous',
    usdCap: 30,
    rps: 5,
    goal: 'Run all in-scope active probes, mutations, and race bursts automatically with full audit logs and no approval pauses.',
    label: 'Autonomous Scan',
    badge: 'Risky',
    desc: 'Active checks with every write in the lab allowed up front.',
    badgeVariant: 'warn',
  },
}

const SCAN_MODE_ORDER: readonly ScanMode[] = ['passive', 'supervised', 'autonomous']
const BUDGET_CHIPS = (Object.keys(budgetPresets) as BudgetPresetName[]).map(name => ({ name, usd: budgetPresets[name] }))

const MODE_ICON: Record<ScanMode, 'search' | 'shield' | 'play'> = {
  passive: 'search',
  supervised: 'shield',
  autonomous: 'play',
}

export function resolveRunSubmissionMode(
  scanMode: ScanMode,
  selectedPersonaCount: number,
): { capabilityTier: CapabilityTier; approvalPolicy: ApprovalPolicy } {
  if (scanMode === 'passive') {
    return {
      capabilityTier: selectedPersonaCount > 0 ? 2 : 1,
      approvalPolicy: 'auto_review',
    }
  }
  if (scanMode === 'supervised') {
    return {
      capabilityTier: 3,
      approvalPolicy: 'auto_review',
    }
  }
  return {
    capabilityTier: 3,
    approvalPolicy: 'yolo',
  }
}

/** Parsed + validated run limits; the raw strings stay in state so clearing a field never coerces to 0. */
export function parseRunLimits(input: {
  budgetText: string
  rateText: string
  reqsText: string
  unlimitedReqs: boolean
}): {
  budgetUsd: number | null
  maxRps: number | null
  budgetReqs: number | null
  errors: { budget?: string; rate?: string; reqs?: string }
} {
  const errors: { budget?: string; rate?: string; reqs?: string } = {}
  const budgetRaw = input.budgetText.trim()
  const budget = budgetRaw === '' ? Number.NaN : Number(budgetRaw)
  const budgetOk = Number.isFinite(budget) && budget >= 0.1 && budget <= 500
  if (!budgetOk) errors.budget = budgetRaw === '' ? 'Enter a spend cap between $0.10 and $500.' : 'Spend cap must be between $0.10 and $500.'
  const rateRaw = input.rateText.trim()
  const rate = rateRaw === '' ? Number.NaN : Number(rateRaw)
  const rateOk = Number.isInteger(rate) && rate >= 1 && rate <= maxRpsPerOriginCeiling
  if (!rateOk) errors.rate = `Rate must be a whole number from 1 to ${maxRpsPerOriginCeiling} req/s.`
  const reqsRaw = input.reqsText.trim()
  const reqs = reqsRaw === '' ? Number.NaN : Number(reqsRaw)
  const reqsOk = input.unlimitedReqs || (Number.isInteger(reqs) && reqs >= 1 && reqs <= maxBudgetRequests)
  if (!reqsOk) errors.reqs = `Max requests must be a whole number from 1 to ${maxBudgetRequests.toLocaleString('en-US')}.`
  return {
    budgetUsd: budgetOk ? budget : null,
    maxRps: rateOk ? rate : null,
    budgetReqs: input.unlimitedReqs ? 0 : reqsOk ? reqs : null,
    errors,
  }
}


function FieldError({ id, message }: { id: string; message: string | undefined }) {
  if (!message) return null
  return (
    <p id={id} className="form-error m-0 text-[11.5px] font-normal">
      {message}
    </p>
  )
}

/** Submit error rendered in the sticky footer (never below the fold) and focused when it appears. */
function useFocusedSubmitError(error: string, pending: boolean, submitRef: React.RefObject<HTMLButtonElement | null>) {
  const errorRef = useRef<HTMLParagraphElement | null>(null)
  const wasPending = useRef(false)
  useEffect(() => {
    if (error) {
      errorRef.current?.scrollIntoView({ block: 'nearest' })
      errorRef.current?.focus()
    }
  }, [error])
  useEffect(() => {
    if (wasPending.current && !pending && !error) submitRef.current?.focus()
    wasPending.current = pending
  }, [pending, error, submitRef])
  return errorRef
}

export function ProjectNewRunSheet({
  open,
  onClose,
  data,
  hasModel,
  selectedPersonaIds,
  setSelectedPersonaIds,
  personaTests,
  onTestPersona,
}: Props) {
  const { project, personas } = data
  const navigate = useNavigate()
  const router = useRouter()
  // In-place quick-add keeps this sheet mounted, so mode/goal/limits/accounts survive the detour.
  const quickAddModel = useQuickAddModel(() => router.invalidate())

  const [scanMode, setScanMode] = useState<ScanMode>('supervised')
  const [goal, setGoal] = useState('')
  const [budgetText, setBudgetText] = useState(() => String(SCAN_MODES.supervised.usdCap))
  const [rateText, setRateText] = useState(() => String(SCAN_MODES.supervised.rps))
  const [unlimitedReqs, setUnlimitedReqs] = useState<boolean>(defaultBudgetRequests === 0)
  const [reqsText, setReqsText] = useState(() => String(defaultBudgetRequests === 0 ? 2500 : defaultBudgetRequests))
  const [touched, setTouched] = useState<{ budget?: boolean; rate?: boolean; reqs?: boolean }>({})
  // Explicit user edits (typing or a budget chip) win over mode presets: switching
  // scan mode only refreshes limits the user has not chosen themselves.
  const [budgetTouched, setBudgetTouched] = useState(false)
  const [rateTouched, setRateTouched] = useState(false)
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const [addPersonaOpen, setAddPersonaOpen] = useState(false)
  const checkedModeRef = useRef<HTMLButtonElement | null>(null)
  const submitRef = useRef<HTMLButtonElement | null>(null)

  const source = useProjectSourceStatus(project.id, open)
  // An unreadable list never blocks here: the server refuses a run without source and says why.
  const sourceReady = source.kind === 'linked' || source.kind === 'unavailable'
  const canStart = hasModel && sourceReady

  const runAction = useAction()
  const busy = runAction.pending
  const errorRef = useFocusedSubmitError(runAction.error, runAction.pending, submitRef)

  const limits = parseRunLimits({ budgetText, rateText, reqsText, unlimitedReqs })
  const tooSmall = limits.budgetUsd === null ? null : budgetWarning(limits.budgetUsd, data.leastBudget)
  const shownErrors = {
    budget: touched.budget ? limits.errors.budget : undefined,
    rate: touched.rate ? limits.errors.rate : undefined,
    reqs: touched.reqs ? limits.errors.reqs : undefined,
  }

  function applyScanMode(nextMode: ScanMode) {
    const preset = SCAN_MODES[nextMode]
    setScanMode(nextMode)
    if (!budgetTouched) setBudgetText(String(preset.usdCap))
    if (!rateTouched) setRateText(String(preset.rps))
  }

  function editBudget(next: string) {
    setBudgetTouched(true)
    setBudgetText(next)
  }

  function editRate(next: string) {
    setRateTouched(true)
    setRateText(next)
  }

  function focusField(name: string) {
    // The Advanced panel mounts its fields on open, so wait a frame before focusing.
    requestAnimationFrame(() => {
      const el = document.querySelector<HTMLInputElement>(`[data-slot="new-run-form"] [name="${name}"]`)
      el?.focus()
    })
  }

  function handleSubmit(event: React.FormEvent) {
    event.preventDefault()
    if (!hasModel) {
      quickAddModel.openSheet()
      return
    }
    if (!sourceReady) return
    const { budgetUsd, maxRps, budgetReqs, errors } = limits
    if (budgetUsd === null || maxRps === null || budgetReqs === null) {
      setTouched({ budget: true, rate: true, reqs: true })
      if (errors.budget) {
        focusField('budgetUsd')
      } else {
        setAdvancedOpen(true)
        focusField(errors.rate ? 'maxRpsPerOrigin' : 'budgetRequests')
      }
      return
    }
    const { capabilityTier, approvalPolicy } = resolveRunSubmissionMode(
      scanMode,
      selectedPersonaIds.length,
    )
    const effectiveGoal = goal.trim() || SCAN_MODES[scanMode].goal
    const effectiveReqs = unlimitedReqs ? 0 : Math.max(1, Math.min(maxBudgetRequests, Math.round(budgetReqs)))
    void runAction.submit(() => createRun({ data: {
      requestId: crypto.randomUUID(),
      projectId: project.id,
      goal: effectiveGoal,
      sourceMode: 'public',
      capabilityTier,
      approvalPolicy,
      approvedPersonaIds: selectedPersonaIds,
      budgetUsd,
      budgetRequests: effectiveReqs,
      maxRpsPerOrigin: maxRps,
    } }), async result => {
      onClose()
      await navigate({ to: '/runs/$runId', params: { runId: result.id }, state: { reviewError: result.reviewError } })
    })
  }

  const testedPersonas = personas.filter(p => Boolean(personaTests[p.id]))
  const footerSummary = [
    SCAN_MODES[scanMode].label,
    limits.budgetUsd === null ? '— cap' : `$${limits.budgetUsd} cap`,
    `${selectedPersonaIds.length} ${selectedPersonaIds.length === 1 ? 'test account' : 'test accounts'}`,
  ].join(' · ')
  const advancedSummary = [
    limits.maxRps === null ? '— req/s' : `${limits.maxRps} req/s`,
    unlimitedReqs ? 'unlimited reqs' : limits.budgetReqs === null ? '— max reqs' : `${limits.budgetReqs.toLocaleString('en-US')} max reqs`,
  ].join(' · ')

  return (
    <>
      <Dialog
        open={open}
        closeOnEscape={!busy && !addPersonaOpen && !quickAddModel.open}
        // A stray backdrop click must never discard an in-progress setup.
        disablePointerDismissal={busy || budgetTouched || rateTouched || goal !== '' || addPersonaOpen}
        onOpenChange={nextOpen => {
          if (!nextOpen && !busy && !addPersonaOpen && !quickAddModel.open) onClose()
        }}
      >
        <DialogContent
          initialFocus={checkedModeRef}
          className="mb-auto mt-[min(12vh,96px)] flex max-h-[calc(100vh-min(12vh,96px)-32px)] max-w-[680px] flex-col overflow-hidden p-0"
        >
          <form className="flex min-h-0 flex-1 flex-col" onSubmit={handleSubmit} noValidate data-slot="new-run-form">
            <DialogHeader className="flex-row items-center justify-between gap-2.5 border-b border-line bg-raise px-4 py-2.5">
              <DialogTitle className="min-w-0 truncate text-[13px] font-semibold text-fg" title={project.name}>
                New run · {project.name}
              </DialogTitle>
              <Button
                type="button"
                variant="ghost"
                size="icon"
                className="size-[26px] flex-none"
                onClick={onClose}
                disabled={busy}
                aria-label="Close"
              >
                <Icon name="close" size={14} />
              </Button>
            </DialogHeader>

            <DialogBody className="flex min-h-0 flex-1 flex-col gap-3.5 overflow-y-auto p-4">
              {!hasModel && <ModelRequiredCallout onKeySaved={quickAddModel.openSheet} />}
              {source.kind === 'missing' && (
                <div
                  role="status"
                  data-slot="source-required"
                  className="flex flex-wrap items-center gap-2.5 rounded-[7px] border border-warn-line bg-warn-soft px-3 py-2 text-[12px] text-fg"
                >
                  <Icon name="alert" size={14} className="flex-none text-warn" />
                  <span className="min-w-0 flex-1 basis-[240px]">{SOURCE_REQUIRED_TITLE}.</span>
                  <Link
                    to="/projects/$projectId"
                    params={{ projectId: project.id }}
                    search={{ tab: 'sources' }}
                    className={cn(buttonVariants({ variant: 'outline' }), 'flex-none no-underline')}
                    onClick={onClose}
                  >
                    Link source code
                  </Link>
                </div>
              )}
              <div className="flex flex-col gap-2">
                <div
                  className="flex flex-col gap-1.5"
                  role="radiogroup"
                  aria-label="Scan mode"
                  onKeyDown={event => {
                    const delta = event.key === 'ArrowDown' || event.key === 'ArrowRight' ? 1 : event.key === 'ArrowUp' || event.key === 'ArrowLeft' ? -1 : 0
                    if (!delta) return
                    event.preventDefault()
                    const index = SCAN_MODE_ORDER.indexOf(scanMode)
                    const nextMode = SCAN_MODE_ORDER[(index + delta + SCAN_MODE_ORDER.length) % SCAN_MODE_ORDER.length]!
                    applyScanMode(nextMode)
                    requestAnimationFrame(() => checkedModeRef.current?.focus())
                  }}
                >
                  {SCAN_MODE_ORDER.map(modeKey => {
                    const m = SCAN_MODES[modeKey]
                    const active = scanMode === modeKey
                    const activeClasses = modeKey === 'autonomous'
                      ? 'border-warn-line bg-warn-soft hover:bg-warn-soft'
                      : 'border-accent-line bg-accent-soft hover:bg-accent-soft'
                    return (
                      <button
                        key={modeKey}
                        ref={active ? checkedModeRef : undefined}
                        type="button"
                        role="radio"
                        aria-checked={active}
                        tabIndex={active ? 0 : -1}
                        data-slot="scan-mode-row"
                        title={m.desc}
                        className={cn(
                          'flex h-auto min-h-[42px] w-full min-w-0 cursor-pointer items-center gap-2.5 whitespace-normal rounded-[8px] border px-3 py-1.5 text-left font-normal text-fg shadow-none transition-colors active:scale-100',
                          active ? activeClasses : 'border-line-2 bg-panel hover:border-line-strong hover:bg-hover',
                        )}
                        onClick={() => applyScanMode(modeKey)}
                      >
                        <span
                          aria-hidden="true"
                          className={cn(
                            'inline-grid size-4 flex-none place-items-center rounded-full border transition-colors',
                            active
                              ? modeKey === 'autonomous' ? 'border-warn bg-warn' : 'border-accent bg-accent'
                              : 'border-line-strong bg-panel',
                          )}
                        >
                          <span className={cn('size-1.5 rounded-full', active ? 'bg-panel' : 'bg-transparent')} />
                        </span>
                        <Icon
                          name={MODE_ICON[modeKey]}
                          size={16}
                          className={cn('flex-none', modeKey === 'autonomous' ? 'text-warn' : active ? 'text-accent' : 'text-fg-subtle')}
                        />
                        <span className="flex min-w-0 flex-1 items-baseline gap-2 max-[560px]:flex-col max-[560px]:gap-0">
                          <strong className="flex-none text-[12.5px] font-semibold leading-[18px] text-fg">{m.label}</strong>
                          <span className="min-w-0 truncate text-[11.5px] leading-4 text-fg-muted max-[560px]:whitespace-normal">{m.desc}</span>
                        </span>
                        <Badge
                          variant={m.badgeVariant}
                          className={cn('flex-none', m.badgeVariant === 'neutral' && 'bg-sunk')}
                        >
                          {m.badge}
                        </Badge>
                      </button>
                    )
                  })}
                </div>
              </div>

              <div className="flex min-w-0 flex-col gap-2 border-t border-line pt-3">
                <AccountCombobox
                  personas={personas}
                  selectedIds={selectedPersonaIds}
                  setSelectedIds={setSelectedPersonaIds}
                  personaTests={personaTests}
                  onTestPersona={onTestPersona}
                  onAddAccount={() => setAddPersonaOpen(true)}
                />
                {testedPersonas.length > 0 && (
                  <div className="grid max-h-[52px] gap-1 overflow-y-auto" role="status">
                    {testedPersonas.map(persona => {
                      const test = personaTests[persona.id]!
                      const tone = test.status === 'ok'
                        ? 'text-ok'
                        : test.status === 'warn'
                          ? 'text-warn-text'
                          : test.status === 'error'
                            ? 'text-danger'
                            : 'text-fg-subtle'
                      return (
                        <div key={persona.id} className={cn('min-w-0 text-[11.5px] [overflow-wrap:anywhere]', tone)}>
                          <span className="font-mono font-medium">{persona.handle}</span>: {test.message}
                        </div>
                      )
                    })}
                  </div>
                )}
              </div>

              <div className="flex flex-col gap-1.5 border-t border-line pt-2.5">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <div className="text-[12.5px] font-semibold text-fg">Budget cap</div>
                    <div className="text-[11.5px] text-fg-subtle">The scan never spends more. One app takes up to 25 minutes, then its findings are checked.</div>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    {BUDGET_CHIPS.map(({ name, usd: v }) => {
                      const on = limits.budgetUsd === v
                      return (
                        <button
                          key={name}
                          type="button"
                          aria-pressed={on}
                          className={cn(
                            'h-6 cursor-pointer rounded-[5px] border px-2 text-[11.5px] font-medium tabular-nums shadow-none transition-colors',
                            on
                              ? 'border-accent-line bg-accent-soft text-accent hover:bg-accent-soft'
                              : 'border-line-2 bg-panel text-fg-muted hover:bg-hover hover:text-fg',
                          )}
                          onClick={() => editBudget(String(v))}
                        >
                          <span className="capitalize">{name}</span> ${v}
                        </button>
                      )
                    })}
                    <label className="inline-flex items-center gap-1 text-[12px] text-fg-muted">
                      <span>$</span>
                      <Input
                        className="h-[26px]! w-[84px] tabular-nums"
                        name="budgetUsd"
                        aria-label="USD Spend Cap"
                        type="number"
                        inputMode="decimal"
                        min={0.1}
                        max={500}
                        step="any"
                        value={budgetText}
                        aria-invalid={shownErrors.budget ? true : undefined}
                        aria-describedby={shownErrors.budget ? 'budget-err' : undefined}
                        onChange={e => editBudget(e.target.value)}
                        onBlur={() => setTouched(prev => ({ ...prev, budget: true }))}
                      />
                    </label>
                  </div>
                </div>
                <FieldError id="budget-err" message={shownErrors.budget} />
                {tooSmall && <p role="status" className="m-0 text-[11.5px] text-warn-text">{tooSmall}</p>}
              </div>

              <Disclosure className="border-t border-line pt-2.5" open={advancedOpen} onOpenChange={setAdvancedOpen}>
                <DisclosureTrigger className="h-auto bg-transparent px-0 py-1 text-fg-muted shadow-none hover:bg-transparent hover:text-fg">
                  <span>
                    Advanced configuration{' '}
                    <span className="font-normal tabular-nums text-fg-subtle" data-slot="advanced-summary">
                      ({advancedSummary})
                    </span>
                  </span>
                </DisclosureTrigger>
                <DisclosureContent className="grid gap-2.5 pt-2.5">
                  <label className="grid gap-1 text-[12px] font-medium text-fg-muted">
                    Run goal
                    <Textarea
                      className="w-full"
                      name="goal"
                      rows={2}
                      maxLength={8000}
                      value={goal}
                      onChange={e => setGoal(e.target.value)}
                      placeholder={SCAN_MODES[scanMode].goal}
                    />
                  </label>
                  <label className="grid gap-1 text-[12px] font-medium text-fg-muted">
                    Rate (req/s)
                    <Input
                      className="w-full tabular-nums sm:max-w-[180px]"
                      name="maxRpsPerOrigin"
                      type="number"
                      inputMode="numeric"
                      min={1}
                      max={maxRpsPerOriginCeiling}
                      step={1}
                      value={rateText}
                      aria-invalid={shownErrors.rate ? true : undefined}
                      aria-describedby={shownErrors.rate ? 'rate-err' : undefined}
                      onChange={e => editRate(e.target.value)}
                      onBlur={() => setTouched(prev => ({ ...prev, rate: true }))}
                    />
                    <FieldError id="rate-err" message={shownErrors.rate} />
                  </label>
                  <label className="inline-flex cursor-pointer select-none items-center gap-[7px] text-[12.5px] font-normal text-fg-muted">
                    <Checkbox
                      checked={unlimitedReqs}
                      aria-label="Unlimited max requests"
                      onCheckedChange={checked => setUnlimitedReqs(Boolean(checked))}
                    />
                    <span>Unlimited requests (recommended)</span>
                  </label>
                  {!unlimitedReqs && (
                    <label
                      className="grid gap-1 text-[12px] font-medium text-fg-muted"
                      title="Maximum HTTP requests sent through the request guardrail"
                    >
                      Max requests
                      <Input
                        className="w-full tabular-nums sm:max-w-[180px]"
                        name="budgetRequests"
                        type="number"
                        inputMode="numeric"
                        min={1}
                        max={maxBudgetRequests}
                        step={1}
                        value={reqsText}
                        aria-invalid={shownErrors.reqs ? true : undefined}
                        aria-describedby={shownErrors.reqs ? 'reqs-err' : undefined}
                        onChange={e => setReqsText(e.target.value)}
                        onBlur={() => setTouched(prev => ({ ...prev, reqs: true }))}
                      />
                      <FieldError id="reqs-err" message={shownErrors.reqs} />
                    </label>
                  )}
                </DisclosureContent>
              </Disclosure>
            </DialogBody>

            <DialogFooter className="flex-wrap">
              {runAction.error && (
                <p
                  ref={errorRef}
                  role="alert"
                  tabIndex={-1}
                  data-slot="submit-error"
                  className="form-error m-0 max-h-24 basis-full overflow-y-auto text-[12px] outline-none [overflow-wrap:anywhere]"
                >
                  {runAction.error}
                </p>
              )}
              <span
                className="min-w-0 flex-1 truncate font-mono text-[12px] tabular-nums text-fg-subtle"
                data-slot="new-run-footer-summary"
                title={footerSummary}
              >
                {footerSummary}
              </span>
              <Button type="button" variant="ghost" disabled={busy} onClick={onClose}>
                Cancel
              </Button>
              {!hasModel && (
                <Button
                  type="button"
                  variant="default"
                  data-testid="configure-model"
                  disabled={quickAddModel.opening}
                  onClick={quickAddModel.openSheet}
                >
                  <Icon name="plus" size={13} />
                  {CONFIGURE_MODEL_LABEL}
                </Button>
              )}
              <Button
                ref={submitRef}
                type="submit"
                variant={canStart ? 'default' : 'outline'}
                disabled={runAction.pending || !canStart}
                aria-disabled={runAction.pending || !canStart ? true : undefined}
                title={!hasModel
                  ? 'Configure an AI model provider to start scanning.'
                  : source.kind === 'missing' ? `${SOURCE_REQUIRED_TITLE}.` : undefined}
              >
                {runAction.pending ? 'Starting…' : 'Start run'}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {quickAddModel.sheet}

      <PersonaFormModal
        open={addPersonaOpen}
        onClose={() => setAddPersonaOpen(false)}
        project={project}
        existingPersonas={personas}
        submitLabel="Save & select"
        onCreated={created => {
          setSelectedPersonaIds(prev => prev.includes(created.id) ? prev : [...prev, created.id])
        }}
      />
    </>
  )
}
