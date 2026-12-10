import type { RefObject } from 'react'
import type { PersonaPrivilege, PublicPersona } from '../../domain.ts'
import { cn } from '../../lib/cn.ts'
import type { useAction } from '../common.tsx'
import { Icon } from '../run/icons.tsx'
import { Badge } from '../ui/badge.tsx'
import { Button } from '../ui/button.tsx'
import { DialogFooter } from '../ui/dialog.tsx'
import { Input, NativeSelect } from '../ui/input.tsx'
import {
  AUTH_METHOD_OPTIONS,
  AUTH_MODES,
  STEP_PANEL_MOTION,
  stepPersonaFlow,
} from './persona-form-model.ts'
import type { PersonaStep, UniversalAuthMode, personaSaveGate } from './persona-form-model.ts'

type PersonaActionState = Pick<ReturnType<typeof useAction>, 'pending' | 'error'>

/** Account → Method → Credentials/Capture stepper; completed steps are clickable to go back. */
export function PersonaStepper({
  stepLabels,
  step,
  personaAction,
  goToStep,
}: {
  stepLabels: readonly [string, string, string]
  step: PersonaStep
  personaAction: Pick<PersonaActionState, 'pending'>
  goToStep: (next: PersonaStep) => void
}) {
  return (
    <nav
      aria-label="Test account setup steps"
      className="shrink-0 border-b border-line bg-panel px-4 py-2"
      data-slot="persona-stepper"
    >
      <ol className="m-0 flex list-none items-center gap-1.5 p-0">
        {stepLabels.map((label, index) => {
          const stepNumber = (index + 1) as PersonaStep
          const isCurrent = stepNumber === step
          const isDone = stepNumber < step
          return (
            <li key={label} className="flex min-w-0 items-center gap-1.5">
              {index > 0 && (
                <span
                  aria-hidden="true"
                  className={cn(
                    'h-px w-6 flex-none',
                    isDone || isCurrent ? 'bg-accent-line' : 'bg-line-2',
                  )}
                />
              )}
              <button
                type="button"
                aria-current={isCurrent ? 'step' : undefined}
                disabled={!isDone || personaAction.pending}
                data-state={isCurrent ? 'current' : isDone ? 'complete' : 'upcoming'}
                className={cn(
                  'inline-flex h-7 min-w-0 items-center gap-1.5 whitespace-nowrap rounded-full border-0 bg-transparent px-1.5 text-[12px] font-medium shadow-none active:scale-100 disabled:cursor-default disabled:opacity-100',
                  isCurrent
                    ? 'text-fg'
                    : isDone
                      ? 'cursor-pointer text-fg-muted hover:bg-hover hover:text-fg'
                      : 'text-fg-subtle',
                )}
                onClick={() => goToStep(stepNumber)}
              >
                <span
                  aria-hidden="true"
                  className={cn(
                    'inline-grid size-[18px] flex-none place-items-center rounded-full border text-[10.5px] font-semibold tabular-nums',
                    isCurrent
                      ? 'border-accent bg-accent text-accent-fg'
                      : isDone
                        ? 'border-accent-line bg-accent-soft text-accent'
                        : 'border-line-2 bg-panel text-fg-subtle',
                  )}
                >
                  {isDone ? <Icon name="check" size={10} /> : stepNumber}
                </span>
                <span className="truncate">{label}</span>
              </button>
            </li>
          )
        })}
      </ol>
    </nav>
  )
}

/** Step 1: account label, privilege tier and tenant/org. */
export function PersonaAccountStep({
  stepDirection,
  roleLabelRef,
  roleLabel,
  setRoleLabel,
  privilege,
  setPrivilege,
  tenantRef,
  setTenantRef,
}: {
  stepDirection: 1 | -1
  roleLabelRef: RefObject<HTMLInputElement | null>
  roleLabel: string
  setRoleLabel: (value: string) => void
  privilege: PersonaPrivilege | ''
  setPrivilege: (value: PersonaPrivilege | '') => void
  tenantRef: string
  setTenantRef: (value: string) => void
}) {
  return (
    <div
      data-slot="persona-step-panel"
      data-step="1"
      className={cn(
        STEP_PANEL_MOTION,
        stepDirection > 0 ? 'starting:translate-x-2' : 'starting:-translate-x-2',
      )}
    >
      <div className="grid gap-1.5">
        <div className="grid grid-cols-1 items-start gap-2.5 sm:grid-cols-[minmax(0,1.25fr)_minmax(0,1fr)_minmax(0,1fr)]">
          <label className="grid min-w-0 gap-1.5 text-[12px] font-medium text-fg-muted">
            Account label
            <Input
              ref={roleLabelRef}
              className="w-full min-w-0"
              name="roleLabel"
              required
              maxLength={160}
              placeholder="User A"
              value={roleLabel}
              onChange={e => setRoleLabel(e.target.value)}
            />
          </label>
          <label className="grid min-w-0 gap-1.5 text-[12px] font-medium text-fg-muted">
            Privilege tier
            <NativeSelect
              className="w-full min-w-0"
              name="privilege"
              aria-label="Privilege tier"
              value={privilege}
              onChange={e => setPrivilege(e.target.value as PersonaPrivilege | '')}
            >
              <option value="">Untyped</option>
              <option value="viewer">Viewer</option>
              <option value="member">Member</option>
              <option value="admin">Admin</option>
              <option value="owner">Owner</option>
            </NativeSelect>
          </label>
          <label className="grid min-w-0 gap-1.5 text-[12px] font-medium text-fg-muted">
            Tenant / org
            <Input
              className="w-full min-w-0"
              name="tenantRef"
              maxLength={120}
              autoComplete="off"
              placeholder="e.g. acme"
              value={tenantRef}
              onChange={e => setTenantRef(e.target.value)}
            />
          </label>
        </div>
        <small className="text-[11.5px] font-normal leading-[16px] text-fg-subtle">
          Set a privilege tier and tenant/org: untyped accounts are never used for role-escalation
          or cross-tenant checks. The account label is display-only.
        </small>
      </div>
    </div>
  )
}

/** Step 2: authentication method radiogroup (arrow keys cycle, Enter / double-click continue). */
export function PersonaMethodStep({
  stepDirection,
  authMode,
  selectAuthMode,
  goToStep,
  methodRadioRef,
  editingPersona,
}: {
  stepDirection: 1 | -1
  authMode: UniversalAuthMode
  selectAuthMode: (mode: UniversalAuthMode) => void
  goToStep: (next: PersonaStep) => void
  methodRadioRef: RefObject<HTMLButtonElement | null>
  editingPersona: PublicPersona | null
}) {
  return (
    <div
      data-slot="persona-step-panel"
      data-step="2"
      className={cn(
        STEP_PANEL_MOTION,
        stepDirection > 0 ? 'starting:translate-x-2' : 'starting:-translate-x-2',
      )}
    >
      <div
        className="grid gap-2"
        role="radiogroup"
        aria-label="Authentication mode"
        onKeyDown={event => {
          if (event.key === 'Enter') {
            event.preventDefault()
            goToStep(3)
            return
          }
          const delta =
            event.key === 'ArrowDown' || event.key === 'ArrowRight'
              ? 1
              : event.key === 'ArrowUp' || event.key === 'ArrowLeft'
                ? -1
                : 0
          if (!delta) return
          event.preventDefault()
          const index = AUTH_MODES.indexOf(authMode)
          selectAuthMode(AUTH_MODES[(index + delta + AUTH_MODES.length) % AUTH_MODES.length]!)
          requestAnimationFrame(() => methodRadioRef.current?.focus())
        }}
      >
        <span className="text-[12px] font-medium text-fg-muted">
          How should Kovo sign in as this account?
        </span>
        {AUTH_METHOD_OPTIONS.map(option => {
          const checked = authMode === option.mode
          return (
            <button
              key={option.mode}
              ref={checked ? methodRadioRef : undefined}
              type="button"
              role="radio"
              aria-checked={checked}
              tabIndex={checked ? 0 : -1}
              data-slot="auth-method-row"
              onClick={() => selectAuthMode(option.mode)}
              onDoubleClick={() => goToStep(3)}
              className={cn(
                'flex h-auto min-h-[56px] w-full min-w-0 cursor-pointer items-center gap-3 whitespace-normal rounded-[9px] border px-3 py-2 text-left font-normal shadow-none transition-colors active:scale-100',
                checked
                  ? 'border-accent-line bg-accent-soft text-fg hover:bg-accent-soft'
                  : 'border-line-2 bg-panel text-fg hover:border-line-strong hover:bg-hover',
              )}
            >
              <span
                aria-hidden="true"
                className={cn(
                  'inline-grid size-4 flex-none place-items-center rounded-full border',
                  checked ? 'border-accent bg-accent' : 'border-line-strong bg-panel',
                )}
              >
                <span
                  className={cn('size-1.5 rounded-full', checked ? 'bg-panel' : 'bg-transparent')}
                />
              </span>
              <span className="flex min-w-0 flex-1 flex-col gap-0.5">
                <span className="flex min-w-0 flex-wrap items-center gap-1.5">
                  <span className="text-[12.5px] font-semibold leading-[17px] text-fg">
                    {option.label}
                  </span>
                  {option.badge && (
                    <Badge variant="accent" className="h-[18px] px-1.5 text-[10.5px]">
                      {option.badge}
                    </Badge>
                  )}
                </span>
                <span className="text-[11.5px] leading-[16px] text-fg-muted">{option.desc}</span>
              </span>
            </button>
          )
        })}
        <small className="text-[11.5px] font-normal text-fg-subtle">
          {editingPersona
            ? 'Changing the method replaces the saved sign-in on save.'
            : 'Kovo remembers your choice for the next test account. Press Enter to continue.'}
        </small>
      </div>
    </div>
  )
}

/** Footer: submit error, save-gate note, Cancel/Back and Continue/Save actions. */
export function PersonaFormFooter({
  personaAction,
  submitErrorRef,
  step,
  saveGate,
  cancelActiveCaptureSession,
  onClose,
  goToStep,
  editingPersona,
  submitLabel,
}: {
  personaAction: PersonaActionState
  submitErrorRef: RefObject<HTMLParagraphElement | null>
  step: PersonaStep
  saveGate: ReturnType<typeof personaSaveGate>
  cancelActiveCaptureSession: () => Promise<void>
  onClose: () => void
  goToStep: (next: PersonaStep) => void
  editingPersona: PublicPersona | null
  submitLabel: string
}) {
  return (
    <DialogFooter className="shrink-0 flex-wrap items-center justify-between gap-2.5 px-4 py-2.5">
      {personaAction.error && (
        <p
          ref={submitErrorRef}
          role="alert"
          tabIndex={-1}
          data-slot="submit-error"
          className="form-error m-0 max-h-24 basis-full overflow-y-auto text-[12px] outline-none [overflow-wrap:anywhere]"
        >
          {personaAction.error}
        </p>
      )}
      <span
        id="persona-save-gate"
        className={cn(
          'min-w-0 flex-1 truncate text-[12px]',
          step === 3 && !saveGate.allowed ? 'text-warn-text' : 'text-fg-subtle',
        )}
        data-slot="persona-footer-note"
        title={step === 3 && !saveGate.allowed ? saveGate.reason : undefined}
      >
        {step === 3 && !saveGate.allowed
          ? saveGate.reason
          : 'Credentials stay encrypted on your machine and are never sent to AI models.'}
      </span>
      <div className="flex shrink-0 items-center gap-2">
        {step === 1 ? (
          <Button
            type="button"
            variant="ghost"
            disabled={personaAction.pending}
            onClick={() => {
              void cancelActiveCaptureSession()
              onClose()
            }}
          >
            Cancel
          </Button>
        ) : (
          <Button
            type="button"
            variant="outline"
            disabled={personaAction.pending}
            onClick={() => goToStep(stepPersonaFlow(step, -1))}
          >
            <Icon name="arrowL" size={13} />
            Back
          </Button>
        )}
        {step < 3 ? (
          <Button key="continue" type="submit" variant="default" disabled={personaAction.pending}>
            Continue
            <Icon name="arrowR" size={13} />
          </Button>
        ) : (
          <Button
            key="save"
            type="submit"
            variant="default"
            disabled={personaAction.pending || !saveGate.allowed}
            aria-describedby={!saveGate.allowed ? 'persona-save-gate' : undefined}
          >
            {personaAction.pending ? 'Saving…' : editingPersona ? 'Save changes' : submitLabel}
          </Button>
        )}
      </div>
    </DialogFooter>
  )
}
