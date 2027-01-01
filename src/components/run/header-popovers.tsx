// Run header popovers: budget/rate limit, scope hosts, goal revision and the "More telemetry" sheet, plus the pure budget-command builder they share.
// RunHeader (header.tsx) owns which popover is open; each popover reads the run via `useRun()`.
import { useState } from 'react'
import type { FormEvent, ReactNode } from 'react'
import { maxBudgetRequests, maxRpsPerOriginCeiling } from '../../domain.ts'
import { isRunEditable } from '../../shared/run-status.ts'
import { capabilityTierMeta, runModeMeta, runModeOf } from '../run-state.ts'
import { useRun, useRunModel } from './data.tsx'
import type { Command } from './data.tsx'
import { HostLabel } from './display.tsx'
import { fmtFullDateTime, fmtN, fmtUsd, host, plural } from './format.ts'
import { TierBars } from './glyphs.tsx'
import { runStatusLabel } from './meta.ts'
import type { RiskTier } from './meta.ts'
import { Num } from './num.tsx'
import { cn, runBtn, RW } from './tw.ts'

/** Build a `raise_budget` command omitting unchanged budget fields so RPS-only edits succeed near cap. */
export function buildBudgetCommand(
  run: {
    status: string
    budgetUsd: number
    spentUsd: number
    budgetRequests: number
    spentRequests: number
    maxRpsPerOrigin: number
  },
  draft: { usd: number; unlimited: boolean; cap: number; rps: number },
): Extract<Command, { action: 'raise_budget' }> | null {
  const usdChanged = draft.usd !== run.budgetUsd
  const nextBudgetRequests = draft.unlimited
    ? 0
    : Math.min(maxBudgetRequests, Math.round(draft.cap))
  const reqChanged = nextBudgetRequests !== run.budgetRequests
  const clampedRps = Math.min(maxRpsPerOriginCeiling, Math.max(1, Math.round(draft.rps)))
  const rpsChanged = clampedRps !== run.maxRpsPerOrigin
  const isBudgetPaused = run.status === 'budget_paused'
  if (!usdChanged && !reqChanged && !rpsChanged && !isBudgetPaused) return null
  const cmd: Extract<Command, { action: 'raise_budget' }> = {
    action: 'raise_budget',
    resume: isBudgetPaused,
  }
  if (usdChanged || (isBudgetPaused && run.spentUsd >= run.budgetUsd)) {
    cmd.budgetUsd = draft.usd
  }
  if (
    reqChanged ||
    (isBudgetPaused && run.budgetRequests > 0 && run.spentRequests >= run.budgetRequests)
  ) {
    cmd.budgetRequests = draft.unlimited ? 0 : Math.max(run.spentRequests + 1, nextBudgetRequests)
  }
  if (rpsChanged) {
    cmd.maxRpsPerOrigin = clampedRps
  }
  return cmd
}

export type Popover = 'menu' | 'budget' | 'scope' | 'goal' | 'telemetry' | null

function PopShell({
  title,
  sub,
  children,
  footer,
}: {
  title: ReactNode
  sub?: ReactNode
  children: ReactNode
  footer?: ReactNode
}) {
  return (
    <div
      className="absolute right-0 top-8 z-[31] w-[340px] max-w-[calc(100vw-24px)] origin-top-right overflow-hidden rounded-card bg-raise shadow-popover"
      role="dialog"
      aria-label={typeof title === 'string' ? title : undefined}
    >
      <div className="flex items-center gap-2 border-b border-line px-3.5 pb-[9px] pt-[11px] font-medium text-fg">
        {title}
        {sub != null && (
          <span className="ml-auto text-[12px] font-normal tabular-nums text-fg-subtle">{sub}</span>
        )}
      </div>
      <div className="flex max-h-[60vh] flex-col gap-2.5 overflow-auto px-3.5 pb-3 pt-2.5 [&_p]:m-0 [&_p]:text-[12px] [&_p]:leading-[18px] [&_p]:text-fg-subtle">
        {children}
      </div>
      {footer && (
        <div className="flex items-center justify-end gap-1.5 border-t border-line bg-sunk px-3 py-[9px]">
          {footer}
        </div>
      )}
    </div>
  )
}

/** Secondary run telemetry that does not earn a fixed KPI slot. */
export function TelemetryPopover({ onOpen }: { onOpen: (p: Popover) => void }) {
  const { detail } = useRun()
  const model = useRunModel()
  const r = detail.run
  const mode = runModeMeta[runModeOf(r)]
  const row = (label: string, value: ReactNode, title?: string) => (
    <>
      <dt className="text-fg-subtle">{label}</dt>
      <dd className="m-0 min-w-0 truncate text-right text-fg" title={title}>
        {value}
      </dd>
    </>
  )
  const link = (label: string, to: Popover) => (
    <button
      type="button"
      className={runBtn({ variant: 'link', size: 'none' })}
      onClick={() => onOpen(to)}
    >
      {label}
    </button>
  )
  return (
    <PopShell title="More telemetry" sub={mode.label}>
      <dl
        className="m-0 grid grid-cols-[auto_minmax(0,1fr)] items-center gap-x-4 gap-y-1.5 text-[12px]"
        data-testid="more-telemetry"
      >
        {row('Tokens', <Num value={r.spentTokens} kind="tokens" />)}
        {row('Turns', <Num value={r.turnsUsed} kind="turns" />)}
        {row('Mode', mode.label, capabilityTierMeta[r.capabilityTier].name)}
        {row('Scope', link(plural(model.scopeOrigins.length, 'host'), 'scope'))}
        {row('Rate limit', <Num value={r.maxRpsPerOrigin} kind="count" unit="req/s per origin" />)}
        {row('Started', <span suppressHydrationWarning>{fmtFullDateTime(r.createdAt)}</span>)}
      </dl>
    </PopShell>
  )
}

export function BudgetPopover({ onClose }: { onClose: () => void }) {
  const { detail, send, pending } = useRun()
  const r = detail.run
  const editable = isRunEditable(detail.activity ?? r.status)
  const [usd, setUsd] = useState(
    r.status === 'budget_paused'
      ? Math.min(500, Math.max(r.budgetUsd + 10, Math.ceil(r.spentUsd + 10)))
      : r.budgetUsd,
  )
  const [rps, setRps] = useState(() => Math.min(r.maxRpsPerOrigin, maxRpsPerOriginCeiling))
  const [unlimited, setUnlimited] = useState(r.budgetRequests === 0)
  const [cap, setCap] = useState(
    r.budgetRequests > 0 ? r.budgetRequests : Math.max(r.spentRequests + 1000, 2500),
  )
  const [err, setErr] = useState('')
  const usdChanged = usd !== r.budgetUsd
  const nextBudgetRequests = unlimited ? 0 : Math.min(maxBudgetRequests, Math.round(cap))
  const reqChanged = nextBudgetRequests !== r.budgetRequests
  const minUsd =
    r.status === 'budget_paused' || usdChanged
      ? Math.max(0.1, Number((r.spentUsd + 0.01).toFixed(2)))
      : Math.max(0.1, Math.min(r.budgetUsd, Number((r.spentUsd + 0.01).toFixed(2))))
  const minReqCap =
    r.status === 'budget_paused' || reqChanged
      ? r.spentRequests + 1
      : Math.min(r.budgetRequests || 1, r.spentRequests + 1)
  const submit = (e: FormEvent) => {
    e.preventDefault()
    const cmd = buildBudgetCommand(r, { usd, unlimited, cap, rps })
    if (!cmd) {
      onClose()
      return
    }
    setErr('')
    send(cmd).then(onClose, (x: unknown) =>
      setErr(x instanceof Error ? x.message : 'Could not update the budget'),
    )
  }
  return (
    <form onSubmit={submit}>
      <PopShell
        title="Budget and rate limit"
        sub={editable ? 'Applies live' : runStatusLabel(r.status)}
        footer={
          <>
            {err && <span className="mr-auto text-[12px] text-danger">{err}</span>}
            <button type="button" className={runBtn({ variant: 'ghost' })} onClick={onClose}>
              Cancel
            </button>
            {editable && (
              <button
                type="submit"
                className={runBtn({ variant: 'primary' })}
                disabled={pending > 0}
              >
                {r.status === 'budget_paused' ? 'Update and resume' : 'Update'}
              </button>
            )}
          </>
        }
      >
        <p>
          Spent {fmtUsd(r.spentUsd)} · {fmtN(r.spentRequests)} requests · {fmtN(r.turnsUsed)} turns.
          Changes apply without restarting workers.
        </p>
        <label className="flex flex-col gap-1 text-[12px] text-fg-muted">
          <span className="flex items-center gap-1.5">Spend cap (USD)</span>
          <input
            className={cn(RW.fieldInput, 'num')}
            type="number"
            min={minUsd}
            max={500}
            step="any"
            disabled={!editable}
            value={usd}
            onChange={e => setUsd(Number(e.target.value))}
          />
        </label>
        <label className="flex flex-col gap-1 text-[12px] text-fg-muted">
          <span className="flex items-center gap-1.5">
            Rate limit<span className="num ml-auto text-fg-subtle">{rps} req/s per origin</span>
          </span>
          <input
            className="w-full accent-[var(--accent)]"
            type="range"
            min={1}
            max={maxRpsPerOriginCeiling}
            step={1}
            disabled={!editable}
            value={rps}
            onChange={e => setRps(Number(e.target.value))}
          />
        </label>
        <label className="flex cursor-pointer select-none items-center gap-2 text-[12.5px] text-fg-muted">
          <input
            className="m-0 size-[13px] accent-[var(--accent)]"
            type="checkbox"
            checked={unlimited}
            disabled={!editable}
            onChange={e => setUnlimited(e.target.checked)}
          />
          No request cap
        </label>
        {!unlimited && (
          <label className="flex flex-col gap-1 text-[12px] text-fg-muted">
            <span className="flex items-center gap-1.5">Request cap</span>
            <input
              className={cn(RW.fieldInput, 'num')}
              type="number"
              min={minReqCap}
              max={maxBudgetRequests}
              step={1}
              disabled={!editable}
              value={cap}
              onChange={e => setCap(Number(e.target.value))}
            />
          </label>
        )}
      </PopShell>
    </form>
  )
}

export function ScopePopover({ onClose }: { onClose: () => void }) {
  const { detail } = useRun()
  const model = useRunModel()
  const r = detail.run
  return (
    <PopShell
      title="Scope"
      sub={`${plural(model.scopeOrigins.length, 'host')} · revision ${r.scopeRevision}`}
      footer={
        <button type="button" className={runBtn({ variant: 'ghost' })} onClick={onClose}>
          Close
        </button>
      }
    >
      <p>
        {capabilityTierMeta[r.capabilityTier].name}. {capabilityTierMeta[r.capabilityTier].summary}
      </p>
      <div className="-mx-1.5 flex flex-col font-mono">
        {model.scopeOrigins.map(o => {
          const t = model.risk.get(o)
          return (
            <div
              key={o}
              className="flex h-[26px] items-center gap-2 rounded-[5px] px-1.5 text-[12px] text-fg-muted hover:bg-hover"
              title={o}
            >
              <HostLabel host={host(o)} max={36} quiet className="min-w-0" />
              {t && <TierBars tier={t.riskTier as RiskTier} className="ml-auto" />}
            </div>
          )
        })}
      </div>
    </PopShell>
  )
}

export function GoalPopover({ onClose }: { onClose: () => void }) {
  const { detail, send, pending } = useRun()
  const [goal, setGoal] = useState(detail.run.goal)
  const [err, setErr] = useState('')
  return (
    <form
      onSubmit={e => {
        e.preventDefault()
        send({ action: 'revise', goal }).then(onClose, (x: unknown) =>
          setErr(x instanceof Error ? x.message : 'Could not revise the goal'),
        )
      }}
    >
      <PopShell
        title="Revise goal"
        sub={`Revision ${detail.run.goalRevision}`}
        footer={
          <>
            {err && <span className="mr-auto text-[12px] text-danger">{err}</span>}
            <button type="button" className={runBtn({ variant: 'ghost' })} onClick={onClose}>
              Cancel
            </button>
            <button
              type="submit"
              className={runBtn({ variant: 'primary' })}
              disabled={pending > 0 || !goal.trim() || goal === detail.run.goal}
            >
              Save goal
            </button>
          </>
        }
      >
        <p>The coordinator replans from the revised goal; earlier workers stay in the history.</p>
        <textarea
          className={RW.fieldTextarea}
          rows={6}
          maxLength={8000}
          value={goal}
          onChange={e => setGoal(e.target.value)}
          autoFocus
          aria-label="Goal"
        />
      </PopShell>
    </form>
  )
}
