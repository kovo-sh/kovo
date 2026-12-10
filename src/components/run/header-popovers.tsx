// Run header popovers: budget/rate limit, approval policy, approval leases, scope hosts, goal
// revision and the "More telemetry" sheet, plus the pure budget-command builder they share.
// RunHeader (header.tsx) owns which popover is open; each popover reads the run via `useRun()`.
import { useState } from 'react'
import type { FormEvent, ReactNode } from 'react'
import {
  approvalPolicies,
  isHostNonDestructiveLease,
  MAX_APPROVAL_LEASE_USES,
  maxBudgetRequests,
  maxRpsPerOriginCeiling,
} from '../../domain.ts'
import type { ApprovalPolicy } from '../../domain.ts'
import { isRunEditable } from '../../shared/run-status.ts'
import { approvalPolicyMeta, capabilityTierMeta, runModeMeta, runModeOf } from '../run-state.ts'
import { useRun, useRunModel } from './data.tsx'
import type { Command } from './data.tsx'
import { HostLabel, Tag } from './display.tsx'
import { fmtFullDateTime, fmtN, fmtTime, fmtUsd, host, plural } from './format.ts'
import { TierBars } from './glyphs.tsx'
import { Icon } from './icons.tsx'
import { runStatusLabel } from './meta.ts'
import type { RiskTier } from './meta.ts'
import { Num } from './num.tsx'
import { useToast } from './toast.tsx'
import { cn, runBtn, RW } from './tw.ts'

export const PUBLIC_MAX_RPS_CAP = 20

/** Live RPS slider ceiling: polite cap (20) on public targets, 100 on local-lab. */
export function effectiveRpsCap(environment: string): number {
  return environment === 'local-lab' ? maxRpsPerOriginCeiling : PUBLIC_MAX_RPS_CAP
}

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
  rpsMax: number,
): Extract<Command, { action: 'raise_budget' }> | null {
  const usdChanged = draft.usd !== run.budgetUsd
  const nextBudgetRequests = draft.unlimited
    ? 0
    : Math.min(maxBudgetRequests, Math.round(draft.cap))
  const reqChanged = nextBudgetRequests !== run.budgetRequests
  const clampedRps = Math.min(rpsMax, Math.max(1, Math.round(draft.rps)))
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

export type Popover =
  | 'menu'
  | 'budget'
  | 'policy'
  | 'leases'
  | 'scope'
  | 'goal'
  | 'telemetry'
  | null

export function deriveActiveLeaseGrants(
  detail: ReturnType<typeof useRun>['detail'],
  now = Date.now(),
) {
  const r = detail.run
  const activeLeases = (detail.approvalLeases ?? []).filter(
    lease =>
      lease.status === 'active' &&
      lease.scopeRevision === r.scopeRevision &&
      lease.expiresAt !== null &&
      lease.expiresAt > now &&
      (lease.maxUses === null || lease.uses < lease.maxUses),
  )
  return { activeLeases, totalGrants: activeLeases.length }
}

function PopShell({
  title,
  sub,
  children,
  footer,
  wide = false,
}: {
  title: ReactNode
  sub?: ReactNode
  children: ReactNode
  footer?: ReactNode
  wide?: boolean
}) {
  return (
    <div
      className={cn(
        'absolute right-0 top-8 z-[31] max-w-[calc(100vw-24px)] origin-top-right overflow-hidden rounded-card bg-raise shadow-popover',
        wide ? 'w-[388px]' : 'w-[340px]',
      )}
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
export function TelemetryPopover({
  totalGrants,
  onOpen,
}: {
  totalGrants: number
  onOpen: (p: Popover) => void
}) {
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
        {row(
          'Mode',
          mode.label,
          `${capabilityTierMeta[r.capabilityTier].name} · ${approvalPolicyMeta[r.approvalPolicy ?? 'auto_review'].label}`,
        )}
        {row('Scope', link(plural(model.scopeOrigins.length, 'host'), 'scope'))}
        {row('Rate limit', <Num value={r.maxRpsPerOrigin} kind="count" unit="req/s per origin" />)}
        {row(
          'Approval leases',
          totalGrants > 0 ? (
            link(`${fmtN(totalGrants)} active`, 'leases')
          ) : (
            <span className="text-fg-subtle">None</span>
          ),
        )}
        {row('Started', <span suppressHydrationWarning>{fmtFullDateTime(r.createdAt)}</span>)}
      </dl>
    </PopShell>
  )
}

export function BudgetPopover({ onClose }: { onClose: () => void }) {
  const { detail, send, pending } = useRun()
  const r = detail.run
  const editable = isRunEditable(detail.activity ?? r.status)
  const isLocalLab = detail.project.environment === 'local-lab'
  const rpsMax = effectiveRpsCap(detail.project.environment)
  const [usd, setUsd] = useState(
    r.status === 'budget_paused'
      ? Math.min(500, Math.max(r.budgetUsd + 10, Math.ceil(r.spentUsd + 10)))
      : r.budgetUsd,
  )
  const [rps, setRps] = useState(() => Math.min(r.maxRpsPerOrigin, rpsMax))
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
    const cmd = buildBudgetCommand(r, { usd, unlimited, cap, rps }, rpsMax)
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
            max={rpsMax}
            step={1}
            disabled={!editable}
            value={rps}
            onChange={e => setRps(Number(e.target.value))}
          />
          {!isLocalLab && (
            <span className="text-[11px] text-fg-subtle">
              Public targets are capped at {PUBLIC_MAX_RPS_CAP} req/s per origin.
            </span>
          )}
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

function LeasesList({ onError }: { onError: (msg: string) => void }) {
  const { detail, send, pending, now } = useRun()
  const toast = useToast()
  const r = detail.run
  const editable = isRunEditable(detail.activity ?? r.status)
  const { activeLeases } = deriveActiveLeaseGrants(detail, now)

  if (!activeLeases.length) {
    return <p>No active approval leases in this scope revision.</p>
  }

  const rowCls = 'flex items-center gap-2 rounded-[7px] border border-line bg-sunk px-2.5 py-2'
  const badgeCls = 'rounded bg-panel px-1 py-0.5 text-[10.5px] font-semibold'
  const prefixTag = (
    <span className="rounded bg-panel px-1 py-0.5 font-sans text-[10px] font-medium text-fg-subtle">
      Prefix
    </span>
  )

  return (
    <div className="flex flex-col gap-1.5" data-testid="approval-leases-list">
      {activeLeases.map(lease => {
        const hostLease = isHostNonDestructiveLease(lease)
        const prefixLease = !hostLease && lease.leaseScope === 'prefix'
        const useLabel =
          lease.maxUses != null ? `${lease.uses}/${lease.maxUses} uses` : plural(lease.uses, 'use')
        const personaLabel = lease.crossPersona
          ? 'Cross-persona'
          : lease.personaHandle
            ? `@${lease.personaHandle}`
            : null
        const atMaxUses = lease.uses >= MAX_APPROVAL_LEASE_USES
        const meta = [
          hostLease
            ? 'Host (POST/PUT/PATCH · no DELETE/high-risk)'
            : prefixLease
              ? 'Prefix lease'
              : null,
          lease.expiresAt ? `Expires ${fmtTime(lease.expiresAt)}` : 'No expiry',
          useLabel,
          personaLabel,
        ]
          .filter(Boolean)
          .join(' · ')
        const leaseLabel = hostLease
          ? `host lease for ${host(lease.origin)}`
          : `${lease.method} ${lease.routePattern}`
        return (
          <div
            key={lease.id}
            className={rowCls}
            data-lease-scope={
              lease.leaseScope ??
              (hostLease ? 'host_nondestructive' : prefixLease ? 'prefix' : 'route')
            }
          >
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-1.5 font-mono text-[11.5px] text-fg">
                {hostLease ? (
                  <span className="rounded bg-accent-soft px-1.5 py-0.5 text-[10px] font-semibold text-accent">
                    HOST
                  </span>
                ) : (
                  <span className={badgeCls}>{lease.method}</span>
                )}
                {prefixLease && prefixTag}
                <span
                  className="truncate"
                  title={
                    hostLease
                      ? `${lease.origin} — non-destructive POST/PUT/PATCH only`
                      : `${lease.origin}${lease.routePattern}`
                  }
                >
                  {hostLease ? host(lease.origin) : `${host(lease.origin)}${lease.routePattern}`}
                </span>
              </div>
              <div className="mt-0.5 text-[11px] leading-[15px] text-fg-subtle">{meta}</div>
            </div>
            <div className="flex flex-none items-center gap-1">
              {editable && (
                <button
                  type="button"
                  className={runBtn({ variant: 'ghost', size: 'xs' })}
                  disabled={pending > 0 || atMaxUses}
                  title={
                    atMaxUses
                      ? `Reached cap (${MAX_APPROVAL_LEASE_USES} uses)`
                      : 'Extend lease by +30m and add uses'
                  }
                  aria-label={`Extend ${leaseLabel}`}
                  onClick={() => {
                    onError('')
                    void send({ action: 'extend_approval_lease', leaseId: lease.id }).then(
                      () => toast.show('Approval lease extended (+30m)'),
                      (x: unknown) =>
                        onError(x instanceof Error ? x.message : 'Could not extend the lease'),
                    )
                  }}
                >
                  Extend
                </button>
              )}
              <button
                type="button"
                className={runBtn({ variant: 'ghost', size: 'xs' })}
                disabled={pending > 0}
                aria-label={`Revoke ${leaseLabel}`}
                onClick={() => {
                  onError('')
                  void send({ action: 'revoke_approval_lease', leaseId: lease.id }).then(
                    () => toast.show('Approval lease revoked'),
                    (x: unknown) =>
                      onError(x instanceof Error ? x.message : 'Could not revoke the lease'),
                  )
                }}
              >
                Revoke
              </button>
            </div>
          </div>
        )
      })}
    </div>
  )
}

export function LeasesPopover({ onClose }: { onClose: () => void }) {
  const { detail, now } = useRun()
  const r = detail.run
  const { totalGrants } = deriveActiveLeaseGrants(detail, now)
  const [err, setErr] = useState('')

  return (
    <PopShell
      title="Approval leases"
      sub={totalGrants > 0 ? `${totalGrants} active` : 'None'}
      wide
      footer={
        <>
          {err && <span className="mr-auto text-[12px] text-danger">{err}</span>}
          <button type="button" className={runBtn({ variant: 'ghost' })} onClick={onClose}>
            Close
          </button>
        </>
      }
    >
      <p>
        Bounded route, prefix, and host-level write leases granted in scope revision{' '}
        {r.scopeRevision}. Extend adds +30m and additional uses; revoking requires approval again.
      </p>
      <LeasesList onError={setErr} />
    </PopShell>
  )
}

export function PolicyPopover({ onClose }: { onClose: () => void }) {
  const { detail, send, pending, now } = useRun()
  const r = detail.run
  const current: ApprovalPolicy = r.approvalPolicy ?? 'auto_review'
  const editable = isRunEditable(detail.activity ?? r.status)
  const { totalGrants } = deriveActiveLeaseGrants(detail, now)
  const [err, setErr] = useState('')
  return (
    <PopShell
      title="Approval policy"
      sub={editable ? 'Switches live' : runStatusLabel(r.status)}
      wide={totalGrants > 0}
      footer={err ? <span className="mr-auto text-[12px] text-danger">{err}</span> : undefined}
    >
      {approvalPolicies.map(p => {
        const m = approvalPolicyMeta[p]
        const on = p === current
        return (
          <button
            key={p}
            type="button"
            className={cn(
              'flex h-auto w-full cursor-pointer flex-col gap-0.5 whitespace-normal rounded-[7px] border-0 px-2.5 py-2 text-left font-sans transition-[background-color,box-shadow] duration-[var(--d1)] disabled:cursor-default disabled:opacity-50',
              on
                ? 'bg-accent-soft shadow-[inset_0_0_0_1.5px_var(--accent-line)] hover:bg-accent-soft'
                : 'bg-transparent shadow-[inset_0_0_0_1px_var(--line)] hover:bg-hover',
            )}
            disabled={!editable || pending > 0 || on}
            onClick={() =>
              send({ action: 'set_approval_policy', approvalPolicy: p }).then(
                onClose,
                (x: unknown) =>
                  setErr(x instanceof Error ? x.message : 'Could not switch the policy'),
              )
            }
          >
            <b className="flex w-full items-center gap-1.5 text-[12.5px] font-medium text-fg">
              {m.optionLabel}
              {on && (
                <Tag tone="accent" className="ml-auto">
                  Active
                </Tag>
              )}
            </b>
            <small className="text-[11.5px] font-normal leading-4 text-fg-subtle">
              {m.summary}
            </small>
          </button>
        )
      })}
      {totalGrants > 0 && (
        <div className="mt-1 border-t border-line pt-2.5">
          <div className="mb-1.5 flex items-center justify-between text-[11.5px] font-medium text-fg-muted">
            <span>Active leases</span>
            <span className="num text-fg-subtle">{totalGrants}</span>
          </div>
          <LeasesList onError={setErr} />
        </div>
      )}
    </PopShell>
  )
}

export function ScopePopover({ onClose, onEdit }: { onClose: () => void; onEdit: () => void }) {
  const { detail } = useRun()
  const model = useRunModel()
  const r = detail.run
  return (
    <PopShell
      title="Scope"
      sub={`${plural(model.scopeOrigins.length, 'host')} · revision ${r.scopeRevision}`}
      footer={
        <>
          <button type="button" className={runBtn({ variant: 'ghost' })} onClick={onClose}>
            Close
          </button>
          {r.phase !== 'consent' && (
            <button type="button" className={runBtn()} onClick={onEdit}>
              <Icon name="edit" />
              {r.status === 'waiting' ? 'Review scope' : 'Edit scope'}
            </button>
          )}
        </>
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
