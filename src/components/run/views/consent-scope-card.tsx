// Scope card shared by the consent sheet and the header's "Edit scope" dialog (`consent.tsx`).
import { Link } from '@tanstack/react-router'
import { useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import { maxBudgetRequests, maxRpsPerOriginCeiling, maxScopeHosts } from '../../../domain.ts'
import type { ApprovalPolicy, CapabilityTier } from '../../../domain.ts'
import { approvalPolicyMeta, capabilityTierMeta, runModeMeta } from '../../run-state.ts'
import { DialogTitle } from '../../ui/dialog.tsx'
import { useRun } from '../data.tsx'
import { fmtN, fmtUsd, host, plural } from '../format.ts'
import { Icon } from '../icons.tsx'
import { cn, runBtn, RW } from '../tw.ts'
import {
  defaultScopeAssetIds,
  draftScanMode,
  isSubdomainDiscoveryActive,
  MAX_AUTO_SELECT_HOSTS,
  PUBLIC_MAX_RPS_CAP,
  shouldShowZeroPersonaWarning,
  useScopeModel,
} from './consent-scope-model.ts'
import type { Draft, ScanModeKey } from './consent-scope-model.ts'

const LARGE_HOST_FILTER_THRESHOLD = 8
export const CHK = 'm-0 size-[13px] accent-[var(--accent)]'
const NUM_PILL =
  'inline-flex items-center gap-1 rounded-[5px] bg-panel px-1.5 py-[2px] shadow-hairline'
const NUM_IN =
  'num border-0 bg-transparent p-0 font-sans text-[12px] font-medium text-fg outline-none'

// Option text is the long form of the canonical run mode (`runModeMeta[key].scanLabel`).
const SCAN_MODE_OPTIONS: readonly { key: ScanModeKey; label: string; summary: string }[] = [
  { key: 'passive', label: 'Passive Scan', summary: runModeMeta.passive.summary },
  { key: 'supervised', label: 'Supervised Scan', summary: runModeMeta.supervised.summary },
  { key: 'autonomous', label: 'Autonomous Scan', summary: runModeMeta.autonomous.summary },
]

/**
 * The scope card: compact read-only-styled scan config KV bar, target domains & subdomains
 * checklist (with live discovery banner & search/quick-select bar), bind test accounts section,
 * and a footer with the primary action.
 */
export function ScopeCard({
  editing,
  draft,
  setDraft,
  onHostsTouched,
  footer,
  inDialog = false,
  scopeOnly = false,
}: {
  editing: boolean
  draft: Draft
  setDraft: (fn: (d: Draft) => Draft) => void
  onHostsTouched?: () => void
  footer?: ReactNode
  inDialog?: boolean
  scopeOnly?: boolean
}) {
  const { detail, events } = useRun()
  const rpsMax =
    detail.project.environment === 'local-lab' ? maxRpsPerOriginCeiling : PUBLIC_MAX_RPS_CAP
  const { discovery, hosts, includeSubdomainOrigins } = useScopeModel()
  const [hostQuery, setHostQuery] = useState('')
  const [editingBudget, setEditingBudget] = useState(false)
  const discoveringSubdomains = isSubdomainDiscoveryActive(
    detail.run.phase,
    detail.subdomainDiscoveryPending,
    events,
  )
  const selected = new Set(draft.assetIds)
  const shownHosts = editing || discovery ? hosts : hosts.filter(h => selected.has(h.id))
  const canEditConfig = editing && !discovery
  const scanMode = draftScanMode(draft)

  const trimmedQuery = hostQuery.trim().toLowerCase()
  const filteredHosts = useMemo(() => {
    if (!trimmedQuery) return hosts
    return hosts.filter(
      h =>
        host(h.origin).toLowerCase().includes(trimmedQuery) ||
        h.origin.toLowerCase().includes(trimmedQuery) ||
        h.source.toLowerCase().includes(trimmedQuery) ||
        (h.externalCname ?? '').toLowerCase().includes(trimmedQuery),
    )
  }, [hosts, trimmedQuery])

  const setScanMode = (nextMode: ScanModeKey) => {
    setDraft(d => {
      if (nextMode === 'passive') {
        return {
          ...d,
          capabilityTier: d.approvedPersonaIds.length > 0 ? 2 : 1,
          approvalPolicy: 'auto_review',
        }
      }
      if (nextMode === 'supervised') {
        return {
          ...d,
          capabilityTier: 3,
          approvalPolicy: d.approvalPolicy === 'strict' ? 'strict' : 'auto_review',
        }
      }
      return {
        ...d,
        capabilityTier: 3,
        approvalPolicy: 'yolo',
      }
    })
  }

  const selectHighSignal = () => {
    onHostsTouched?.()
    const ranked = defaultScopeAssetIds(
      { scopeRevision: 0, approved: [], candidates: detail.run.candidates },
      [],
      {
        includeSubdomainOrigins:
          includeSubdomainOrigins.length > 0 ? includeSubdomainOrigins : detail.project.seeds,
        maxAutoSelect: MAX_AUTO_SELECT_HOSTS,
        serverRecommendedIds: detail.highSignalScopeAssetIds,
        approvedOrigins: detail.project.defaultScope,
        personaOrigins: detail.scopePersonaOrigins,
      },
    )
    setDraft(d => ({ ...d, assetIds: ranked }))
  }

  const selectAllFirstParty = () => {
    onHostsTouched?.()
    setDraft(d => ({
      ...d,
      assetIds: hosts
        .filter(h => !h.thirdParty)
        .slice(0, maxScopeHosts)
        .map(h => h.id),
    }))
  }

  const selectNone = () => {
    onHostsTouched?.()
    setDraft(d => ({ ...d, assetIds: [] }))
  }

  const toggleHost = (hostId: string, checked: boolean) => {
    onHostsTouched?.()
    setDraft(d => ({
      ...d,
      assetIds: checked
        ? d.assetIds.includes(hostId)
          ? d.assetIds
          : [...d.assetIds, hostId]
        : d.assetIds.filter(x => x !== hostId),
    }))
  }

  const togglePersona = (personaId: string, checked: boolean) => {
    setDraft(d => {
      const nextPersonas = checked
        ? d.approvedPersonaIds.includes(personaId)
          ? d.approvedPersonaIds
          : [...d.approvedPersonaIds, personaId]
        : d.approvedPersonaIds.filter(x => x !== personaId)
      const nextTier: CapabilityTier =
        d.capabilityTier === 0 ? 0 : d.capabilityTier === 3 ? 3 : nextPersonas.length > 0 ? 2 : 1
      return { ...d, approvedPersonaIds: nextPersonas, capabilityTier: nextTier }
    })
  }

  const modeSummary =
    scanMode === 'passive'
      ? capabilityTierMeta[draft.capabilityTier].summary
      : scanMode === 'supervised'
        ? approvalPolicyMeta[draft.approvalPolicy === 'strict' ? 'strict' : 'auto_review'].summary
        : approvalPolicyMeta.yolo.summary

  const quickBtns = (
    <>
      <button
        type="button"
        className={runBtn({ variant: 'ghost', size: 'xs' })}
        onClick={selectHighSignal}
      >
        High-signal
      </button>
      <button
        type="button"
        className={runBtn({ variant: 'ghost', size: 'xs' })}
        onClick={selectAllFirstParty}
      >
        All first-party
      </button>
      <button
        type="button"
        className={runBtn({ variant: 'ghost', size: 'xs' })}
        onClick={selectNone}
      >
        None
      </button>
    </>
  )

  return (
    <div className={inDialog ? 'overflow-hidden bg-panel' : RW.sheet}>
      {/* Sheet header */}
      <div className={RW.sheetH}>
        <Icon name="globe" />
        {inDialog ? (
          <DialogTitle className="text-[13px] font-medium text-fg">Proposed scope</DialogTitle>
        ) : (
          <span>Proposed scope</span>
        )}
        <span className="num font-normal text-fg-subtle">
          {discovery
            ? plural(hosts.length, 'host') + ' from project seeds'
            : `${selected.size} of ${plural(hosts.length, 'discovered host')} selected`}
        </span>
        {editing && !discovery && hosts.length <= LARGE_HOST_FILTER_THRESHOLD && (
          <span className="ml-auto flex gap-1">{quickBtns}</span>
        )}
      </div>

      {/* (a) Compact 2-column Scan Mode & Approval Policy grid */}
      <div
        className="num grid grid-cols-1 border-b border-line md:grid-cols-2"
        data-testid="scope-controls-grid"
      >
        <div className="border-b border-line px-4 py-2.5 md:border-b-0 md:border-r">
          <div className="mb-1 text-[11.5px] text-fg-subtle">Scan mode</div>
          {canEditConfig ? (
            <select
              className="h-[24px] w-full cursor-pointer rounded-[5px] border-0 bg-sunk px-2 font-sans text-[12px] font-medium text-fg shadow-hairline outline-none"
              value={scanMode}
              onChange={e => setScanMode(e.target.value as ScanModeKey)}
              aria-label="Scan mode"
              title={modeSummary}
            >
              {SCAN_MODE_OPTIONS.map(opt => (
                <option key={opt.key} value={opt.key} title={opt.summary}>
                  {opt.label}
                </option>
              ))}
            </select>
          ) : (
            <div className="font-medium text-fg" title={modeSummary}>
              {SCAN_MODE_OPTIONS.find(o => o.key === scanMode)?.label ??
                capabilityTierMeta[draft.capabilityTier].name}
            </div>
          )}
        </div>

        {scopeOnly ? (
          <div className="px-4 py-2.5">
            <div className="mb-1 text-[11.5px] text-fg-subtle">Test accounts</div>
            <div className="font-medium text-fg">
              {draft.approvedPersonaIds.length && draft.capabilityTier >= 2
                ? plural(draft.approvedPersonaIds.length, 'test account')
                : 'None (anonymous)'}
            </div>
          </div>
        ) : (
          <div className="px-4 py-2.5">
            <div className="mb-1 text-[11.5px] text-fg-subtle">Approval policy</div>
            {canEditConfig && scanMode === 'supervised' ? (
              <select
                className="h-[24px] w-full cursor-pointer rounded-[5px] border-0 bg-sunk px-2 font-sans text-[12px] font-medium text-fg shadow-hairline outline-none"
                value={draft.approvalPolicy === 'strict' ? 'strict' : 'auto_review'}
                onChange={e =>
                  setDraft(d => ({ ...d, approvalPolicy: e.target.value as ApprovalPolicy }))
                }
                aria-label="Approval policy"
              >
                <option value="auto_review">
                  {approvalPolicyMeta.auto_review.label} — Ask before risky actions
                </option>
                <option value="strict">
                  {approvalPolicyMeta.strict.label} — Approve every write
                </option>
              </select>
            ) : (
              <div className="font-medium text-fg" title={modeSummary}>
                {scanMode === 'autonomous' ? (
                  'Auto-approve in scope'
                ) : scanMode === 'supervised' ? (
                  approvalPolicyMeta[draft.approvalPolicy].label
                ) : (
                  <span className="font-normal text-fg-subtle">Not needed (read-only)</span>
                )}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Compact single-line Budget / RPS strip */}
      {!scopeOnly && (
        <div className="num flex flex-wrap items-center justify-between gap-2 border-b border-line bg-sunk/35 px-4 py-1.5 text-[12px]">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-[11.5px] text-fg-subtle">Budget / RPS</span>
            {canEditConfig && editingBudget ? (
              <div className="flex flex-wrap items-center gap-1.5 text-[12px] text-fg-muted">
                <label className={NUM_PILL}>
                  <span className="text-fg-subtle">$</span>
                  <input
                    className={cn(NUM_IN, 'w-[46px]')}
                    type="number"
                    min={0.1}
                    max={500}
                    step="any"
                    value={draft.budgetUsd}
                    aria-label="Budget USD"
                    onChange={e => setDraft(d => ({ ...d, budgetUsd: Number(e.target.value) }))}
                  />
                </label>
                <label className={NUM_PILL} title="Requests per second per origin">
                  <input
                    className={cn(NUM_IN, 'w-[34px]')}
                    type="number"
                    min={1}
                    max={rpsMax}
                    step={1}
                    value={Math.min(draft.maxRpsPerOrigin, rpsMax)}
                    aria-label="Requests per second per origin"
                    onChange={e =>
                      setDraft(d => ({
                        ...d,
                        maxRpsPerOrigin: Math.min(rpsMax, Math.max(1, Number(e.target.value))),
                      }))
                    }
                  />
                  <span className="text-fg-subtle">req/s</span>
                </label>
                <label className={NUM_PILL} title="Request cap (0 = uncapped)">
                  <input
                    className={cn(NUM_IN, 'w-[50px]')}
                    type="number"
                    min={0}
                    max={maxBudgetRequests}
                    step={1}
                    value={draft.budgetRequests}
                    aria-label="Request cap (0 = uncapped)"
                    onChange={e =>
                      setDraft(d => ({ ...d, budgetRequests: Number(e.target.value) }))
                    }
                  />
                  <span className="text-fg-subtle">reqs</span>
                </label>
              </div>
            ) : (
              <button
                type="button"
                disabled={!canEditConfig}
                onClick={() => canEditConfig && setEditingBudget(true)}
                className={cn(
                  'inline-flex items-center gap-1 border-0 bg-transparent p-0 text-left font-sans text-[12px] font-medium text-fg shadow-none',
                  canEditConfig &&
                    'cursor-pointer rounded-[4px] hover:bg-transparent hover:underline',
                )}
                title={
                  canEditConfig ? 'Click to adjust budget, request cap, and rate limit' : undefined
                }
              >
                <span>{fmtUsd(draft.budgetUsd)}</span>
                <span className="text-fg-subtle">·</span>
                <span>{Math.min(draft.maxRpsPerOrigin, rpsMax)} req/s</span>
                {draft.budgetRequests > 0 && (
                  <>
                    <span className="text-fg-subtle">·</span>
                    <span>{fmtN(draft.budgetRequests)} reqs</span>
                  </>
                )}
              </button>
            )}
          </div>
          {canEditConfig && (
            <button
              type="button"
              className={runBtn({ variant: 'ghost', size: 'xs' })}
              onClick={() => setEditingBudget(b => !b)}
            >
              {editingBudget ? 'Done' : 'Adjust'}
            </button>
          )}
        </div>
      )}

      {/* (b) Target Domains & Subdomains */}
      {discoveringSubdomains && (
        <div
          className="flex items-center gap-2 border-b border-line bg-accent-soft/40 px-4 py-2 text-[12px] text-fg-muted"
          role="status"
          aria-live="polite"
          data-testid="subdomain-discovery-banner"
        >
          <span
            className="inline-block size-3 flex-none animate-spin rounded-full border-[1.5px] border-accent border-t-transparent motion-reduce:animate-none"
            aria-hidden="true"
          />
          <span>
            Discovering subdomains (CT logs + DNS)…
            <span className="num ml-1.5 text-fg-subtle">
              · {plural(hosts.length, 'host')} found
            </span>
          </span>
        </div>
      )}

      {editing && !discovery && hosts.length > LARGE_HOST_FILTER_THRESHOLD && (
        <div className="flex flex-wrap items-center gap-2 border-b border-line bg-sunk/40 px-3 py-1.5">
          <div className="relative flex min-w-[160px] flex-1 items-center">
            <Icon
              name="search"
              size={12}
              className="pointer-events-none absolute left-2 text-fg-subtle"
            />
            <input
              type="search"
              value={hostQuery}
              onChange={e => setHostQuery(e.target.value)}
              placeholder={`Filter ${hosts.length} hosts…`}
              aria-label="Filter hosts"
              className="h-[24px] w-full rounded-[5px] border-0 bg-panel pl-7 pr-2 font-sans text-[12px] text-fg shadow-hairline outline-none placeholder:text-fg-subtle focus:shadow-[0_0_0_1px_var(--accent-line),0_0_0_3px_var(--accent-soft)]"
            />
          </div>
          <div className="flex flex-none items-center gap-1">{quickBtns}</div>
        </div>
      )}

      {editing && !discovery ? (
        <div
          className="grid max-h-[42vh] grid-cols-1 gap-x-1 overflow-y-auto p-2 font-mono text-[12px] sm:grid-cols-2 md:grid-cols-3"
          data-testid="scope-host-list"
        >
          {filteredHosts.map(h => {
            const on = selected.has(h.id)
            return (
              <label
                key={h.id}
                className={cn(
                  'flex min-w-0 cursor-pointer items-center gap-[7px] whitespace-nowrap rounded-[4px] px-2 py-[3px] hover:bg-hover',
                  on ? 'text-fg-muted' : 'text-fg-subtle',
                )}
                title={
                  h.sameApexOutsideAnchor
                    ? `${h.origin} · ${h.source} · Same apex (different host) — unchecked by default`
                    : `${h.origin} · ${h.source}`
                }
              >
                <input
                  className="m-0 flex-none accent-[var(--accent)]"
                  type="checkbox"
                  aria-label={'Include ' + host(h.origin)}
                  checked={on}
                  onChange={e => toggleHost(h.id, e.target.checked)}
                />
                <span className="min-w-0 flex-1 truncate">{host(h.origin)}</span>
                {h.thirdParty && (
                  <span
                    className="flex-none rounded bg-sunk px-1 py-px font-sans text-[10px] font-medium text-fg-subtle"
                    title={
                      h.externalCname
                        ? `Third-party CNAME (${h.externalCname}) — unchecked by default`
                        : 'Third-party host — unchecked by default'
                    }
                  >
                    3P
                  </span>
                )}
                {!h.thirdParty && h.sameApexOutsideAnchor && (
                  <span
                    data-testid="scope-apex-sibling-badge"
                    className="flex-none rounded bg-warn-soft px-1 py-px font-sans text-[10px] font-medium text-warn"
                    title="Same apex (different host) — outside seed anchor; unchecked by default"
                  >
                    Same apex
                  </span>
                )}
              </label>
            )
          })}
          {filteredHosts.length === 0 && (
            <span className="col-span-full px-2 py-2 font-sans text-[12px] text-fg-subtle">
              No hosts match “{hostQuery}”.
            </span>
          )}
        </div>
      ) : (
        <div
          className="grid max-h-[42vh] grid-cols-1 gap-x-1 overflow-y-auto p-2 font-mono text-[12px] sm:grid-cols-2 md:grid-cols-3"
          data-testid="scope-host-list"
        >
          {shownHosts.map(h => (
            <span
              key={h.id}
              className="truncate px-2 py-[3px] text-fg-muted"
              title={`${h.origin} · ${h.source}`}
            >
              {host(h.origin)}
            </span>
          ))}
          {!shownHosts.length && (
            <span className="px-2 py-[3px] text-fg-subtle">No hosts selected.</span>
          )}
          {!discovery && hosts.length > shownHosts.length && (
            <span className="col-span-full px-2 pt-1 font-sans text-[11.5px] text-fg-subtle">
              {plural(hosts.length - shownHosts.length, 'discovered host')} unchecked by default
              (e.g. third-party or subdomains). Click Edit scope to review all {hosts.length}.
            </span>
          )}
        </div>
      )}

      {editing && discovery && (
        <div className="flex flex-col gap-2 border-t border-line px-4 pb-3 pt-2.5">
          <span className="text-[12px] text-fg-subtle">
            Discovery runs on the project seeds. Hosts it finds come back here for scope review;
            edit the seeds on the{' '}
            <Link
              to="/projects/$projectId"
              params={{ projectId: detail.project.id }}
              className="underline"
            >
              project page
            </Link>
            .
          </span>
        </div>
      )}

      {/* (c) Bind Test Accounts — cleanly separated from Target Domains by a crisp divider */}
      {!discovery && !scopeOnly && shouldShowZeroPersonaWarning(detail, draft.capabilityTier) && (
        <div
          data-testid="consent-zero-persona-warning"
          role="status"
          className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 border-t border-line bg-warn-soft px-3 py-1.5 text-xs text-fg-muted"
        >
          <span className="min-w-0">
            No test accounts — auth, BOLA/BFLA, and race checks will only test public surfaces.
          </span>
          <Link
            to="/projects/$projectId"
            params={{ projectId: detail.project.id }}
            search={{ tab: 'personas' }}
            className="flex-none font-medium text-warn underline underline-offset-2 hover:text-fg"
          >
            Add test accounts →
          </Link>
        </div>
      )}
      {canEditConfig && detail.personas.length > 0 && (
        <div className="flex flex-col gap-2 border-t border-line px-4 pb-3 pt-2.5">
          <span className="text-[12px] font-medium text-fg-subtle">
            Bind test accounts
            {draft.capabilityTier === 0
              ? ' (unavailable in Offline mode)'
              : draft.approvedPersonaIds.length > 0
                ? ` · ${draft.approvedPersonaIds.length} selected`
                : ''}
          </span>
          <div className="flex flex-wrap gap-x-4 gap-y-1.5">
            {detail.personas.map(p => (
              <label
                key={p.id}
                className="flex cursor-pointer select-none items-center gap-2 text-[12.5px] text-fg-muted"
              >
                <input
                  className={CHK}
                  type="checkbox"
                  disabled={draft.capabilityTier === 0}
                  checked={draft.approvedPersonaIds.includes(p.id)}
                  onChange={e => togglePersona(p.id, e.target.checked)}
                />
                <b className="font-medium text-fg">{p.handle}</b> · {p.roleLabel}
              </label>
            ))}
          </div>
        </div>
      )}

      {/* (d) Primary CTA footer */}
      {footer}
    </div>
  )
}
