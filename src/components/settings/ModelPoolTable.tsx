import { useLayoutEffect, useRef, useState } from 'react'
import { Icon } from '../run/icons.tsx'
import { formatFullDateTime, formatRelativeTime } from '../shell/AppShell.tsx'
import { Button } from '../ui/button.tsx'
import { Card } from '../ui/card.tsx'
import type { PublicModelProfile, PublicModelProvider } from '../../domain.ts'
import { cn } from '../../lib/cn.ts'
import { failoverRoleLabel } from '../../model-pool-presets.ts'
import { toneDotClass } from './model-pool-live.ts'
import { PROTOCOL_LABEL, ROLE_LABEL } from './model-profile-form.ts'
import { providerKeyStatus } from './ProvidersSection.tsx'

export function ModelProfilesEmptyIllustration() {
  return (
    <svg
      viewBox="0 0 180 88"
      fill="none"
      aria-hidden="true"
      className="block h-auto w-full max-w-[180px] text-fg"
    >
      <rect
        x="6"
        y="8"
        width="168"
        height="72"
        rx="10"
        fill="var(--sunk)"
        stroke="var(--line-2)"
        strokeWidth="1.2"
      />
      <rect
        x="20"
        y="29"
        width="34"
        height="30"
        rx="6"
        fill="var(--panel)"
        stroke="var(--line-strong)"
        strokeWidth="1.2"
      />
      <path d="M29 41h16M29 48h10" stroke="var(--fg-3)" strokeWidth="1.5" strokeLinecap="round" />
      <path
        d="M54 44h22c8 0 10-16 20-16h18"
        stroke="var(--accent)"
        strokeWidth="1.6"
        strokeLinecap="round"
      />
      <path
        d="M54 44h22c8 0 10 16 20 16h18"
        stroke="var(--line-strong)"
        strokeWidth="1.4"
        strokeLinecap="round"
        strokeDasharray="3 3"
      />
      <circle cx="54" cy="44" r="3" fill="var(--panel)" stroke="currentColor" strokeWidth="1.4" />
      <rect
        x="114"
        y="17"
        width="46"
        height="22"
        rx="5"
        fill="var(--panel)"
        stroke="var(--accent)"
        strokeWidth="1.4"
      />
      <circle cx="124" cy="28" r="3" fill="var(--accent)" />
      <path d="M132 28h18" stroke="var(--fg-2)" strokeWidth="1.5" strokeLinecap="round" />
      <rect
        x="114"
        y="49"
        width="46"
        height="22"
        rx="5"
        fill="var(--panel)"
        stroke="var(--line-strong)"
        strokeWidth="1.2"
      />
      <circle cx="124" cy="60" r="3" fill="var(--panel)" stroke="var(--fg-3)" strokeWidth="1.4" />
      <path d="M132 60h18" stroke="var(--fg-3)" strokeWidth="1.5" strokeLinecap="round" />
    </svg>
  )
}

/** Whole seconds left on an open circuit's cooldown (0 when none is running). */
function cooldownSeconds(profile: PublicModelProfile, now: number): number {
  if (!profile.enabled || profile.healthState !== 'open' || !profile.cooldownUntil) return 0
  return Math.max(0, Math.ceil((profile.cooldownUntil - now) / 1000))
}

/** "42s" / "2m 05s" for the live cooldown countdown. */
function formatCooldown(secs: number): string {
  if (secs < 60) return `${secs}s`
  return `${Math.floor(secs / 60)}m ${String(secs % 60).padStart(2, '0')}s`
}

function healthLabel(
  profile: PublicModelProfile,
  now: number,
): { text: string; tone: 'ok' | 'warn' | 'bad' | 'off'; cooldown: number } {
  if (!profile.enabled) return { text: 'Disabled', tone: 'off', cooldown: 0 }
  if (profile.healthState === 'open') {
    const cooldown = cooldownSeconds(profile, now)
    return { text: cooldown > 0 ? 'Cooling down' : 'Unavailable', tone: 'bad', cooldown }
  }
  if (profile.healthState === 'half_open') return { text: 'Recovering', tone: 'warn', cooldown: 0 }
  return { text: 'Healthy', tone: 'ok', cooldown: 0 }
}

/** Decimal token units: 999_999 -> "1M" (never "1000k"), 1_048_576 -> "1.05M". */
function formatK(value: number) {
  if (value >= 999_500) return `${Number((value / 1_000_000).toFixed(2))}M`
  return value >= 1000 ? `${Math.round(value / 1000)}k` : String(value)
}

/** USD per 1M tokens with grouping ("$1,234.56"); sub-dime rates keep 2 significant digits. */
function formatRate(value: number) {
  if (value === 0) return '$0'
  return new Intl.NumberFormat('en-US', {
    style: 'currency',
    currency: 'USD',
    minimumFractionDigits: value >= 0.1 ? 2 : 0,
    maximumSignificantDigits: value < 0.1 ? 2 : undefined,
  }).format(value)
}

function shortEndpointHost(endpoint: string): string {
  try {
    const url = new URL(endpoint)
    return url.host + (url.pathname && url.pathname !== '/' ? url.pathname : '')
  } catch {
    return endpoint
  }
}

function statusTextClass(tone: 'ok' | 'warn' | 'bad' | 'off'): string {
  switch (tone) {
    case 'ok':
      return 'text-ok-text'
    case 'warn':
      return 'text-warn-text'
    case 'bad':
      return 'text-danger'
    case 'off':
      return 'text-fg-muted'
  }
}

// Each item carries its own leading "·" in a fixed 15px box; the row is
// shifted left by that box inside an overflow-hidden wrapper, so the dot of
// whichever item starts a line is clipped and no line starts or ends with an
// orphan separator when the meta line wraps.
const META_LINE_CLASS = [
  '-ml-[15px] flex flex-wrap items-center gap-y-0.5 text-[12px] text-fg-subtle',
  "[&>*]:whitespace-nowrap [&>*]:before:inline-block [&>*]:before:w-[15px] [&>*]:before:text-center [&>*]:before:text-fg-faint [&>*]:before:content-['·']",
].join(' ')

/** Protocol · provider · role · updated, with separators that travel with their items. */
function ProfileMetaLine({
  profile,
  provider,
}: {
  profile: PublicModelProfile
  provider: PublicModelProvider | undefined
}) {
  const updated = formatRelativeTime(profile.updatedAt)
  return (
    <div className="min-w-0 overflow-hidden" data-slot="profile-meta">
      <div className={META_LINE_CLASS}>
        <span>{PROTOCOL_LABEL[profile.protocol]}</span>
        {provider ? (
          <span
            className="min-w-0 max-w-[260px] truncate"
            title={`Provider ${provider.name} · ${profile.endpoint}`}
            data-testid="profile-provider"
          >
            {provider.name}
          </span>
        ) : (
          <span
            className="min-w-0 max-w-[260px] truncate font-mono text-[11.5px]"
            title={profile.endpoint}
          >
            {shortEndpointHost(profile.endpoint)}
          </span>
        )}
        <span>Role: {ROLE_LABEL[profile.roleAffinity ?? 'any']}</span>
        {updated && (
          <span className="tabular-nums" title={formatFullDateTime(profile.updatedAt)}>
            Updated {updated}
          </span>
        )}
      </div>
    </div>
  )
}

const TH_CLASS =
  'h-8 whitespace-nowrap border-b border-line bg-sunk px-3.5 text-[11.5px] font-medium text-fg-subtle'
const ROW_BUTTON = 'h-6 rounded-[5px] px-[7px] text-[12px]'

interface ModelPoolTableProps {
  profiles: PublicModelProfile[]
  /** The providers the profiles use: an API key problem shows on its provider, not on each model. */
  providers: readonly PublicModelProvider[]
  now: number
  busy: boolean
  /** A reorder is in flight: move buttons stay focusable (re-entry is guarded) so focus never drops. */
  reordering: boolean
  testingId: string | null
  onTest: (profile: PublicModelProfile) => void
  onEdit: (profile: PublicModelProfile) => void
  onToggle: (profile: PublicModelProfile) => void
  onDelete: (profile: PublicModelProfile) => void
  onMove: (profile: PublicModelProfile, delta: -1 | 1) => Promise<boolean>
}

/** Failover roles: enabled profiles take Primary, Fallback 1, … in list order; disabled ones are skipped. */
function failoverRoles(profiles: readonly PublicModelProfile[]): string[] {
  let enabledRank = 0
  return profiles.map(p => (p.enabled ? failoverRoleLabel(++enabledRank) : 'Skipped · disabled'))
}

export function ModelPoolTable({
  profiles,
  providers,
  now,
  busy,
  reordering,
  testingId,
  onTest,
  onEdit,
  onToggle,
  onDelete,
  onMove,
}: ModelPoolTableProps) {
  const tableRef = useRef<HTMLTableElement>(null)
  const focusAfterMove = useRef<{ id: string; dir: 'up' | 'down' } | null>(null)
  const roles = failoverRoles(profiles)
  const providerById = new Map(providers.map(provider => [provider.id, provider]))
  // Reordering moves the row (and may disable the pressed button at a boundary): keep
  // keyboard focus on the moved profile's move control after every re-render of the order.
  useLayoutEffect(() => {
    const target = focusAfterMove.current
    if (!target) return
    const row = tableRef.current?.querySelector<HTMLElement>(`tr[data-profile-id="${target.id}"]`)
    const button =
      row?.querySelector<HTMLButtonElement>(`[data-move="${target.dir}"]:not(:disabled)`) ??
      row?.querySelector<HTMLButtonElement>('[data-move]:not(:disabled)')
    if (button && document.activeElement !== button) button.focus()
    if (!reordering) focusAfterMove.current = null
  }, [profiles, reordering])
  const move = (profile: PublicModelProfile, delta: -1 | 1) => {
    focusAfterMove.current = { id: profile.id, dir: delta < 0 ? 'up' : 'down' }
    void onMove(profile, delta)
  }
  return (
    <Card className="overflow-x-auto border-line">
      <table
        ref={tableRef}
        className="w-full border-collapse text-left"
        aria-label="Configured model profiles"
      >
        <thead>
          <tr>
            <th className={cn(TH_CLASS, 'w-[1%] pr-1 pl-2.5 text-center')}>
              <span className="sr-only">Failover order</span>
              <span aria-hidden="true">#</span>
            </th>
            {/* Preferred share for the contained profile column (its content no longer sizes it). */}
            <th className={cn(TH_CLASS, 'w-[34%] pl-2')}>Profile &amp; model</th>
            <th className={TH_CLASS}>Status</th>
            <th className={TH_CLASS}>Failover &amp; limits</th>
            <th className={TH_CLASS}>Pricing (per 1M)</th>
            <th className={cn(TH_CLASS, 'text-right')}>Actions</th>
          </tr>
        </thead>
        <tbody>
          {profiles.map((profile, index) => (
            <ModelPoolRow
              key={profile.id}
              profile={profile}
              provider={providerById.get(profile.providerId)}
              rank={index + 1}
              role={roles[index]!}
              last={index === profiles.length - 1}
              now={now}
              busy={busy}
              testing={testingId === profile.id}
              onTest={onTest}
              onEdit={onEdit}
              onToggle={onToggle}
              onDelete={onDelete}
              onMove={move}
            />
          ))}
        </tbody>
      </table>
    </Card>
  )
}

interface ModelPoolRowProps {
  profile: PublicModelProfile
  provider: PublicModelProvider | undefined
  rank: number
  role: string
  last: boolean
  now: number
  busy: boolean
  testing: boolean
  onTest: (profile: PublicModelProfile) => void
  onEdit: (profile: PublicModelProfile) => void
  onToggle: (profile: PublicModelProfile) => void
  onDelete: (profile: PublicModelProfile) => void
  onMove: (profile: PublicModelProfile, delta: -1 | 1) => void
}

function RankCell({
  profile,
  rank,
  last,
  busy,
  onMove,
}: Pick<ModelPoolRowProps, 'profile' | 'rank' | 'last' | 'busy' | 'onMove'>) {
  return (
    <td className="w-[1%] py-[9px] pr-1 pl-2.5 align-middle">
      <div className="flex items-center gap-1.5">
        <span
          className="grid size-5 flex-none place-items-center rounded-full border border-line-2 bg-panel text-[11px] font-semibold tabular-nums text-fg"
          data-testid="failover-rank"
          aria-label={`Failover rank ${rank}`}
        >
          {rank}
        </span>
        {/* 24px move targets (WCAG 2.5.8); stacked with no gap so the row barely grows. */}
        <div className="flex flex-col">
          <Button
            type="button"
            variant="ghost"
            size="icon"
            data-move="up"
            className="size-6 rounded-[5px] p-0 text-fg-subtle"
            disabled={busy || rank === 1}
            aria-label={`Move up: ${profile.name}`}
            title="Move up"
            onClick={() => onMove(profile, -1)}
          >
            <Icon name="chev" size={12} className="rotate-180" />
          </Button>
          <Button
            type="button"
            variant="ghost"
            size="icon"
            data-move="down"
            className="size-6 rounded-[5px] p-0 text-fg-subtle"
            disabled={busy || last}
            aria-label={`Move down: ${profile.name}`}
            title="Move down"
            onClick={() => onMove(profile, 1)}
          >
            <Icon name="chev" size={12} />
          </Button>
        </div>
      </div>
    </td>
  )
}

function StatusCell({ profile, now }: { profile: PublicModelProfile; now: number }) {
  const status = healthLabel(profile, now)
  const title =
    status.cooldown > 0
      ? `Temporarily unavailable · retrying in ${formatCooldown(status.cooldown)}`
      : profile.healthState === 'open'
        ? 'Temporarily unavailable'
        : status.text
  return (
    <td className="px-3.5 py-[11px] align-middle">
      {/* Status swaps colour instantly (no transition) so a flip is never mistaken for motion. */}
      <div
        className="flex flex-col gap-0.5 whitespace-nowrap transition-none"
        data-testid="profile-status"
        title={title}
      >
        <span
          className={cn(
            'inline-flex items-center gap-[7px] text-[12.5px] transition-none',
            statusTextClass(status.tone),
          )}
        >
          <i
            className={cn(
              'inline-block size-1.5 flex-none rounded-full transition-none',
              toneDotClass(status.tone),
            )}
            aria-hidden="true"
          />
          {status.text}
        </span>
        {status.cooldown > 0 && (
          <small className="pl-[13px] text-[11.5px] text-fg-subtle">
            Retry in{' '}
            <span
              className="tabular-nums"
              data-testid="cooldown-remaining"
              suppressHydrationWarning
            >
              {formatCooldown(status.cooldown)}
            </span>
          </small>
        )}
      </div>
    </td>
  )
}

/** Over this length the last error clamps to two lines behind a Show more toggle. */
const LAST_ERROR_CLAMP_CHARS = 140

/**
 * Last provider error: wraps to two lines (readable on touch, where a hover
 * title never shows) and expands in place when longer.
 */
function LastErrorLine({ error }: { error: string }) {
  const [expanded, setExpanded] = useState(false)
  const long = error.length > LAST_ERROR_CLAMP_CHARS
  return (
    <span
      className="mt-0.5 flex max-w-[440px] flex-col items-start gap-0.5 text-[11.5px] text-danger"
      data-slot="profile-last-error"
    >
      <span className={cn('[overflow-wrap:anywhere]', !expanded && 'line-clamp-2')} title={error}>
        Last error: {error}
      </span>
      {long && (
        <button
          type="button"
          className="h-auto min-h-6 cursor-pointer whitespace-normal rounded-[4px] border-0 bg-transparent p-0 text-[11.5px] font-medium text-fg-muted shadow-none underline-offset-2 hover:text-fg hover:underline"
          aria-expanded={expanded}
          onClick={() => setExpanded(v => !v)}
        >
          {expanded ? 'Show less' : 'Show full error'}
        </button>
      )}
    </span>
  )
}

/** A model whose provider key is rejected / out of credit points at the provider instead of repeating the error. */
function ProviderKeyPointer({ provider }: { provider: PublicModelProvider }) {
  const status = providerKeyStatus(provider)
  return (
    <span
      className={cn(
        'mt-0.5 text-[11.5px]',
        status.tone === 'danger' ? 'text-danger' : 'text-warn-text',
      )}
      data-slot="profile-provider-key"
    >
      {`${provider.name}: ${status.label.toLowerCase()} · `}
      <a
        className="font-medium text-inherit underline underline-offset-2"
        href="#model-providers-heading"
      >
        see Providers
      </a>
    </span>
  )
}

function ModelPoolRow({
  profile,
  provider,
  rank,
  role,
  last,
  now,
  busy,
  testing,
  onTest,
  onEdit,
  onToggle,
  onDelete,
  onMove,
}: ModelPoolRowProps) {
  return (
    <tr
      data-enabled={profile.enabled}
      data-profile-id={profile.id}
      className="border-b border-line transition-colors last:border-b-0 hover:bg-hover data-[enabled=false]:opacity-65"
    >
      <RankCell profile={profile} rank={rank} last={last} busy={busy} onMove={onMove} />
      <td className="max-w-[460px] py-[11px] pr-3.5 pl-2 align-middle">
        {/* contain-inline-size: unbroken names, model IDs and URLs never raise the
            column's min-content width, so Status and Actions stay on screen. */}
        <div className="flex min-w-[200px] max-w-[460px] flex-col gap-[3px] contain-inline-size">
          <div className="flex min-w-0 flex-wrap items-center gap-[7px]">
            <span
              className="line-clamp-2 min-w-0 font-medium text-fg [overflow-wrap:anywhere]"
              title={profile.name}
            >
              {profile.name}
            </span>
            <span
              className="min-w-0 max-w-full truncate font-mono text-[11.5px] text-fg-muted"
              title={profile.model}
            >
              {profile.model}
            </span>
          </div>
          <ProfileMetaLine profile={profile} provider={provider} />
          {provider && provider.keyHealth.state !== 'ok' ? (
            <ProviderKeyPointer provider={provider} />
          ) : (
            profile.lastError && <LastErrorLine error={profile.lastError} />
          )}
        </div>
      </td>
      <StatusCell profile={profile} now={now} />
      <td className="px-3.5 py-[11px] align-middle">
        <div className="flex flex-col gap-0.5 whitespace-nowrap text-[12px] tabular-nums text-fg-muted">
          <span>
            <span className="font-medium text-fg" data-testid="failover-role">
              {role}
            </span>
            <span className="text-fg-subtle"> · priority {profile.priority}</span>
          </span>
          <small className="text-[11.5px] text-fg-subtle">
            {formatK(profile.contextWindow)} ctx · {formatK(profile.maxTokens)} out ·{' '}
            {profile.thinkingLevel}
          </small>
        </div>
      </td>
      <td className="px-3.5 py-[11px] align-middle">
        <div className="flex flex-col gap-0.5 whitespace-nowrap text-[12px] tabular-nums text-fg-muted">
          <span>
            {formatRate(profile.inputCostPerMtok)} in · {formatRate(profile.outputCostPerMtok)} out
          </span>
          <small className="text-[11.5px] text-fg-subtle">
            {formatRate(profile.cachedInputCostPerMtok)} cached
          </small>
        </div>
      </td>
      <td className="px-3.5 py-[11px] text-right align-middle">
        <div className="inline-flex items-center justify-end gap-1 whitespace-nowrap">
          <Button
            type="button"
            variant="outline"
            className={ROW_BUTTON}
            disabled={busy}
            onClick={() => onTest(profile)}
          >
            {testing ? 'Testing…' : 'Test'}
          </Button>
          <Button
            type="button"
            variant="ghost"
            className={ROW_BUTTON}
            disabled={busy}
            onClick={() => onEdit(profile)}
          >
            Edit
          </Button>
          <Button
            type="button"
            variant="ghost"
            className={ROW_BUTTON}
            disabled={busy}
            onClick={() => onToggle(profile)}
          >
            {profile.enabled ? 'Disable' : 'Enable'}
          </Button>
          <Button
            type="button"
            variant="outline"
            className={cn(
              ROW_BUTTON,
              'border-0 bg-transparent text-fg-subtle shadow-none hover:bg-danger-soft hover:text-danger',
            )}
            disabled={busy}
            onClick={() => onDelete(profile)}
          >
            Delete
          </Button>
        </div>
      </td>
    </tr>
  )
}
