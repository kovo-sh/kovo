import { Link } from '@tanstack/react-router'
import { cn } from '../../lib/cn.ts'
import { assertNever } from '../../shared/run-status.ts'
import { AuditLogTab } from './AuditLogTab.tsx'
import { LicenseSettingsCard } from './LicenseSettingsCard.tsx'
import type { WorkspaceAccess } from './LicenseSettingsCard.tsx'
import { TeamSettingsTab } from './TeamSettingsTab.tsx'

const TABS = [
  ['general', 'General'],
  ['license', 'License'],
  ['team', 'Team'],
  ['audit', 'Audit Log'],
] as const
export type SettingsTab = (typeof TABS)[number][0]

/** `?tab=` of `/settings`; anything unknown is the General tab. */
export function settingsTab(value: unknown): SettingsTab | undefined {
  return TABS.find(([tab]) => tab === value)?.[0]
}

export function SettingsTabNav({
  current,
  runId,
}: {
  current: SettingsTab
  runId: string | undefined
}) {
  return (
    <nav
      aria-label="Settings sections"
      className="flex flex-none gap-1 overflow-x-auto overflow-y-hidden border-b border-line px-3 sm:px-5"
    >
      {TABS.map(([tab, label]) => (
        <Link
          key={tab}
          to="/settings"
          search={{ runId, tab: tab === 'general' ? undefined : tab }}
          aria-current={tab === current ? 'page' : undefined}
          className={cn(
            'whitespace-nowrap border-b-2 px-2 py-2 text-[12.5px] font-medium no-underline',
            tab === current
              ? 'border-accent text-fg'
              : 'border-transparent text-fg-muted hover:text-fg',
          )}
        >
          {label}
        </Link>
      ))}
    </nav>
  )
}

/** The panel of every tab except General, which the route itself renders. */
export function SettingsTabPanel({
  tab,
  access,
}: {
  tab: Exclude<SettingsTab, 'general'>
  access: WorkspaceAccess
}) {
  switch (tab) {
    case 'license':
      return <LicenseSettingsCard access={access} />
    case 'team':
      return <TeamSettingsTab access={access} />
    case 'audit':
      return <AuditLogTab access={access} />
    default:
      return assertNever(tab, 'Unexpected settings tab')
  }
}
