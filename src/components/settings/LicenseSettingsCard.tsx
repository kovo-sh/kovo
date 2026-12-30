import { useState } from 'react'
import { activateLicenseAction } from '../../actions-pro.ts'
import type { getWorkspaceAccessAction } from '../../actions-pro.ts'
import { cn } from '../../lib/cn.ts'
import { assertNever } from '../../shared/run-status.ts'
import { useAction } from '../common.tsx'
import { Badge } from '../ui/badge.tsx'
import { Button } from '../ui/button.tsx'
import { Card } from '../ui/card.tsx'
import { Input } from '../ui/input.tsx'
import { API_KEY_INPUT_PROPS } from './settings-ui-shared.tsx'

export type WorkspaceAccess = Awaited<ReturnType<typeof getWorkspaceAccessAction>>
type License = WorkspaceAccess['license']

const FEATURE_LABELS = {
  team_auth: 'Team sign-in',
  audit_log: 'Audit log',
  scheduler: 'Scheduled scans',
  slack_alerts: 'Slack alerts',
} as const

/** True for whoever may manage the license and read the audit log. */
export function ownsWorkspace(actor: WorkspaceAccess['actor']): boolean {
  return (
    actor.kind === 'local_owner' ||
    actor.kind === 'unclaimed' ||
    (actor.kind === 'member' && actor.member.role === 'admin')
  )
}

const utcDate = (epochSec: number) => new Date(epochSec * 1000).toISOString().slice(0, 10)

/** The license in one line, a badge, and the banner an expiring, expired or damaged key needs. */
function describeLicense(license: License): {
  title: string
  badge: { label: string; tone: 'ok' | 'warn' | 'danger' | 'neutral' }
  banner: { tone: 'warn' | 'danger'; text: string } | null
} {
  switch (license.kind) {
    case 'oss':
      return {
        title: 'Kovo open source',
        badge: { label: 'No license', tone: 'neutral' },
        banner: null,
      }
    case 'invalid':
      return {
        title: 'License key not valid',
        badge: { label: 'Not valid', tone: 'danger' },
        banner: {
          tone: 'danger',
          text: `${license.message} Pro features are off until you paste a valid key.`,
        },
      }
    case 'active':
    case 'expired': {
      const { org, plan, exp } = license.claims
      const name = `Kovo ${plan === 'enterprise' ? 'Enterprise' : 'Pro'} · Licensed to ${org}`
      if (license.kind === 'expired') {
        return {
          title: `${name} · Expired ${utcDate(exp)}`,
          badge: { label: 'Expired', tone: 'danger' },
          banner: {
            tone: 'danger',
            text:
              'License expired — paste a renewed key. Scheduled scans, Slack alerts, invites and role changes are paused. ' +
              'Your data is kept and everyone can still sign in.',
          },
        }
      }
      return {
        title: `${name} · Active · Expires ${utcDate(exp)}`,
        badge: license.expiringSoon
          ? { label: 'Expiring soon', tone: 'warn' }
          : { label: 'Active', tone: 'ok' },
        banner: license.expiringSoon
          ? {
              tone: 'warn',
              text: `Your license expires on ${utcDate(exp)}. Paste a renewed key to keep Pro features on.`,
            }
          : null,
      }
    }
    default:
      return assertNever(license, 'Unexpected license state')
  }
}

/** Settings → License: paste a key, and see who it is for and when it ends. */
export function LicenseSettingsCard({ access }: { access: WorkspaceAccess }) {
  const { license, actor } = access
  const [key, setKey] = useState('')
  const [notice, setNotice] = useState('')
  const action = useAction()
  const { title, badge, banner } = describeLicense(license)
  const claims = license.kind === 'active' || license.kind === 'expired' ? license.claims : null

  return (
    <section
      className="flex flex-col gap-3.5"
      aria-labelledby="license-heading"
      data-testid="license-settings"
    >
      <h2
        id="license-heading"
        className="m-0 text-[16px] font-semibold leading-[22px] tracking-[-0.015em] text-fg"
      >
        License
      </h2>
      <Card className="overflow-hidden border-line">
        {banner && (
          <div
            role="status"
            data-testid="license-banner"
            className={cn(
              'border-b border-line px-4 py-[9px] text-[12.5px] leading-[18px]',
              banner.tone === 'warn' ? 'bg-warn-soft text-warn-text' : 'bg-danger-soft text-danger',
            )}
          >
            {banner.text}
          </div>
        )}
        <div className="flex flex-col gap-1.5 px-4 py-3.5">
          <div className="flex flex-wrap items-center gap-2">
            <span
              className="min-w-0 text-[13px] font-medium text-fg [overflow-wrap:anywhere]"
              data-testid="license-title"
            >
              {title}
            </span>
            <Badge variant={badge.tone}>{badge.label}</Badge>
          </div>
          <p className="m-0 text-[12.5px] leading-[18px] text-fg-muted">
            {claims
              ? `${claims.features.map(feature => FEATURE_LABELS[feature]).join(' · ')} · ${claims.email}`
              : 'A Kovo Pro key adds team sign-in, an audit log, scheduled scans and Slack alerts. Kovo checks it on this machine, without contacting a server.'}
          </p>
        </div>
        {ownsWorkspace(actor) ? (
          <form
            className="flex flex-col gap-2.5 border-t border-line px-4 py-3.5 sm:flex-row sm:items-end sm:gap-3"
            onSubmit={event => {
              event.preventDefault()
              setNotice('')
              void action.submit(
                () => activateLicenseAction({ data: { key } }),
                () => {
                  setKey('')
                  setNotice('License key saved.')
                },
              )
            }}
          >
            <div className="grid min-w-0 flex-1 gap-1.5">
              <label htmlFor="license-key-input" className="text-[12px] font-medium text-fg-muted">
                {claims ? 'Replace license key' : 'License key'}
              </label>
              <Input
                {...API_KEY_INPUT_PROPS}
                id="license-key-input"
                className="w-full font-mono text-[12px]!"
                placeholder="kovo_lic_v1.…"
                value={key}
                onChange={event => setKey(event.target.value)}
                disabled={action.pending}
              />
            </div>
            <Button type="submit" variant="default" disabled={action.pending || !key.trim()}>
              {action.pending ? 'Checking…' : 'Activate'}
            </Button>
          </form>
        ) : (
          <p className="m-0 border-t border-line px-4 py-3 text-[12.5px] text-fg-subtle">
            Only an admin can change the license.
          </p>
        )}
        {action.error && (
          <div
            role="alert"
            className="border-t border-line bg-danger-soft px-4 py-[9px] text-[12px] text-danger [overflow-wrap:anywhere]"
          >
            {action.error}
          </div>
        )}
        {notice && !action.error && (
          <div
            role="status"
            className="border-t border-line bg-ok-soft px-4 py-[9px] text-[12px] text-ok-text"
          >
            {notice}
          </div>
        )}
      </Card>
    </section>
  )
}
