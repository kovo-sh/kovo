import { useRouter } from '@tanstack/react-router'
import { useEffect, useState } from 'react'
import {
  changeMemberRoleAction,
  inviteMemberAction,
  listTeamAction,
  removeMemberAction,
  revokeInviteAction,
  signOutAction,
} from '../../actions-pro.ts'
import { useAction } from '../common.tsx'
import { useGithubDeviceFlow } from '../github/useGithubDeviceFlow.ts'
import { Badge } from '../ui/badge.tsx'
import { Button } from '../ui/button.tsx'
import { Card } from '../ui/card.tsx'
import { Input, NativeSelect } from '../ui/input.tsx'
import { GithubDeviceFlowPanel } from './GithubConnectionParts.tsx'
import type { WorkspaceAccess } from './LicenseSettingsCard.tsx'
import { DANGER_OUTLINE_BTN } from './settings-ui-shared.tsx'

type Team = Awaited<ReturnType<typeof listTeamAction>>
type Role = Team['members'][number]['role']

const ROLE_LABELS: Readonly<Record<Role, string>> = {
  admin: 'Admin',
  member: 'Member',
  viewer: 'Viewer',
}
const ROLES = Object.keys(ROLE_LABELS) as Role[]
const ERROR_ROW =
  'border-t border-line bg-danger-soft px-4 py-[9px] text-[12px] text-danger [overflow-wrap:anywhere]'
const ROW = 'flex flex-wrap items-center gap-x-3 gap-y-2 border-t border-line px-4 py-2.5'

function RoleSelect({
  value,
  onChange,
  label,
  disabled,
}: {
  value: Role
  onChange: (role: Role) => void
  label: string
  disabled: boolean
}) {
  return (
    <NativeSelect
      aria-label={label}
      value={value}
      disabled={disabled}
      onChange={event => onChange(event.target.value as Role)}
    >
      {ROLES.map(role => (
        <option key={role} value={role}>
          {ROLE_LABELS[role]}
        </option>
      ))}
    </NativeSelect>
  )
}

/** First sign-in of a newly licensed workspace. Later visitors sign in on the page the server shows signed-out browsers. */
function ClaimWorkspace() {
  const router = useRouter()
  const device = useGithubDeviceFlow({ onAuthorized: () => router.invalidate() })
  return (
    <Card className="overflow-hidden border-line">
      <div className="flex flex-col items-start justify-between gap-2.5 px-4 py-3.5 sm:flex-row sm:gap-5">
        <div className="flex min-w-0 flex-1 flex-col gap-[3px]">
          <span className="text-[13px] font-medium text-fg">Sign in to become the admin</span>
          <p className="m-0 text-[12.5px] leading-[18px] text-fg-muted">
            The first person to sign in becomes the admin and can invite others. Kovo reads your
            GitHub username and does not keep access to your GitHub account. Until then, changes are
            paused.
          </p>
        </div>
        {!device.flow && (
          <Button
            type="button"
            variant="default"
            disabled={device.starting}
            onClick={() => void device.start()}
          >
            {device.starting ? 'Starting…' : 'Sign in with GitHub'}
          </Button>
        )}
      </div>
      {device.flow && (
        <GithubDeviceFlowPanel
          flow={device.flow}
          codeCopied={device.codeCopied}
          onCopyCode={() => void device.copyCode()}
          onCancel={() => void device.cancel()}
        />
      )}
      {device.error && (
        <div role="alert" className={ERROR_ROW}>
          {device.error}
        </div>
      )}
    </Card>
  )
}

function InviteForm({
  pending,
  onInvite,
}: {
  pending: boolean
  onInvite: (githubLogin: string, role: Role, onDone: () => void) => void
}) {
  const [login, setLogin] = useState('')
  const [role, setRole] = useState<Role>('member')
  return (
    <form
      className="flex flex-wrap items-end gap-2.5 border-t border-line px-4 py-3.5"
      onSubmit={event => {
        event.preventDefault()
        onInvite(login, role, () => setLogin(''))
      }}
    >
      <div className="grid min-w-[180px] flex-1 gap-1.5">
        <label htmlFor="invite-login" className="text-[12px] font-medium text-fg-muted">
          Invite by GitHub username
        </label>
        <Input
          id="invite-login"
          className="w-full"
          placeholder="octocat"
          autoComplete="off"
          value={login}
          disabled={pending}
          onChange={event => setLogin(event.target.value)}
        />
      </div>
      <RoleSelect label="Role for the invite" value={role} onChange={setRole} disabled={pending} />
      <Button type="submit" variant="default" disabled={pending || !login.trim()}>
        Invite
      </Button>
    </form>
  )
}

function MemberRoster({
  me,
  active,
}: {
  me: { userId: string; githubLogin: string; role: Role }
  active: boolean
}) {
  const [team, setTeam] = useState<Team | null>(null)
  const [loadError, setLoadError] = useState('')
  const action = useAction()
  const admin = me.role === 'admin'

  useEffect(() => {
    let cancelled = false
    listTeamAction().then(
      next => {
        if (!cancelled) setTeam(next)
      },
      () => {
        if (!cancelled) setLoadError('Kovo could not load the team. Reload the page to try again.')
      },
    )
    return () => {
      cancelled = true
    }
  }, [])

  const apply = (change: () => Promise<Team>, onDone?: () => void) =>
    void action.submit(change, next => {
      setTeam(next)
      onDone?.()
    })
  const error = action.error || loadError

  return (
    <Card className="overflow-hidden border-line">
      <div className="flex flex-wrap items-center justify-between gap-2.5 px-4 py-3">
        <span className="text-[12.5px] text-fg-muted">
          Signed in as <strong className="font-medium text-fg">@{me.githubLogin}</strong> ·{' '}
          {ROLE_LABELS[me.role]}
        </span>
        <Button
          type="button"
          variant="outline"
          disabled={action.pending}
          onClick={() => void signOutAction().then(() => window.location.reload())}
        >
          Sign out
        </Button>
      </div>
      {admin && active && (
        <InviteForm
          pending={action.pending}
          onInvite={(githubLogin, role, onDone) =>
            apply(() => inviteMemberAction({ data: { githubLogin, role } }), onDone)
          }
        />
      )}
      {!team && !loadError && (
        <p className="m-0 border-t border-line px-4 py-3 text-[12.5px] text-fg-subtle">
          Loading team…
        </p>
      )}
      <ul className="m-0 list-none p-0" aria-label="Members" data-testid="team-members">
        {team?.members.map(member => (
          <li key={member.userId} className={ROW}>
            <span className="min-w-0 flex-1 truncate text-[12.5px] font-medium text-fg">
              @{member.githubLogin}
            </span>
            {admin && active ? (
              <RoleSelect
                label={`Role of @${member.githubLogin}`}
                value={member.role}
                disabled={action.pending}
                onChange={role =>
                  apply(() => changeMemberRoleAction({ data: { userId: member.userId, role } }))
                }
              />
            ) : (
              <Badge variant="neutral">{ROLE_LABELS[member.role]}</Badge>
            )}
            {admin && member.userId !== me.userId && (
              <Button
                type="button"
                variant="outline"
                className={DANGER_OUTLINE_BTN}
                aria-label={`Remove @${member.githubLogin}`}
                disabled={action.pending}
                onClick={() => apply(() => removeMemberAction({ data: { userId: member.userId } }))}
              >
                Remove
              </Button>
            )}
          </li>
        ))}
        {team?.invites.map(invite => (
          <li key={invite.id} className={ROW}>
            <span className="min-w-0 flex-1 truncate text-[12.5px] text-fg-muted">
              @{invite.githubLogin} · invited by {invite.invitedBy}
            </span>
            <Badge variant="neutral">Invited as {ROLE_LABELS[invite.role]}</Badge>
            {admin && (
              <Button
                type="button"
                variant="outline"
                aria-label={`Revoke the invite for @${invite.githubLogin}`}
                disabled={action.pending}
                onClick={() => apply(() => revokeInviteAction({ data: { inviteId: invite.id } }))}
              >
                Revoke
              </Button>
            )}
          </li>
        ))}
      </ul>
      {error && (
        <div role="alert" className={ERROR_ROW}>
          {error}
        </div>
      )}
      {admin && (
        <p className="m-0 border-t border-line px-4 py-3 text-[12px] leading-[17px] text-fg-subtle">
          Each new browser also needs a pairing link to reach this Kovo server. Create one with Pair
          device in the sidebar and send it with the invite. They sign in with GitHub after opening
          it.
        </p>
      )}
    </Card>
  )
}

/** Settings → Team. */
export function TeamSettingsTab({ access }: { access: WorkspaceAccess }) {
  const { actor, license } = access
  return (
    <section
      className="flex flex-col gap-3.5"
      aria-labelledby="team-heading"
      data-testid="team-settings"
    >
      <div>
        <h2
          id="team-heading"
          className="m-0 text-[16px] font-semibold leading-[22px] tracking-[-0.015em] text-fg"
        >
          Team
        </h2>
        <p className="m-0 mt-1 text-[12.5px] leading-[18px] text-fg-muted">
          Viewers can read everything. Members can also run scans, triage findings and use Verify
          Fix. Admins can change everything.
        </p>
      </div>
      {actor.kind === 'member' ? (
        <MemberRoster me={actor.member} active={license.kind === 'active'} />
      ) : actor.kind === 'local_owner' ? (
        <Card
          className="border-line px-4 py-3.5 text-[12.5px] text-fg-muted"
          data-testid="team-locked"
        >
          Team sign-in needs a Kovo Pro license. Add a key in the License tab. Without one, Kovo
          works as before, with no sign-in.
        </Card>
      ) : (
        <ClaimWorkspace />
      )}
    </section>
  )
}
