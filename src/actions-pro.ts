/** Server functions for Kovo Pro: license, team and audit log (`src/server/app/rpc/pro-license-team.ts`). */
import { createServerFn } from '@tanstack/react-start'
import { z } from 'zod'
import { id } from './domain.ts'
import { actionContext } from './server/app/action-context.ts'
import { proLicenseTeamRpc } from './server/app/rpc/pro-license-team.ts'

const role = z.enum(['admin', 'member', 'viewer'])

export const getWorkspaceAccessAction = createServerFn({ method: 'GET' }).handler(() =>
  proLicenseTeamRpc.getWorkspaceAccess(actionContext()),
)

export const activateLicenseAction = createServerFn({ method: 'POST' })
  .validator(z.object({ key: z.string().trim().min(1, 'Paste a license key.') }))
  .handler(({ data }) => proLicenseTeamRpc.activateLicenseKey(actionContext(), data))

export const listTeamAction = createServerFn({ method: 'GET' }).handler(() =>
  proLicenseTeamRpc.listTeam(actionContext()),
)

export const inviteMemberAction = createServerFn({ method: 'POST' })
  .validator(z.object({ githubLogin: z.string().trim(), role }))
  .handler(({ data }) => proLicenseTeamRpc.inviteMember(actionContext(), data))

export const revokeInviteAction = createServerFn({ method: 'POST' })
  .validator(z.object({ inviteId: id }))
  .handler(({ data }) => proLicenseTeamRpc.revokeInvite(actionContext(), data))

export const changeMemberRoleAction = createServerFn({ method: 'POST' })
  .validator(z.object({ userId: id, role }))
  .handler(({ data }) => proLicenseTeamRpc.changeMemberRole(actionContext(), data))

export const removeMemberAction = createServerFn({ method: 'POST' })
  .validator(z.object({ userId: id }))
  .handler(({ data }) => proLicenseTeamRpc.removeMember(actionContext(), data))

export const signOutAction = createServerFn({ method: 'POST' }).handler(() =>
  proLicenseTeamRpc.signOut(actionContext()),
)

export const readAuditLogAction = createServerFn({ method: 'GET' })
  .validator(z.object({ beforeSeq: z.number().int().positive().nullable() }))
  .handler(({ data }) => proLicenseTeamRpc.readAuditLog(actionContext(), data))
