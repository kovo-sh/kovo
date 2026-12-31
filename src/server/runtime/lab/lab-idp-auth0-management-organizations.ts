/**
 * The calls of Auth0's Management API about organizations: themselves, their members, a member's roles, and invitations. Which address
 * each has and which right it needs says the one table in `lab-idp-auth0-management.ts`.
 *
 * Fields, statuses and error texts are those of Auth0's own description of the API
 * (https://auth0.com/docs/oas/management/v2/management-api-oas.json, read on 2026-12-31), and what an invitation does those of
 * https://auth0.com/docs/manage-users/organizations/configure-organizations/invite-members. What it leaves open is refused.
 */
import { randomBytes } from 'node:crypto'
import { z } from 'zod'
import type { ExtHttpReply } from './ext-mock-http.ts'
import type { OutgoingMail } from './ext-mock-smtp.ts'
import { auth0Id } from './lab-idp-auth0-directory.ts'
import type { Auth0Invitation, Auth0Member, Auth0Organization } from './lab-idp-auth0-directory.ts'
import {
  badBody,
  badQuery,
  done,
  existingRoles,
  merged,
  noted,
  ok,
  paged,
  pagedFrom,
  read,
  Auth0ManagementRefusal,
  shownRole,
  userOf,
  yesOrNo,
} from './lab-idp-auth0-management-answers.ts'
import type { Ask } from './lab-idp-auth0-management-answers.ts'

export function organizationOf({ directory, id }: Ask): Auth0Organization {
  const organization = directory.organization(id)
  if (organization === null)
    throw new Auth0ManagementRefusal(404, 'The organization does not exist.', null)
  return organization
}

function shownOrganization({ members: _ownCall, ...organization }: Auth0Organization) {
  const { branding, metadata, ...rest } = organization
  return {
    ...rest,
    ...(Object.keys(branding).length === 0 ? {} : { branding }),
    ...(Object.keys(metadata).length === 0 ? {} : { metadata }),
  }
}

const asOrganizations = {
  idOf: ({ id }: Auth0Organization) => id,
  show: shownOrganization,
}

export const listOrganizations = ({ directory, query }: Ask): ExtHttpReply =>
  pagedFrom(query, 'organizations', directory.organizations, asOrganizations)

export const oneOrganization = (ask: Ask): ExtHttpReply =>
  ok(shownOrganization(organizationOf(ask)))

export function organizationByName({ directory, id: name }: Ask): ExtHttpReply {
  const found = directory.organizations.find(organization => organization.name === name)
  if (found === undefined)
    throw new Auth0ManagementRefusal(404, 'The organization does not exist.', null)
  return ok(shownOrganization(found))
}

export function organizationsOfUser({ directory, id, query }: Ask): ExtHttpReply {
  const { user_id } = userOf(directory, id)
  return pagedFrom(query, 'organizations', directory.organizationsOf(user_id), asOrganizations)
}

const text = z.string().min(1)
const LETTERS_AND_DIGITS = 'abcdefghijklmnopqrstuvwxyz0123456789'
/** As the lab file takes one, and none that Auth0's libraries would take for an id. */
const name = text.refine(
  value =>
    [...value].every((c, i) => (LETTERS_AND_DIGITS + (i === 0 ? '' : '-_')).includes(c)) &&
    !value.startsWith('org_'),
  'lower-case letters, digits, "-" and "_", not starting with org_',
)
// @syntactic-regex: wire-grammar WHATWG HTML colors — Auth0's description calls the format "html-color"
const HTML_COLOR = /^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$/
const color = z.string().regex(HTML_COLOR, 'a color such as #0059d6')
const branding = z.strictObject({
  logo_url: z
    .url()
    .refine(url => URL.parse(url)?.protocol === 'https:', 'an https address')
    .nullable()
    .optional(),
  colors: z.strictObject({ primary: color, page_background: color }).optional(),
})
const newOrganization = z.strictObject({
  name,
  display_name: text.optional(),
  branding: branding.optional(),
  metadata: z.record(z.string(), z.string()).optional(),
})
const changedOrganization = z.strictObject({
  name: name.optional(),
  display_name: text.optional(),
  branding: branding.optional(),
  metadata: z.record(z.string(), z.string().nullable()).optional(),
})

function checkNameIsFree({ directory }: Ask, wanted: string, own: string | null): void {
  if (directory.organizations.some(({ id, name }) => name === wanted && id !== own))
    throw new Auth0ManagementRefusal(409, 'An organization with this name already exists.', null)
}

export function createOrganization(ask: Ask): ExtHttpReply {
  const asked = read(newOrganization, ask)
  checkNameIsFree(ask, asked.name, null)
  const organization: Auth0Organization = {
    ...{ id: auth0Id('org'), name: asked.name, display_name: asked.display_name ?? asked.name },
    ...{ branding: asked.branding ?? {}, metadata: asked.metadata ?? {}, members: [] },
  }
  ask.directory.putOrganization(organization)
  return ok(shownOrganization(organization), 201)
}

export function changeOrganization(ask: Ask): ExtHttpReply {
  const old = organizationOf(ask)
  const change = read(changedOrganization, ask)
  if (Object.keys(change).length === 0) throw badBody('there is nothing to change')
  // Auth0's documents do not say what becomes of a part that is not named, nor what an empty object does.
  const said = change.branding
  if (said !== undefined && Object.keys(old.branding).some(part => !(part in said)))
    throw badBody('branding: name every part the organization has already')
  if (change.metadata !== undefined && Object.keys(change.metadata).length === 0)
    throw badBody('metadata: name each entry, with null to take it away')
  if (change.name !== undefined) checkNameIsFree(ask, change.name, old.id)
  const organization: Auth0Organization = {
    ...old,
    name: change.name ?? old.name,
    display_name: change.display_name ?? old.display_name,
    branding: said ?? old.branding,
    metadata: merged(old.metadata, change.metadata ?? {}),
  }
  ask.directory.putOrganization(organization)
  return ok(shownOrganization(organization))
}

/** A member's roles only come when they are named. */
const memberField = z.enum(['user_id', 'email', 'picture', 'name', 'roles'])
type MemberField = z.infer<typeof memberField>

/** The fields that `fields` and `include_fields` ask for. */
function memberFields(query: URLSearchParams): (field: MemberField) => boolean {
  const includes = yesOrNo(query, 'include_fields', true)
  const named = z.array(memberField).safeParse(query.get('fields')?.split(',') ?? [])
  if (!named.success) throw badQuery(`the lab takes ${memberField.options.join(', ')} as fields`)
  const fields = named.data
  if (includes && fields.length > 0) return field => fields.includes(field)
  return field => field !== 'roles' && !fields.includes(field)
}

export function listMembers(ask: Ask): ExtHttpReply {
  const { directory, query, needs } = ask
  const isAsked = memberFields(query)
  if (isAsked('roles')) needs('read:organization_member_roles')
  const { members } = organizationOf(ask)
  const show = (member: Auth0Member) => {
    const { user_id, email, picture, name } = userOf(directory, member.user_id)
    const roles = directory.rolesOf(member).map(({ id, name }) => ({ id, name }))
    const all = { user_id, email, picture, name, roles } satisfies Record<MemberField, unknown>
    return Object.fromEntries(memberField.options.filter(isAsked).map(field => [field, all[field]]))
  }
  return pagedFrom(query, 'members', members, { idOf: ({ user_id }) => user_id, show })
}

const someMembers = z.strictObject({ members: z.array(text).min(1) })

/** All of the users named become members, or none when one of them does not exist. */
export function addMembers(ask: Ask): ExtHttpReply {
  const { directory } = ask
  organizationOf(ask)
  const users = read(someMembers, ask).members.map(user => userOf(directory, user))
  for (const { user_id } of users) directory.join(organizationOf(ask), user_id, [])
  return done()
}

/** Their roles in the organization end with the membership. */
export function removeMembers(ask: Ask): ExtHttpReply {
  const organization = organizationOf(ask)
  const { members: named } = read(someMembers, ask)
  const members = organization.members.filter(({ user_id }) => !named.includes(user_id))
  ask.directory.putOrganization({ ...organization, members })
  return done()
}

function memberOf(ask: Ask): { organization: Auth0Organization; member: Auth0Member } {
  const organization = organizationOf(ask)
  const { user_id } = userOf(ask.directory, ask.second)
  const member = organization.members.find(one => one.user_id === user_id)
  if (member === undefined)
    throw new Auth0ManagementRefusal(400, 'The user is not a member of the organization.', null)
  return { organization, member }
}

export const listMemberRoles = (ask: Ask): ExtHttpReply =>
  paged(ask.query, 'roles', ask.directory.rolesOf(memberOf(ask).member).map(shownRole))

/** All of the roles named, or none when one of them does not exist. */
export function changeMemberRoles(
  ask: Ask,
  next: (has: readonly string[], named: readonly string[]) => string[],
): ExtHttpReply {
  const { organization, member } = memberOf(ask)
  const roles = next(member.roles, existingRoles(ask))
  const members = organization.members.map(one => (one === member ? { ...member, roles } : one))
  ask.directory.putOrganization({ ...organization, members })
  return done()
}

function shownInvitation(invitation: Auth0Invitation) {
  const { ticket, organization, client, inviter, email, roles, url, ...rest } = invitation
  return {
    ...{ ...rest, organization_id: organization, client_id: client, ticket_id: ticket },
    ...{ inviter: { name: inviter }, invitee: { email }, invitation_url: url },
    ...(roles.length === 0 ? {} : { roles }),
  }
}

/** The newest first. Auth0 names no field that says how one was used, so in the lab a used one is gone. */
export function listInvitations(ask: Ask): ExtHttpReply {
  const { id } = organizationOf(ask)
  const own = ask.directory.invitations.filter(({ organization }) => organization === id)
  return paged(ask.query, 'invitations', own.map(shownInvitation).reverse())
}

// kovo-cap: physical:AUTH0_INVITATION_LIFETIME (Auth0's own default of `ttl_sec`, seven days)
const INVITATION_LIFETIME_SEC = 604_800
// kovo-cap: physical:AUTH0_INVITATION_LONGEST (Auth0's own maximum of `ttl_sec`, thirty days)
const INVITATION_LONGEST_SEC = 2_592_000
// kovo-cap: physical:AUTH0_TICKET_BYTES (Auth0's own tickets: 32 characters)
const TICKET_BYTES = 16

const newInvitation = z.strictObject({
  inviter: z.strictObject({ name: text }),
  invitee: z.strictObject({ email: z.email() }),
  client_id: text,
  /** 0 stands for the default. */
  ttl_sec: z.int().min(0).max(INVITATION_LONGEST_SEC).optional(),
  roles: z.array(text).min(1).optional(),
  send_invitation_email: z.boolean().optional(),
})

export function createInvitation(ask: Ask): ExtHttpReply {
  const { provider, directory, nowMs, sendMail } = ask
  const organization = organizationOf(ask)
  const asked = read(newInvitation, ask)
  const refused = (message: string): Auth0ManagementRefusal =>
    new Auth0ManagementRefusal(400, message, 'invalid_body')
  const client = provider.clients.find(({ clientId }) => clientId === asked.client_id)
  if (client === undefined) throw refused('The specified client_id does not exist.')
  if (client.loginUri === undefined) {
    throw refused(
      'A default login route is required to generate the invitation url. In the lab it is `loginUri` of this ' +
        'client in signIn.auth0.clients of .kovo/lab.json.',
    )
  }
  const { roles = [] } = asked
  if (!roles.every(id => directory.roles.some(role => role.id === id)))
    throw refused('One or more of the specified roles do not exist')
  const ticket = randomBytes(TICKET_BYTES).toString('hex')
  const link = new URL(client.loginUri)
  link.searchParams.set('invitation', ticket)
  link.searchParams.set('organization', organization.id)
  link.searchParams.set('organization_name', organization.name)
  const lifetimeSec = asked.ttl_sec || INVITATION_LIFETIME_SEC
  const invitation: Auth0Invitation = {
    ...{ id: auth0Id('uinv'), ticket, organization: organization.id, client: client.clientId },
    ...{ inviter: asked.inviter.name, email: asked.invitee.email.toLowerCase() },
    ...{ roles: [...new Set(roles)], url: link.href, created_at: noted(nowMs) },
    expires_at: noted(nowMs + lifetimeSec * 1000),
  }
  directory.invite(invitation)
  if (asked.send_invitation_email !== false)
    sendMail(invitationMail(provider.domain, invitation, organization))
  // Auth0's description says 200 here, not 201.
  return ok(shownInvitation(invitation))
}

function invitationMail(
  domain: string,
  { inviter, email, url, expires_at }: Auth0Invitation,
  { display_name }: Auth0Organization,
): OutgoingMail {
  return {
    from: `no-reply@${domain}`,
    to: email,
    subject: `Join ${display_name}`,
    text: `${inviter} invites you to ${display_name}. Sign in here to accept:\n\n${url}\n\nThe link is good until ${expires_at}.\n`,
  }
}

export function deleteInvitation(ask: Ask): ExtHttpReply {
  const { directory, second } = ask
  const { id } = organizationOf(ask)
  const found = directory.invitations.find(one => one.id === second && one.organization === id)
  if (found === undefined)
    throw new Auth0ManagementRefusal(404, 'The invitation does not exist.', 'inexistent_invitation')
  directory.endInvitation(found.id)
  return done()
}
