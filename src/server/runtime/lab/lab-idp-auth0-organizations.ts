/**
 * The organizations of the lab's Auth0 tenant: one per customer company, with the accounts that are its members. Functions over the
 * tenant's {@link Auth0Directory}, or over the settings when no app may change it; `lab-idp-auth0.ts` puts them into the tenant's rules.
 *
 * `org_id` is in the ID token and in the access token, and `org_name` beside it only when the tenant is set to it
 * (https://auth0.com/docs/manage-users/organizations/using-tokens, read on 2026-12-30). Names are in lower case there, and Auth0's
 * libraries compare them so, whichever way the app writes them.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { OidcAdmission, OidcOrganizationAsk } from './ext-oidc-tokens.ts'
import { auth0UserId } from './lab-idp-auth0-directory.ts'
import type { Auth0Directory } from './lab-idp-auth0-directory.ts'
import type { LabIdpAuth0Config } from './lab-idp-config.ts'

/** `directory`: null while no client may change the tenant; then the settings say everything. */
export interface Auth0Members {
  readonly provider: LabIdpAuth0Config
  readonly directory: Auth0Directory | null
}

type Organization = LabIdpAuth0Config['organizations'][number]

/** Every organization the tenant has now. */
export const organizationsIn = ({ provider, directory }: Auth0Members): readonly Organization[] =>
  directory?.organizations ?? provider.organizations

/** Those the account is a member of, in the order of the lab file and then as they were made. */
function organizationsOf(
  { provider, directory }: Auth0Members,
  sub: string,
): readonly Organization[] {
  if (directory !== null) return directory.organizationsOf(sub)
  const own = provider.accounts.find(({ email }) => auth0UserId(provider, email) === sub)
  return provider.organizations.filter(({ id }) => own?.organizations.includes(id))
}

/** What a sign-in request says about an organization; `not_taken`: its client signs in without one. */
export function askedOrganization(
  { clients }: LabIdpAuth0Config,
  asked: URLSearchParams,
): OidcOrganizationAsk | { readonly kind: 'not_taken' } {
  const clientId = asked.get('client_id') ?? ''
  const usage = clients.find(c => c.clientId === clientId)?.organizationUsage
  // An empty one counts as none, like an empty `audience`.
  const named = asked.get('organization') || null
  if (named === null) return { kind: usage === 'require' ? 'first' : 'none' }
  if (usage === 'deny') return { kind: 'not_taken' }
  const ticket = asked.get('invitation')
  return ticket === null ? { kind: 'named', named } : { kind: 'invited', named, ticket, clientId }
}

/**
 * The one place that asks for a membership, for a sign-in and for a renewal. An organization that does not exist gets the answer of
 * one the account is no member of.
 */
export function admitToOrganization(
  members: Auth0Members,
  sub: string,
  asked: OidcOrganizationAsk,
  nowMs: number,
): OidcAdmission {
  const own = organizationsOf(members, sub)
  const into = (organization: Organization | undefined): OidcAdmission =>
    organization === undefined
      ? { kind: 'no_member' }
      : { kind: 'admitted', organization: organization.id }
  switch (asked.kind) {
    case 'none':
      return { kind: 'admitted', organization: null }
    case 'first':
      return into(own[0])
    case 'named':
      return into(own.find(isNamed(asked.named)))
    case 'invited':
      return members.directory === null
        ? { kind: 'not_invited' }
        : acceptInvitation(members.directory, sub, asked, nowMs)
    default:
      return assertNever(asked, 'OidcOrganizationAsk')
  }
}

const isNamed =
  (named: string) =>
  ({ id, name }: Organization): boolean =>
    id === named || name === named.toLowerCase()

/**
 * Makes the account a member, with the roles of its invitation, and ends the invitation. It is for the account with the address it was
 * sent to, at the app it was made for, until its time is over; anyone else leaves it as it is. Whoever has the link has read the mail,
 * so the address counts as confirmed from then on.
 */
function acceptInvitation(
  directory: Auth0Directory,
  sub: string,
  { named, ticket, clientId }: Extract<OidcOrganizationAsk, { kind: 'invited' }>,
  nowMs: number,
): OidcAdmission {
  const user = directory.user(sub)
  const organization = directory.organizations.find(isNamed(named))
  const invitation = directory.invitations.find(one => one.ticket === ticket)
  if (
    user === null ||
    organization === undefined ||
    invitation === undefined ||
    invitation.organization !== organization.id ||
    invitation.client !== clientId ||
    invitation.email !== user.email ||
    Date.parse(invitation.expires_at) <= nowMs
  )
    return { kind: 'not_invited' }
  directory.endInvitation(invitation.id)
  directory.join(organization, sub, invitation.roles)
  if (!user.email_verified)
    directory.put({ ...user, email_verified: true, updated_at: new Date(nowMs).toISOString() })
  return { kind: 'admitted', organization: organization.id }
}

/** What both tokens say of the organization the account signed in to; nothing for null. */
export function organizationClaims(
  members: Auth0Members,
  organization: string | null,
): Readonly<Record<string, string>> {
  const own = organizationsIn(members).find(({ id }) => id === organization)
  if (own === undefined) return {}
  return { org_id: own.id, ...(members.provider.organizationNames ? { org_name: own.name } : {}) }
}
