/**
 * The organizations of the lab's Auth0 tenant: one per customer company, with the accounts that are its members. Pure functions over
 * the settings; `lab-idp-auth0.ts` puts them into the tenant's rules.
 *
 * `org_id` is in the ID token and in the access token, and `org_name` beside it only when the tenant is set to it
 * (https://auth0.com/docs/manage-users/organizations/using-tokens, read on 2026-12-30). Names are in lower case there, and Auth0's
 * libraries compare them so, whichever way the app writes them.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { OidcAdmission, OidcOrganizationAsk } from './ext-oidc-tokens.ts'
import type { LabIdpAuth0Config } from './lab-idp-config.ts'

/** What a sign-in request says about an organization; `not_taken`: its client signs in without one. */
export function askedOrganization(
  { clients }: LabIdpAuth0Config,
  asked: URLSearchParams,
): OidcOrganizationAsk | { readonly kind: 'not_taken' } {
  const usage = clients.find(c => c.clientId === asked.get('client_id'))?.organizationUsage
  // An empty one counts as none, like an empty `audience`.
  const named = asked.get('organization') || null
  if (named !== null) return usage === 'deny' ? { kind: 'not_taken' } : { kind: 'named', named }
  return { kind: usage === 'require' ? 'first' : 'none' }
}

/**
 * The one place that asks for a membership, for a sign-in and for a renewal. An organization that does not exist gets the answer of
 * one the account is no member of. `memberOf`: the numbers of the account's organizations, in the order of the lab file.
 */
export function admitToOrganization(
  { organizations }: LabIdpAuth0Config,
  memberOf: readonly string[],
  asked: OidcOrganizationAsk,
): OidcAdmission {
  const own = organizations.filter(({ id }) => memberOf.includes(id))
  const into = (organization: (typeof own)[number] | undefined): OidcAdmission =>
    organization === undefined
      ? { kind: 'no_member' }
      : { kind: 'admitted', organization: organization.id }
  switch (asked.kind) {
    case 'none':
      return { kind: 'admitted', organization: null }
    case 'first':
      return into(own[0])
    case 'named':
      return into(own.find(o => o.id === asked.named || o.name === asked.named.toLowerCase()))
    default:
      return assertNever(asked, 'OidcOrganizationAsk')
  }
}

/** What both tokens say of the organization the account signed in to; nothing for null. */
export function organizationClaims(
  { organizations, organizationNames }: LabIdpAuth0Config,
  organization: string | null,
): Readonly<Record<string, string>> {
  const own = organizations.find(({ id }) => id === organization)
  if (own === undefined) return {}
  return { org_id: own.id, ...(organizationNames ? { org_name: own.name } : {}) }
}
