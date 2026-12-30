// The Clerk organizations of a lab's test accounts. In a new Clerk app every user has to belong to one, and until then the app sees
// the account as signed out. So the account joins the organization named like its tenant, which Kovo creates when there is none.
// Clerk is asked each time who exists and who belongs where: Kovo keeps no copy of it.
import { clerkBackend, findClerkUser } from './lab-clerk.mjs'

/**
 * @typedef {{ email: string, tenant: string, privilege: string | null }} OrganizationAccount
 * @typedef {{ kind: 'joined', role: string, created: boolean } | { kind: 'member', role: string }
 *   | { kind: 'failed', reason: string }} Membership `joined`: it is new in the organization, which `created` says is new too;
 *   `member`: it was in it already, and stays with the role it has
 */

/** One page of a list, as Clerk's API lets a caller ask for it. */
const PAGE = 100

/** @param {string | null} privilege the account's, as Kovo knows it @returns {string} Clerk's role */
const clerkRole = privilege => (privilege === 'owner' || privilege === 'admin' ? 'org:admin' : 'org:member')

/**
 * Every entry of one of Clerk's lists.
 * @param {ReturnType<typeof clerkBackend>} clerk @param {string} path
 * @returns {Promise<{ kind: 'all', entries: any[] } | { kind: 'failed', detail: string }>}
 */
async function listAll(clerk, path) {
  /** @type {any[]} */
  const entries = []
  for (;;) {
    const offset = entries.length === 0 ? '' : `&offset=${entries.length}`
    const page = await clerk('GET', `${path}?limit=${PAGE}${offset}`)
    if (page.kind === 'failed') return page
    if (!Array.isArray(page.body?.data)) return { kind: 'failed', detail: 'its answer holds no list' }
    entries.push(...page.body.data)
    if (page.body.data.length < PAGE) return { kind: 'all', entries }
  }
}

/**
 * Why Clerk took the account into no organization, in Clerk's own numbers when that is full.
 * @param {ReturnType<typeof clerkBackend>} clerk @param {string} id the organization's @param {OrganizationAccount} account
 * @param {string} detail
 */
async function refusal(clerk, id, { email, tenant }, detail) {
  const seen = await clerk('GET', `/v1/organizations/${encodeURIComponent(id)}?include_members_count=true`)
  const { members_count: members, max_allowed_memberships: most } = (seen.kind === 'answer' && seen.body) || {}
  const refused = `Clerk refused ${email} as a member of the organization "${tenant}": ${detail}`
  // For Clerk, 0 is no limit.
  if (!(Number.isInteger(members) && Number.isInteger(most) && most > 0 && members >= most)) return refused
  return `The Clerk organization "${tenant}" is full: it has ${members} members, and this Clerk app allows ${most} in each. ${refused}. `
    + 'Use an account that is in it already, or give this one another tenant'
}

/**
 * Make a Clerk user a member of the organization named like its tenant.
 * @param {import('./lab-clerk.mjs').ClerkFetch} fetch @param {string} secretKey @param {string} userId in Clerk
 * @param {OrganizationAccount} account @returns {Promise<Membership>}
 */
export async function joinOrganization(fetch, secretKey, userId, account) {
  const { email, tenant, privilege } = account
  const clerk = clerkBackend(fetch, secretKey)
  /** @param {string} what @param {string} detail @returns {Membership} */
  const failed = (what, detail) => ({ kind: 'failed', reason: `Clerk refused ${what}: ${detail}` })
  const listed = await listAll(clerk, '/v1/organizations')
  if (listed.kind === 'failed') return failed('to list its organizations', listed.detail)
  let organization = listed.entries.find(({ name }) => name === tenant)
  const created = organization === undefined
  if (created) {
    // Only the name: with `created_by`, that user would become an administrator of it.
    const made = await clerk('POST', '/v1/organizations', { name: tenant })
    if (made.kind === 'failed') return failed(`to create the organization "${tenant}"`, made.detail)
    organization = made.body
  }
  if (typeof organization?.id !== 'string') return failed(`the organization "${tenant}"`, 'its answer has no organization id')
  const { id } = organization
  const memberships = await listAll(clerk, `/v1/users/${encodeURIComponent(userId)}/organization_memberships`)
  if (memberships.kind === 'failed') return failed(`to list the organizations of ${email}`, memberships.detail)
  const member = memberships.entries.find(m => m?.organization?.id === id)
  if (member !== undefined) return { kind: 'member', role: String(member.role) }
  const role = clerkRole(privilege)
  const joined = await clerk('POST', `/v1/organizations/${encodeURIComponent(id)}/memberships`, { user_id: userId, role })
  if (joined.kind === 'failed') return { kind: 'failed', reason: await refusal(clerk, id, account, joined.detail) }
  return { kind: 'joined', role, created }
}

/**
 * The same for an account that Kovo did not create in Clerk. Only in the Clerk app Kovo made: who belongs where in the user's own
 * instance is theirs to say.
 * @param {import('./lab-clerk.mjs').ClerkFetch} fetch @param {import('./lab-clerk.mjs').PersonaClerk} clerk
 * @param {{ email: string, tenant: string | null, privilege: string | null }} account
 * @returns {Promise<{ kind: 'not_needed' } | Membership>} `not_needed`: also when Clerk has no such user
 */
export async function joinAsExistingUser(fetch, clerk, { email, tenant, privilege }) {
  if (clerk.kind === 'none' || !clerk.organizations || clerk.devApp === 'user' || tenant === null) return { kind: 'not_needed' }
  const user = await findClerkUser(fetch, clerk.secretKey, email)
  if (user.kind === 'failed') return { kind: 'failed', reason: `Clerk refused to look up ${email}: ${user.detail}` }
  return user.kind === 'none' ? { kind: 'not_needed' } : joinOrganization(fetch, clerk.secretKey, user.id, { email, tenant, privilege })
}

/** What to say of a membership, with a space before it. @param {string} tenant @param {Exclude<Membership, { kind: 'failed' }>} membership
 * @param {string | null} privilege */
export function membershipNote(tenant, membership, privilege) {
  if (membership.kind === 'joined') {
    return ` It is ${membership.role} of the Clerk organization "${tenant}"${membership.created ? ', which Kovo created' : ''}.`
  }
  const wanted = clerkRole(privilege)
  const other = membership.role === wanted ? '' : `, not ${wanted} as its privilege says: Kovo left that as it is`
  return ` It was in the Clerk organization "${tenant}" already, as ${membership.role}${other}.`
}
