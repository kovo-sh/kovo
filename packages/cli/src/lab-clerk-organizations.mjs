// The Clerk organizations of a lab's test accounts. In a new Clerk app every user has to belong to one, and until then the app sees
// the account as signed out. So the account joins the organization named like its tenant, which Kovo creates when there is none.
// Clerk is asked each time who exists and who belongs where: Kovo keeps no copy of it.
import { clerkBackend, clerkNotDone, findClerkUser } from './lab-clerk.mjs'

/**
 * @typedef {{ email: string, tenant: string, privilege: string | null }} OrganizationAccount
 * @typedef {{ kind: 'joined', role: string, created: boolean } | { kind: 'member', role: string }
 *   | import('./lab-clerk.mjs').ClerkNotDone} Membership `joined`: it is new in the organization, which `created` says is new too;
 *   `member`: it was in it already, and stays with the role it has
 */

/** One page of a list, as Clerk's API lets a caller ask for it. */
const PAGE = 100

/** @param {string | null} privilege the account's, as Kovo knows it @returns {string} Clerk's role */
const clerkRole = privilege => (privilege === 'owner' || privilege === 'admin' ? 'org:admin' : 'org:member')

/**
 * Every entry of one of Clerk's lists.
 * @param {ReturnType<typeof clerkBackend>} clerk @param {string} path
 * @returns {Promise<{ kind: 'all', entries: any[] } | import('./lab-clerk.mjs').ClerkFailure>}
 */
async function listAll(clerk, path) {
  /** @type {any[]} */
  const entries = []
  for (;;) {
    const offset = entries.length === 0 ? '' : `&offset=${entries.length}`
    const page = await clerk('GET', `${path}?limit=${PAGE}${offset}`)
    if (page.kind === 'failed') return page
    if (!Array.isArray(page.body?.data)) return { kind: 'failed', status: 200, detail: 'its answer holds no list' }
    entries.push(...page.body.data)
    if (page.body.data.length < PAGE) return { kind: 'all', entries }
  }
}

/** Every organization a user of Clerk is in. @param {ReturnType<typeof clerkBackend>} clerk @param {string} userId */
const membershipsOf = (clerk, userId) => listAll(clerk, `/v1/users/${encodeURIComponent(userId)}/organization_memberships`)

/**
 * Why Clerk took the account into no organization, in Clerk's own numbers when that is full.
 * @param {ReturnType<typeof clerkBackend>} clerk @param {string} id the organization's @param {string} tenant its name
 * @param {string} refused what Clerk said
 */
async function refusal(clerk, id, tenant, refused) {
  const seen = await clerk('GET', `/v1/organizations/${encodeURIComponent(id)}?include_members_count=true`)
  const { members_count: members, max_allowed_memberships: most } = (seen.kind === 'answer' && seen.body) || {}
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
  const listed = await listAll(clerk, '/v1/organizations')
  if (listed.kind === 'failed') return clerkNotDone('to list its organizations', listed)
  let organization = listed.entries.find(({ name }) => name === tenant)
  const created = organization === undefined
  if (created) {
    // Only the name: with `created_by`, that user would become an administrator of it.
    const made = await clerk('POST', '/v1/organizations', { name: tenant })
    if (made.kind === 'failed') return clerkNotDone(`to create the organization "${tenant}"`, made)
    organization = made.body
  }
  if (typeof organization?.id !== 'string')
    return clerkNotDone(`the organization "${tenant}"`, { status: 200, detail: 'its answer has no organization id' })
  const { id } = organization
  const memberships = await membershipsOf(clerk, userId)
  if (memberships.kind === 'failed') return clerkNotDone(`to list the organizations of ${email}`, memberships)
  const member = memberships.entries.find(m => m?.organization?.id === id)
  if (member !== undefined) return { kind: 'member', role: String(member.role) }
  const role = clerkRole(privilege)
  const joined = await clerk('POST', `/v1/organizations/${encodeURIComponent(id)}/memberships`, { user_id: userId, role })
  if (joined.kind === 'failed') {
    const why = clerkNotDone(`${email} as a member of the organization "${tenant}"`, joined)
    return joined.status === null ? why : { ...why, reason: await refusal(clerk, id, tenant, why.reason) }
  }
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
  if (user.kind === 'failed') return clerkNotDone(`to look up ${email}`, user)
  return user.kind === 'none' ? { kind: 'not_needed' } : joinOrganization(fetch, clerk.secretKey, user.id, { email, tenant, privilege })
}

/**
 * Whether Clerk has an account in no organization at all. `unknown`: Clerk does not have the account, or did not say.
 * @param {import('./lab-clerk.mjs').ClerkFetch} fetch @param {Extract<import('./lab-clerk.mjs').PersonaClerk, { kind: 'clerk' }>} clerk
 * @param {string} email @returns {Promise<'in_one' | 'in_none' | 'unknown'>}
 */
export async function organizationsOf(fetch, clerk, email) {
  const user = await findClerkUser(fetch, clerk.secretKey, email)
  if (user.kind !== 'user') return 'unknown'
  const backend = clerkBackend(fetch, clerk.secretKey)
  const memberships = await membershipsOf(backend, user.id)
  if (memberships.kind === 'all') return memberships.entries.length === 0 ? 'in_none' : 'in_one'
  // Clerk may list no memberships while the organizations of the app are off, and then nobody is in one. In the user's own instance
  // that means that their app does not use them.
  if (memberships.status === null || clerk.devApp === 'user') return 'unknown'
  const settings = await backend('GET', '/v1/instance/organization_settings')
  return settings.kind === 'answer' && settings.body?.enabled === false ? 'in_none' : 'unknown'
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
