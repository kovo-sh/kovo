// The Clerk organizations of a lab's test accounts. In a new Clerk app every user has to belong to one, and until then the app sees
// the account as signed out. So the account joins the organization named like its tenant, which Kovo creates when there is none.
// Clerk is asked each time who exists and who belongs where: Kovo keeps no copy of it.
//
// An app may compare the role with a word of its own (`org:manager`): `--clerk-role` names it. A new role has no permissions, since
// only the app's code knows which it asks for.
import { clerkBackend, clerkNotDone, findClerkUser } from './lab-clerk.mjs'

/**
 * @typedef {{ email: string, tenant: string, privilege: string | null, clerkRole: string | null }} OrganizationAccount `clerkRole`:
 *   the role it is to have at Clerk, null for the one that its privilege says
 * @typedef {{ kind: 'joined', organizationId: string, role: string, created: boolean }
 *   | { kind: 'changed', organizationId: string, role: string, before: string }
 *   | { kind: 'member', organizationId: string, role: string }} InOrganization `joined`: it is new in the organization, which `created`
 *   says is new too; `changed`: it was in it already, and Kovo gave it another role; `member`: it was in it already, with the role it has
 * @typedef {InOrganization | import('./lab-clerk.mjs').ClerkNotDone} Membership
 * @typedef {Extract<import('./lab-clerk.mjs').PersonaClerk, { kind: 'clerk' }>} ClerkOfLab
 */

/** One page of a list, as Clerk's API lets a caller ask for it. */
const PAGE = 100

/** @param {string | null} privilege the account's, as Kovo knows it @returns {string} Clerk's role */
const roleOfPrivilege = privilege => (privilege === 'owner' || privilege === 'admin' ? 'org:admin' : 'org:member')

/** The first version of Clerk's API, which a request without one may get, has no address for the roles. */
const ROLES_API_VERSION = '2025-11-10'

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
 * See to it that a role of the app's own exists before an account gets it. Kovo makes one only in the Clerk app it created: the user's
 * own instance has the roles they gave it.
 * @param {import('./lab-clerk.mjs').ClerkFetch} fetch @param {ClerkOfLab} clerk @param {string} role
 * @returns {Promise<{ kind: 'there' } | { kind: 'made' } | import('./lab-clerk.mjs').ClerkNotDone>}
 */
export async function readyClerkRole(fetch, { secretKey, devApp }, role) {
  const backend = clerkBackend(fetch, secretKey, ROLES_API_VERSION)
  const listed = await listAll(backend, '/v1/organization_roles')
  if (listed.kind === 'failed') return clerkNotDone('to list the roles of its organizations', listed)
  const roles = listed.entries.map(entry => String(entry?.key))
  if (roles.includes(role)) return { kind: 'there' }
  if (devApp === 'user') {
    const reason = `The user's own Clerk instance has no role ${role}, and Kovo adds none there. Its roles are ${roles.join(', ')}. `
      + 'Use one of them, or ask the user to add this one in Clerk'
    return { kind: 'failed', reason, check: null }
  }
  // An organization takes only the roles of its role set, and a new one has the initial set.
  const made = await backend('POST', '/v1/organization_roles',
    { name: role.slice(role.indexOf(':') + 1), key: role, include_in_initial_role_set: true })
  return made.kind === 'failed' ? clerkNotDone(`to create the role ${role}`, made) : { kind: 'made' }
}

/**
 * Make a Clerk user a member of the organization named like its tenant. One that is in it already keeps its role, unless the account
 * names one and the Clerk app is Kovo's.
 * @param {import('./lab-clerk.mjs').ClerkFetch} fetch @param {ClerkOfLab} lab @param {string} userId in Clerk
 * @param {OrganizationAccount} account its `clerkRole` exists: {@link readyClerkRole} @returns {Promise<Membership>}
 */
export async function joinOrganization(fetch, { secretKey, devApp }, userId, account) {
  const { email, tenant, privilege, clerkRole } = account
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
  if (member !== undefined) {
    const before = String(member.role)
    if (clerkRole === null || clerkRole === before || devApp === 'user') return { kind: 'member', organizationId: id, role: before }
    const changed = await clerk('PATCH', `/v1/organizations/${encodeURIComponent(id)}/memberships/${encodeURIComponent(userId)}`,
      { role: clerkRole })
    return changed.kind === 'failed'
      ? clerkNotDone(`the role ${clerkRole} for ${email} in the organization "${tenant}"`, changed)
      : { kind: 'changed', organizationId: id, role: clerkRole, before }
  }
  const role = clerkRole ?? roleOfPrivilege(privilege)
  const joined = await clerk('POST', `/v1/organizations/${encodeURIComponent(id)}/memberships`, { user_id: userId, role })
  if (joined.kind === 'failed') {
    const why = clerkNotDone(`${email} as a member of the organization "${tenant}"`, joined)
    return joined.status === null ? why : { ...why, reason: await refusal(clerk, id, tenant, why.reason) }
  }
  return { kind: 'joined', organizationId: id, role, created }
}

/**
 * Where an account is a member now, asked without changing anything.
 * @param {import('./lab-clerk.mjs').ClerkFetch} fetch @param {string} secretKey @param {string} userId in Clerk
 * @param {{ email: string, tenant: string }} account
 * @returns {Promise<Extract<InOrganization, { kind: 'member' }> | { kind: 'none' } | import('./lab-clerk.mjs').ClerkNotDone>} `none`: not
 *   in the organization of its tenant
 */
export async function membershipNow(fetch, secretKey, userId, { email, tenant }) {
  const memberships = await membershipsOf(clerkBackend(fetch, secretKey), userId)
  if (memberships.kind === 'failed') return clerkNotDone(`to list the organizations of ${email}`, memberships)
  const member = memberships.entries.find(m => m?.organization?.name === tenant)
  return member === undefined
    ? { kind: 'none' } : { kind: 'member', organizationId: String(member.organization.id), role: String(member.role) }
}

/**
 * The same for an account that Kovo did not create in Clerk. Only in the Clerk app Kovo made: who belongs where in the user's own
 * instance is theirs to say.
 * @param {import('./lab-clerk.mjs').ClerkFetch} fetch @param {import('./lab-clerk.mjs').PersonaClerk} clerk
 * @param {{ email: string, tenant: string | null, privilege: string | null, clerkRole: string | null }} account
 * @returns {Promise<{ kind: 'not_needed' } | Membership>} `not_needed`: also when Clerk has no such user
 */
export async function joinAsExistingUser(fetch, clerk, { email, tenant, privilege, clerkRole }) {
  if (clerk.kind === 'none' || !clerk.organizations || clerk.devApp === 'user' || tenant === null) return { kind: 'not_needed' }
  const user = await findClerkUser(fetch, clerk.secretKey, email)
  if (user.kind === 'failed') return clerkNotDone(`to look up ${email}`, user)
  if (user.kind === 'none') return { kind: 'not_needed' }
  const role = clerkRole === null ? { kind: /** @type {const} */ ('there') } : await readyClerkRole(fetch, clerk, clerkRole)
  return role.kind === 'failed' ? role : joinOrganization(fetch, clerk, user.id, { email, tenant, privilege, clerkRole })
}

/**
 * Whether Clerk has an account in no organization at all, while the organizations of the app are on. While they are off nobody is in
 * one, and every user signs in without. `unknown`: they are off, Clerk does not have the account, or did not say.
 * @param {import('./lab-clerk.mjs').ClerkFetch} fetch @param {Extract<import('./lab-clerk.mjs').PersonaClerk, { kind: 'clerk' }>} clerk
 * @param {string} email @returns {Promise<'in_one' | 'in_none' | 'unknown'>}
 */
export async function organizationsOf(fetch, clerk, email) {
  const user = await findClerkUser(fetch, clerk.secretKey, email)
  if (user.kind !== 'user') return 'unknown'
  const backend = clerkBackend(fetch, clerk.secretKey)
  const memberships = await membershipsOf(backend, user.id)
  if (memberships.kind === 'failed') return 'unknown'
  if (memberships.entries.length > 0) return 'in_one'
  const settings = await backend('GET', '/v1/instance/organization_settings')
  return settings.kind === 'answer' && settings.body?.enabled === true ? 'in_none' : 'unknown'
}

/**
 * What to say of a membership, with a space before it.
 * @param {ClerkOfLab['devApp']} devApp whose Clerk app it is
 * @param {Pick<OrganizationAccount, 'tenant' | 'privilege' | 'clerkRole'>} account @param {InOrganization} membership
 */
export function membershipNote(devApp, { tenant, privilege, clerkRole }, membership) {
  const { kind, role, organizationId } = membership
  const id = ` The id of that organization is ${organizationId}.`
  switch (kind) {
    case 'joined':
      return ` It is ${role} of the Clerk organization "${tenant}"${membership.created ? ', which Kovo created' : ''}.${id}`
    case 'changed':
      return ` It was in the Clerk organization "${tenant}" already, as ${membership.before}, and Kovo made it ${role}.${id}`
    case 'member': {
      const wanted = clerkRole ?? roleOfPrivilege(privilege)
      const left = clerkRole !== null && devApp === 'user'
        ? `, not ${wanted}: Kovo changes no member of the user's own Clerk instance, so ask the user to change the role there`
        : `, not ${wanted} as its ${clerkRole === null ? 'privilege' : '`--clerk-role`'} says: Kovo left that as it is`
      return ` It was in the Clerk organization "${tenant}" already, as ${role}${role === wanted ? '' : left}.${id}`
    }
    default:
      throw new Error(`unexpected Clerk membership ${JSON.stringify(kind)}`)
  }
}
