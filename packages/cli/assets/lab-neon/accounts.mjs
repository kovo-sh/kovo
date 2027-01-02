// The accounts and organizations of the settings, made by Better Auth itself, so they are as if it had been asked for them. What is
// there already stays as it is, also where it differs from the settings by now: the app may have changed it.
import { getOrgAdapter } from 'better-auth/plugins/organization'

/**
 * @param {ReturnType<typeof import('./auth.mjs').createLabAuth>} auth
 * @param {Pick<import('./settings.mjs').AuthSettings, 'accounts' | 'organizations'>} settings
 */
export async function makeAccounts(auth, { accounts, organizations }) {
  const context = await auth.$context
  const inOrganizations = getOrgAdapter(context)
  /** The number of each account by its address in the settings. @type {Map<string, string>} */
  const numbers = new Map()
  for (const { id, email, name, password, emailVerified, role } of accounts) {
    const found = (await context.internalAdapter.findUserById(id)) ?? (await context.internalAdapter.findUserByEmail(email))?.user
    const user = found ?? (await auth.api.createUser({ body: { email, name, password, role, data: { id, emailVerified } } })).user
    numbers.set(email, user.id)
  }
  for (const { id, name, slug, members } of organizations) {
    const found = (await inOrganizations.findOrganizationById(id)) ?? (await inOrganizations.findOrganizationBySlug(slug))
    const organization =
      found ?? (await inOrganizations.createOrganization({ organization: { id, name, slug, createdAt: new Date() } }))
    for (const { email, role } of members) {
      const userId = /** @type {string} */ (numbers.get(email))
      if (await inOrganizations.findMemberByOrgId({ userId, organizationId: organization.id })) continue
      await auth.api.addMember({ body: { userId, organizationId: organization.id, role } })
    }
  }
}
