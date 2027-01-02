/**
 * The users, roles, organizations and invitations of the lab's Auth0 tenant, once a client of it may change them through the Management
 * API (`lab-idp-auth0-management.ts`). They are made from the lab file at the first start, and saved with every change. What no call can
 * change stays in the settings, such as rights at the app's APIs. Synchronous, no I/O, no log.
 *
 * Every lab clone gets a {@link Auth0Directory.copy}, so a change by one is in no other and not in the lab.
 */
import { createHash, randomBytes } from 'node:crypto'
import { z } from 'zod'
import type { LabIdpAccount, LabIdpAuth0Config } from './lab-idp-config.ts'

/** Auth0's own name for the user store that every new tenant has; the lab's tenant has no other. */
export const AUTH0_USER_STORE = 'Username-Password-Authentication'

const metadata = z.record(z.string(), z.json())
/** Null: the user has none. */
const text = z.string().min(1).nullable()
const userSchema = z.strictObject({
  user_id: z.string().min(1),
  /** In lower case, as Auth0 saves it. */
  email: z.string().min(1),
  email_verified: z.boolean(),
  password: z.string().min(1),
  blocked: z.boolean(),
  name: text,
  nickname: text,
  picture: text,
  given_name: text,
  family_name: text,
  user_metadata: metadata,
  app_metadata: metadata,
  /** The ids of its roles. */
  roles: z.array(z.string().min(1)),
  /** From the lab file; Auth0 has no groups, only what the tenant's own code puts in a claim. */
  groups: z.array(z.string().min(1)),
  created_at: z.iso.datetime(),
  updated_at: z.iso.datetime(),
})
export type Auth0User = z.infer<typeof userSchema>

const roleSchema = z.strictObject({ id: z.string().min(1), name: z.string().min(1) })
export type Auth0Role = z.infer<typeof roleSchema>

const organizationSchema = z.strictObject({
  id: z.string().min(1),
  name: z.string().min(1),
  display_name: z.string().min(1),
  /** How the tenant's pages look for it. The lab only keeps it. */
  branding: z.strictObject({
    logo_url: z.url().nullable().optional(),
    colors: z.strictObject({ primary: z.string(), page_background: z.string() }).optional(),
  }),
  metadata: z.record(z.string(), z.string()),
  /** `roles`: the ids of those a member has in this organization, beside its own as a user. */
  members: z.array(
    z.strictObject({ user_id: z.string().min(1), roles: z.array(z.string().min(1)) }),
  ),
})
export type Auth0Organization = z.infer<typeof organizationSchema>
export type Auth0Member = Auth0Organization['members'][number]

const invitationSchema = z.strictObject({
  id: z.string().min(1),
  /** The secret of the link in the mail. */
  ticket: z.string().min(1),
  organization: z.string().min(1),
  /** The app whose link it is; no other one takes it. */
  client: z.string().min(1),
  inviter: z.string().min(1),
  email: z.string().min(1),
  /** The ids of the roles that the new member gets in the organization. */
  roles: z.array(z.string().min(1)),
  url: z.url(),
  created_at: z.iso.datetime(),
  expires_at: z.iso.datetime(),
})
export type Auth0Invitation = z.infer<typeof invitationSchema>

const stateSchema = z.strictObject({
  roles: z.array(roleSchema),
  users: z.array(userSchema),
  /** The ids of deleted users. Nobody gets one again: codes and renewal tokens of the old user would be the new one's. */
  deleted: z.array(z.string().min(1)),
  organizations: z.array(organizationSchema),
  /** Those nobody has used or taken back yet, the oldest first. */
  invitations: z.array(invitationSchema),
})
type Auth0DirectoryState = z.infer<typeof stateSchema>
/** As saved: a state from before an app could change organizations has none of the last two. */
export const auth0DirectorySchema = stateSchema.partial({ organizations: true, invitations: true })
type SavedDirectory = z.infer<typeof auth0DirectorySchema>

const digest = (...parts: string[]): string =>
  createHash('sha256').update(parts.join('\0')).digest('hex')

/** The user id of an account: the one the lab file gives, else one that follows from the address. */
export function auth0UserId({ accounts }: LabIdpAuth0Config, email: string): string {
  const own = accounts.find(a => a.email === email)
  if (own === undefined) throw new Error('lab Auth0: an account has no settings of its own')
  return own.id ?? `auth0|${digest('auth0', email).slice(0, 24)}`
}

/** What Auth0 makes up for a user that has only an address. */
export function auth0ProfileOf(email: string): { nickname: string; picture: string } {
  const [nickname = email] = email.split('@')
  // Auth0 gives an account without a picture one of Gravatar's, which falls back to its first two letters.
  // kovo-cap: render:the picture shows two letters
  const letters = encodeURIComponent(`https://cdn.auth0.com/avatars/${nickname.slice(0, 2)}.png`)
  const avatar = `https://s.gravatar.com/avatar/${digest(email).slice(0, 32)}`
  return { nickname, picture: `${avatar}?s=480&r=pg&d=${letters}` }
}

/** The part before the first `|` is the provider the user comes from; `auth0` is the tenant's own user store. */
export function auth0Identity(userId: string): { provider: string; id: string } {
  const bar = userId.indexOf('|')
  return { provider: userId.slice(0, Math.max(bar, 0)), id: userId.slice(bar + 1) }
}

// kovo-cap: physical:AUTH0_USER_ID_BYTES (Auth0's own user ids: 24 hexadecimal digits)
const AUTH0_USER_ID_BYTES = 12
// kovo-cap: physical:AUTH0_ID_BYTES (Auth0's own ids of organizations and invitations: 16 characters after the prefix)
const AUTH0_ID_BYTES = 8

/** A new id of an organization or an invitation. */
export const auth0Id = (prefix: 'org' | 'uinv'): string =>
  `${prefix}_${randomBytes(AUTH0_ID_BYTES).toString('hex')}`

/**
 * The organizations of the lab file with the accounts as their members. `rolesOf`: the ids of the roles an account has there; null when
 * the tenant has no such user.
 */
function firstOrganizations(
  provider: LabIdpAuth0Config,
  rolesOf: (userId: string) => readonly string[] | null,
): Auth0Organization[] {
  return provider.organizations.map(({ id, name }) => ({
    ...{ id, name, display_name: name, branding: {}, metadata: {} },
    members: provider.accounts
      .filter(account => account.organizations.includes(id))
      .flatMap(({ email }) => {
        const user_id = auth0UserId(provider, email)
        const roles = rolesOf(user_id)
        return roles === null ? [] : [{ user_id, roles: [...roles] }]
      }),
  }))
}

export class Auth0Directory {
  #state: Auth0DirectoryState

  constructor(state: Auth0DirectoryState) {
    this.#state = stateSchema.parse(state)
  }

  /** What was saved. A state from before organizations could change gets those of the settings; its users keep their roles as users. */
  static restore(provider: LabIdpAuth0Config, saved: SavedDirectory): Auth0Directory {
    const isUser = (id: string): boolean => saved.users.some(user => user.user_id === id)
    const { organizations = firstOrganizations(provider, id => (isUser(id) ? [] : null)) } = saved
    return new Auth0Directory({ ...saved, organizations, invitations: saved.invitations ?? [] })
  }

  /**
   * The accounts of the lab file as users. An account of an organization has its roles there, as a member: the lab file gives them
   * beside its `persona.tenant`, and an app that has organizations asks for the roles of a member.
   */
  static first(
    provider: LabIdpAuth0Config,
    accounts: readonly LabIdpAccount[],
    nowMs: number,
  ): Auth0Directory {
    const { roles } = provider
    const at = new Date(nowMs).toISOString()
    const rolesOf = new Map(
      accounts.map(account => [
        auth0UserId(provider, account.email),
        roles.filter(({ name }) => account.roles.includes(name)).map(({ id }) => id),
      ]),
    )
    const organizations = firstOrganizations(provider, id => rolesOf.get(id) ?? [])
    const isMember = (id: string): boolean =>
      organizations.some(({ members }) => members.some(({ user_id }) => user_id === id))
    const own = (id: string): string[] => (isMember(id) ? [] : (rolesOf.get(id) ?? []))
    const users = accounts.map(account => ({
      ...auth0ProfileOf(account.email),
      user_id: auth0UserId(provider, account.email),
      email: account.email.toLowerCase(),
      email_verified:
        provider.accounts.find(a => a.email === account.email)?.emailVerified === true,
      password: account.password,
      blocked: false,
      name: account.name,
      given_name: null,
      family_name: null,
      user_metadata: {},
      app_metadata: {},
      roles: own(auth0UserId(provider, account.email)),
      groups: account.groups,
      created_at: at,
      updated_at: at,
    }))
    return new Auth0Directory({ roles, users, deleted: [], organizations, invitations: [] })
  }

  snapshot(): Auth0DirectoryState {
    return structuredClone(this.#state)
  }

  copy(): Auth0Directory {
    return new Auth0Directory(this.#state)
  }

  /** In the order they were made. */
  get users(): readonly Auth0User[] {
    return this.#state.users
  }

  get roles(): readonly Auth0Role[] {
    return this.#state.roles
  }

  user(id: string): Auth0User | null {
    return this.#state.users.find(user => user.user_id === id) ?? null
  }

  /** Whoever signs in may write the address in any case. */
  byEmail(email: string): Auth0User | null {
    return this.#state.users.find(user => user.email === email.toLowerCase()) ?? null
  }

  /** The roles of a user itself, or of a member in its organization. */
  rolesOf({ roles }: Pick<Auth0User | Auth0Member, 'roles'>): readonly Auth0Role[] {
    return this.#state.roles.filter(({ id }) => roles.includes(id))
  }

  /** An id that no user has or had. */
  newId(): string {
    return `auth0|${randomBytes(AUTH0_USER_ID_BYTES).toString('hex')}`
  }

  /** Whether a user has this id, or a deleted one had it. */
  isUsed(id: string): boolean {
    return this.user(id) !== null || this.#state.deleted.includes(id)
  }

  /** Saves a user in place of the one with its id, or as a new one. */
  put(user: Auth0User): void {
    const { users } = this.#state
    const saved = userSchema.parse(user)
    const at = users.findIndex(({ user_id }) => user_id === saved.user_id)
    this.#state.users = at < 0 ? [...users, saved] : users.with(at, saved)
  }

  remove(id: string): void {
    if (this.user(id) === null) return
    this.#state.users = this.#state.users.filter(({ user_id }) => user_id !== id)
    this.#state.deleted = [...this.#state.deleted, id]
    this.#state.organizations = this.#state.organizations.map(organization => ({
      ...organization,
      members: organization.members.filter(({ user_id }) => user_id !== id),
    }))
  }

  /** In the order they were made. */
  get organizations(): readonly Auth0Organization[] {
    return this.#state.organizations
  }

  organization(id: string): Auth0Organization | null {
    return this.#state.organizations.find(organization => organization.id === id) ?? null
  }

  /** The organizations a user is a member of. */
  organizationsOf(userId: string): readonly Auth0Organization[] {
    return this.#state.organizations.filter(({ members }) =>
      members.some(({ user_id }) => user_id === userId),
    )
  }

  /** Saves an organization in place of the one with its id, or as a new one. */
  putOrganization(organization: Auth0Organization): void {
    const { organizations } = this.#state
    const saved = organizationSchema.parse(organization)
    const at = organizations.findIndex(({ id }) => id === saved.id)
    this.#state.organizations = at < 0 ? [...organizations, saved] : organizations.with(at, saved)
  }

  /** Makes a user a member, with these roles beside those it has there already. */
  join(organization: Auth0Organization, userId: string, roles: readonly string[]): void {
    const { members } = organization
    const at = members.findIndex(({ user_id }) => user_id === userId)
    const has = members[at]?.roles ?? []
    const member = { user_id: userId, roles: [...new Set([...has, ...roles])] }
    const next = at < 0 ? [...members, member] : members.with(at, member)
    this.putOrganization({ ...organization, members: next })
  }

  get invitations(): readonly Auth0Invitation[] {
    return this.#state.invitations
  }

  invite(invitation: Auth0Invitation): void {
    this.#state.invitations = [...this.#state.invitations, invitationSchema.parse(invitation)]
  }

  /** An invitation that was used or taken back: its link is good for nobody any more. */
  endInvitation(id: string): void {
    this.#state.invitations = this.#state.invitations.filter(invitation => invitation.id !== id)
  }
}
