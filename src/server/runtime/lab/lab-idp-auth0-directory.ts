/**
 * The users and roles of the lab's Auth0 tenant, once a client of it may change them through the Management API
 * (`lab-idp-auth0-management.ts`). They are made from the lab file's accounts at the first start, and saved with every change. What no
 * call can change stays in the settings: rights at the app's APIs and organizations. Synchronous, no I/O, no log.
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

export const auth0DirectorySchema = z.strictObject({
  roles: z.array(roleSchema),
  users: z.array(userSchema),
  /** The ids of deleted users. Nobody gets one again: codes and renewal tokens of the old user would be the new one's. */
  deleted: z.array(z.string().min(1)),
})
export type Auth0DirectoryState = z.infer<typeof auth0DirectorySchema>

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

export class Auth0Directory {
  #state: Auth0DirectoryState

  constructor(state: Auth0DirectoryState) {
    this.#state = auth0DirectorySchema.parse(state)
  }

  /** The accounts of the lab file as users. */
  static first(
    provider: LabIdpAuth0Config,
    accounts: readonly LabIdpAccount[],
    nowMs: number,
  ): Auth0Directory {
    const { roles } = provider
    const at = new Date(nowMs).toISOString()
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
      roles: roles.filter(({ name }) => account.roles.includes(name)).map(({ id }) => id),
      groups: account.groups,
      created_at: at,
      updated_at: at,
    }))
    return new Auth0Directory({ roles, users, deleted: [] })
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

  rolesOf({ roles }: Auth0User): readonly Auth0Role[] {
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
  }
}
