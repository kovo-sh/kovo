// What the service says about an account, and the rules every way to make or change one shares.
import { randomBytes } from 'node:crypto'
import { isObject } from '../lab-sign-in/jwt.mjs'
import { Refusal } from './answers.mjs'
import { hashPassword } from './store.mjs'

/** @typedef {import('./store.mjs').User} User */

/** The word the real service puts in place of every password hash: `REDACTED`, in base64. */
const HASH_REDACTED = Buffer.from('REDACTED').toString('base64')
/** Names of claims nobody can set, as recorded one at a time. */
const RESERVED_CLAIMS = [
  'acr', 'amr', 'at_hash', 'aud', 'auth_time', 'azp', 'cnf', 'c_hash', 'exp', 'firebase', 'iat', 'iss', 'jti', 'nbf', 'nonce', 'sub',
]

/** The account of the check at every boot (`check.mjs`). The address belongs to nobody (RFC 2606), and no lab file may list it. */
export const CHECK_ACCOUNT = Object.freeze({ localId: 'kovo-lab-check', email: 'check@kovo-lab.invalid' })

/** An address in small letters. Only plain ASCII ones, so nothing in it can steer the mail that goes to it. @param {string} text */
export function emailAddress(text) {
  const email = text.toLowerCase()
  if (!/^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(email)) throw new Refusal('INVALID_EMAIL')
  return email
}

const weakPassword = () => new Refusal('WEAK_PASSWORD', { detail: 'Password should be at least 6 characters' })

/** A password of a new account, or one that its user sets. @param {string} text @param {number} now */
export function newPassword(text, now) {
  if (text.length < 6) throw weakPassword()
  return hashPassword(text, now)
}

/**
 * A password that the administrator gives an account there is already. Here a short one is taken, as recorded with 5 characters.
 * Nobody asked with an empty one: it stays refused.
 * @param {string} text @param {number} now
 */
export function passwordByAdministrator(text, now) {
  if (text === '') throw weakPassword()
  return hashPassword(text, now)
}

/** @param {Record<string, unknown>} claims */
export function refuseReservedClaims(claims) {
  const name = RESERVED_CLAIMS.find(reserved => Object.hasOwn(claims, reserved))
  if (name !== undefined) throw new Refusal('FORBIDDEN_CLAIM', { detail: name })
}

/** The administrator's claims for a user. @param {string} text @returns {string | null} null: none */
export function claimsText(text) {
  if (text.length > 1000) throw new Refusal('CLAIMS_TOO_LARGE')
  let claims
  try {
    claims = JSON.parse(text)
  } catch {
    claims = null
  }
  if (!isObject(claims)) throw new Refusal('INVALID_CLAIMS', { detail: 'Not a JSON Object' })
  refuseReservedClaims(claims)
  return Object.keys(claims).length === 0 ? null : text
}

/** @param {number} now @param {Partial<User>} given @returns {User} */
export function newUser(now, given) {
  return {
    localId: randomBytes(21).toString('base64url').replace(/[-_]/g, 'x'),
    email: null,
    emailVerified: false,
    displayName: null,
    photoUrl: null,
    password: null,
    google: null,
    claims: null,
    disabled: false,
    validSince: Math.floor(now / 1000),
    createdAt: now,
    lastLoginAt: null,
    lastRefreshAt: null,
    ...given,
  }
}

/**
 * The account that a visitor or the administrator asks for, or the refusal. This is the one place that decides what is said first:
 * the form of the address, an id that is taken, a weak password, an address that is taken. Recorded is that the address that is
 * taken comes last, after a weak password (for both) and after an id (for the administrator).
 * @param {import('./store.mjs').Store} store @param {number} now
 * @param {Partial<Omit<User, 'password'>> & { password?: string }} asked an id that is empty counts as none
 */
export function requestedUser(store, now, { localId, email, password, ...rest }) {
  const address = typeof email === 'string' ? emailAddress(email) : null
  if (localId && store.user(localId) !== null) throw new Refusal('DUPLICATE_LOCAL_ID')
  const hashed = password === undefined ? null : newPassword(password, now)
  if (address !== null && store.userByEmail(address) !== null) throw new Refusal('EMAIL_EXISTS')
  return newUser(now, { ...(localId ? { localId } : {}), email: address, password: hashed, ...rest })
}

/** The accounts of the settings. @param {import('./settings.mjs').FirstAccount[]} accounts @param {number} now @returns {User[]} */
export function firstUsers(accounts, now) {
  const users = accounts.map(({ localId, password, claims, email, ...rest }, index) => {
    try {
      return newUser(now, {
        ...(localId === undefined ? {} : { localId }),
        email: emailAddress(email),
        password: newPassword(password, now),
        claims: claims === undefined ? null : claimsText(JSON.stringify(claims)),
        ...rest,
      })
    } catch (error) {
      if (error instanceof Refusal) throw new Error(`the settings' account ${index + 1} is not valid: ${error.message}`)
      throw error
    }
  })
  for (const name of /** @type {const} */ (['localId', 'email']))
    if (new Set(users.map(user => user[name])).size !== users.length) throw new Error(`two of the settings' accounts have the same ${name}`)
  return users
}

/** What is empty is shown as an empty text, what was never set or was taken away is left out. @param {User} user */
const nameAndPhoto = ({ displayName, photoUrl }) => ({
  ...(displayName === null ? {} : { displayName }),
  ...(photoUrl === null ? {} : { photoUrl }),
})

/** @param {User} user */
function providersOf(user) {
  const providers = []
  if (user.password !== null && user.email !== null)
    providers.push({ providerId: 'password', ...nameAndPhoto(user), federatedId: user.email, email: user.email, rawId: user.email })
  if (user.google !== null) {
    const { sub, email, displayName } = user.google
    const googleName = displayName === null ? {} : { displayName }
    providers.push({ providerId: 'google.com', ...googleName, federatedId: `https://accounts.google.com/${sub}`, email, rawId: sub })
  }
  return providers.length === 0 ? {} : { providerUserInfo: providers }
}

/** The parts of an account that every answer about it shares. @param {User} user */
const basics = user => ({
  localId: user.localId,
  ...(user.email === null ? {} : { email: user.email, emailVerified: user.emailVerified }),
  ...nameAndPhoto(user),
  ...(user.password === null ? {} : { passwordHash: HASH_REDACTED }),
  ...providersOf(user),
})

/** @param {User[]} users */
export const lookupAnswer = users => ({ kind: 'identitytoolkit#GetAccountInfoResponse', ...listed(users) })

/** One page of all accounts. @param {User[]} users @param {string | null} nextPageToken null: nothing follows */
export const pageAnswer = (users, nextPageToken) => ({
  kind: 'identitytoolkit#DownloadAccountResponse',
  ...listed(users),
  ...(nextPageToken === null ? {} : { nextPageToken }),
})

/** @param {User[]} users */
const listed = users => (users.length === 0 ? {} : { users: users.map(lookupEntry) })

/** @param {User} user */
const lookupEntry = user => ({
  ...basics(user),
  ...(user.password === null ? {} : { passwordUpdatedAt: user.password.updatedAt }),
  validSince: String(user.validSince),
  disabled: user.disabled,
  createdAt: String(user.createdAt),
  ...(user.lastLoginAt === null ? {} : { lastLoginAt: String(user.lastLoginAt) }),
  ...(user.lastRefreshAt === null ? {} : { lastRefreshAt: new Date(user.lastRefreshAt).toISOString() }),
  ...(user.claims === null ? {} : { customAttributes: user.claims }),
})

/** The answer to a change. @param {User} user @param {object} [tokens] a new session's */
export const updateAnswer = (user, tokens = {}) => ({ kind: 'identitytoolkit#SetAccountInfoResponse', ...basics(user), ...tokens })
