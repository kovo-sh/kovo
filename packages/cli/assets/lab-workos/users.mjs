// The accounts, for the app's server: list, get, make, change and remove them, and list and end their sessions. The check at every
// boot (`check.mjs`) makes its account with them. An account signs in with its password (`page.mjs`), so one without a password, or
// with an address that is not verified, is there but cannot sign in.
import { assertKept, externalIdOf, flag, metadataAfter, notFound, textOrNull } from './fields.mjs'
import { pageOf } from './lists.mjs'
import { failed, timeText, userOf, wrongField } from './sessions.mjs'
import { endSessions, newAccount, newNumber, numberFrom } from './store.mjs'

/** @typedef {import('./fields.mjs').Fields} Fields */

/** The account of Kovo's own check. Its id follows from its address, so that the next check finds one that a stopped check left. */
export const CHECK_EMAIL = 'check@kovo-lab.invalid'
export const CHECK_ID = numberFrom('user', CHECK_EMAIL)

const NAMES = ['name', 'first_name', 'last_name']
const KEPT = [...NAMES, 'email', 'password', 'email_verified', 'external_id', 'metadata']
/** About the request of the person, for Radar, which the lab does not have. WorkOS does not show them in the account either. */
const ABOUT_THE_REQUEST = ['ip_address', 'user_agent', 'signals_id']
/** What E says that a session of WorkOS lasts. The lab ends none by its age. */
const SESSION_MS = 30 * 86_400_000

/** How a session began, in the words of the list. @type {Record<import('./store.mjs').Method, string>} */
const METHODS = { Password: 'password', MagicAuth: 'magic_code' }

/** A session that goes on. @param {import('./store.mjs').Session} session */
export const sessionOf = ({ id, userId, organizationId, method, signedInAt }) => ({
  object: 'session',
  id,
  user_id: userId,
  ...(organizationId !== null && { organization_id: organizationId }),
  // The lab does not keep where somebody came from.
  ip_address: null,
  user_agent: null,
  auth_method: METHODS[method],
  status: 'active',
  expires_at: timeText(signedInAt + SESSION_MS),
  ended_at: null,
  created_at: timeText(signedInAt),
  updated_at: timeText(signedInAt),
})

/** @param {string} a @param {string} b */
const isSameEmail = (a, b) => a.toLowerCase() === b.toLowerCase()

/** An address as WorkOS keeps it; null: it is none. @param {unknown} given */
function emailOf(given) {
  const email = typeof given === 'string' ? given.trim().toLowerCase() : ''
  return /^[^\s@]+@[^\s@]+$/.test(email) ? email : null
}

/**
 * The password of a call, by WorkOS's rules for a new environment. Its score of how easily one is guessed is left out.
 * @param {Fields} asked @param {string} email @returns {string | null}
 */
function passwordOf(asked, email) {
  const password = textOrNull(asked, 'password')
  if (password === null) return null
  const isTooLong = Buffer.byteLength(password) > 72
  const errors = [
    isTooLong && { code: 'password_too_long', message: 'The password has more than 72 bytes.' },
    !isTooLong &&
      password.toLowerCase().includes(email.toLowerCase()) && {
        code: 'password_contains_email',
        message: "The password contains the user's email address.",
      },
    password.length < 10 && {
      code: 'password_too_short',
      message: 'The password has fewer than 10 characters.',
    },
  ].filter(error => error !== false)
  if (errors.length > 0)
    throw failed(400, 'password_strength_error', 'Password does not meet strength requirements.', {
      errors,
    })
  return password
}

/** @param {Fields} asked @returns {string | null} */
function localeOf(asked) {
  const locale = asked.locale ?? null
  if (locale === null) return null
  try {
    if (typeof locale === 'string' && Intl.getCanonicalLocales(locale).length === 1) return locale
  } catch {
    // Refused below, like every other value that names no language.
  }
  throw failed(400, 'invalid_locale', 'The locale is invalid.')
}

/** @param {{ settings: import('./settings.mjs').Settings, store: import('./store.mjs').Store, now: () => number }} lab */
export function createUsers({ settings, store, now }) {
  /** @param {string} id */
  function userWith(id) {
    const account = store.data().accounts.find(own => own.id === id)
    if (account === undefined) throw notFound('User', id)
    return account
  }
  /** Whether another account has it. @param {(own: import('./store.mjs').Account) => boolean} has @param {string} [id] */
  const isTaken = (has, id) => store.data().accounts.some(own => own.id !== id && has(own))

  return {
    /** @param {URLSearchParams} query */
    list(query) {
      const { accounts, memberships } = store.data()
      const email = query.get('email')?.trim()
      // The older name of the parameter is still in the API description.
      const organizationId = query.get('organization_id') || query.get('organization')
      const isIn = (/** @type {string} */ id) =>
        memberships.some(own => own.userId === id && own.organizationId === organizationId)
      const rows = accounts.filter(
        own =>
          (!email || isSameEmail(own.email, email)) && (!organizationId || isIn(own.id)),
      )
      return pageOf(rows, query, userOf, { filters: ['email', 'organization_id', 'organization'] })
    },

    /** @param {string} id */
    get: id => userOf(userWith(id)),

    /** @param {string} externalId */
    getByExternalId(externalId) {
      const account = store.data().accounts.find(own => own.externalId === externalId)
      if (account === undefined) throw notFound('User', externalId)
      return userOf(account)
    },

    /** @param {Fields} asked */
    create(asked) {
      assertKept(asked, [...KEPT, ...ABOUT_THE_REQUEST], 'an account')
      const email = emailOf(asked.email)
      if (email === null) throw wrongField('email_required', 'Email must be an email address.')
      const externalId = externalIdOf(asked)
      const account = newAccount(
        {
          id: email === CHECK_EMAIL ? CHECK_ID : `user_${newNumber()}`,
          email,
          password: passwordOf(asked, email),
          emailVerified: flag(asked, 'email_verified') ?? false,
          name: textOrNull(asked, 'name'),
          firstName: textOrNull(asked, 'first_name'),
          lastName: textOrNull(asked, 'last_name'),
          externalId,
          metadata: metadataAfter({}, asked),
        },
        now(),
      )
      const refused = (/** @type {string} */ code, /** @type {string} */ message) =>
        failed(400, 'user_creation_error', 'Could not create user.', { errors: [{ code, message }] })
      if (isTaken(own => isSameEmail(own.email, email)))
        throw refused('email_not_available', 'This email is not available.')
      if (externalId !== null && isTaken(own => own.externalId === externalId))
        throw refused('external_id_already_used', 'External ID has already been used')
      store.change(draft => void draft.accounts.push(account))
      return userOf(account)
    },

    /** What is not named stays. A new address is not verified until the app says so. @param {string} id @param {Fields} asked */
    update(id, asked) {
      assertKept(asked, [...KEPT, 'locale'], 'an account')
      const there = userWith(id)
      const externalId = 'external_id' in asked ? externalIdOf(asked) : there.externalId
      const isVerified = flag(asked, 'email_verified')
      if (isVerified === false && there.emailVerified)
        throw failed(400, 'email_already_verified', 'A verified email cannot be unverified.')
      const sent = asked.email ?? null
      const email = sent === null ? there.email : emailOf(sent)
      if (email === null)
        throw failed(400, 'invalid_email', 'Email must be a valid email address.')
      const isMoved = !isSameEmail(email, there.email)
      const changed = {
        ...there,
        email: isMoved ? email : there.email,
        emailVerified: isVerified === true || (there.emailVerified && !isMoved),
        password: passwordOf(asked, there.email) ?? there.password,
        name: 'name' in asked ? textOrNull(asked, 'name') : there.name,
        firstName: 'first_name' in asked ? textOrNull(asked, 'first_name') : there.firstName,
        lastName: 'last_name' in asked ? textOrNull(asked, 'last_name') : there.lastName,
        externalId,
        metadata: metadataAfter(there.metadata, asked),
        locale: 'locale' in asked ? localeOf(asked) : there.locale,
        updatedAt: now(),
      }
      if (isTaken(own => isSameEmail(own.email, email), id))
        throw failed(400, 'email_not_available', 'This email is not available.')
      if (externalId !== null && isTaken(own => own.externalId === externalId, id))
        throw failed(
          400,
          'external_id_already_used',
          'The external_id provided has already been assigned to another user.',
        )
      store.change(draft => {
        draft.accounts = draft.accounts.map(own => (own.id === id ? changed : own))
        // As at WorkOS, an earlier link for a new password is dead after either change.
        if (isMoved || changed.password !== there.password)
          draft.passwordResets = draft.passwordResets.filter(({ userId }) => userId !== id)
      })
      return userOf(changed)
    },

    /** Its places in organizations, its sessions, and every open code, step and reset go with it. @param {string} id */
    remove(id) {
      userWith(id)
      store.change(draft => {
        draft.accounts = draft.accounts.filter(own => own.id !== id)
        draft.memberships = draft.memberships.filter(({ userId }) => userId !== id)
        endSessions(draft, id)
        draft.steps = draft.steps.filter(({ userId }) => userId !== id)
        draft.mailedCodes = draft.mailedCodes.filter(({ userId }) => userId !== id)
        draft.passwordResets = draft.passwordResets.filter(({ userId }) => userId !== id)
      })
    },

    /** The sessions of an account that go on. @param {string} id @param {URLSearchParams} query */
    listSessions(id, query) {
      userWith(id)
      const rows = store
        .data()
        .sessions.filter(own => own.userId === id && own.clientId === settings.clientId)
      return pageOf(rows, query, sessionOf)
    },

    /** @param {Fields} asked */
    endSession({ session_id: id }) {
      if (typeof id !== 'string' || id === '')
        throw failed(400, 'invalid_request', 'session_id is required')
      if (!store.data().sessions.some(own => own.id === id)) throw notFound('Session', id)
      store.change(draft => {
        draft.sessions = draft.sessions.filter(own => own.id !== id)
      })
      return { success: true }
    },
  }
}
