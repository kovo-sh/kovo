// The two calls of an app's server that make and remove an account: `POST /user_management/users` and `DELETE
// /user_management/users/<id>`, with the lab's key as `Bearer`. The check at every boot (`check.mjs`) makes its account with them.
// An account signs in with its password (`page.mjs`), so one without a password or with an address that is not confirmed is
// refused, and so is every field this service does not keep: an app that sets one would believe that it is there.
import { assertKey, failed, fieldsOf, optional, wrongField } from './sessions.mjs'
import { newNumber, numberFrom } from './store.mjs'

/** The account of Kovo's own check. Its id follows from its address, so that the next check finds one that a stopped check left. */
export const CHECK_EMAIL = 'check@kovo-lab.invalid'
export const CHECK_ID = numberFrom('user', CHECK_EMAIL)

const KEPT = ['email', 'password', 'first_name', 'last_name', 'email_verified']

/** @param {{ settings: import('./settings.mjs').Settings, store: import('./store.mjs').Store, now: () => number }} lab */
export function createUsers({ settings, store, now }) {
  return {
    /** @param {string} authorization @param {string} body @param {string} contentType @returns {import('./store.mjs').Account} */
    create(authorization, body, contentType) {
      assertKey(settings.apiKey, authorization)
      const asked = fieldsOf(body, contentType)
      const other = Object.keys(asked).find(name => !KEPT.includes(name) && asked[name] !== null)
      if (other !== undefined) {
        const name = /^[a-z_]+$/.test(other) ? other : 'field'
        throw failed(422, `not_in_the_lab ${name}`, `The Kovo lab keeps no ${name} of an account.`)
      }
      const email = optional(asked, 'email')
      const password = optional(asked, 'password')
      if (email === null || !/^[^\s@]+@[^\s@]+$/.test(email))
        throw wrongField('email_required', 'Email must be an email address.')
      if (password === null)
        throw wrongField('password_required', 'An account of the Kovo lab needs a password.')
      if (asked.email_verified !== true)
        throw wrongField(
          'email_verified_required',
          'An account of the Kovo lab needs email_verified to be true.',
        )
      if (store.accountWith(email) !== null)
        throw failed(400, 'user_creation_error', 'Could not create user.', {
          errors: [{ code: 'email_not_available', message: 'This email is not available.' }],
        })
      const account = {
        id: email === CHECK_EMAIL ? CHECK_ID : `user_${newNumber()}`,
        email,
        emailVerified: true,
        password,
        firstName: optional(asked, 'first_name'),
        lastName: optional(asked, 'last_name'),
        createdAt: now(),
        lastSignInAt: null,
      }
      store.change(draft => void draft.accounts.push(account))
      return account
    },

    /**
     * Its places in organizations, its sessions, and every open code, step and reset go with it.
     * @param {string} authorization @param {string} id
     */
    remove(authorization, id) {
      assertKey(settings.apiKey, authorization)
      if (!store.data().accounts.some(account => account.id === id))
        throw failed(404, 'entity_not_found', 'User not found.')
      store.change(draft => {
        draft.accounts = draft.accounts.filter(account => account.id !== id)
        draft.memberships = draft.memberships.filter(({ userId }) => userId !== id)
        draft.sessions = draft.sessions.filter(({ userId }) => userId !== id)
        draft.codes = draft.codes.filter(({ userId }) => userId !== id)
        draft.steps = draft.steps.filter(({ userId }) => userId !== id)
        draft.mailedCodes = draft.mailedCodes.filter(({ userId }) => userId !== id)
        draft.passwordResets = draft.passwordResets.filter(({ userId }) => userId !== id)
      })
    },
  }
}
