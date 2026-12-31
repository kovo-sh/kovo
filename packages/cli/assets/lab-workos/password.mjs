// The password on the app's own form, and a new one for whoever forgot it. The mail to reset it leads to the app's page
// (`passwordResetUrl`), or without one to a small page here. The token in its link is the whole permission.
import { addressIn } from './mail.mjs'
import { page, refusalPage } from './page.mjs'
import { assertKey, failed, fieldsOf, Refusal, required, userOf } from './sessions.mjs'
import { assertNoMore } from './steps.mjs'
import { isSameText, newNumber, newSecret } from './store.mjs'

/** @typedef {import('./store.mjs').PasswordReset} PasswordReset */

export const RESET_PATH = '/kovo/reset-password'
/** How long WorkOS's own link is good. */
const RESET_MS = 900_000

/**
 * @param {{ settings: import('./settings.mjs').Settings, store: import('./store.mjs').Store, now: () => number,
 *   send: import('./mail.mjs').Send, steps: import('./steps.mjs').Steps, codes: import('./codes.mjs').Codes }} lab
 */
export function createPassword({ settings, store, now, send, steps, codes }) {
  /** @param {string} token */
  function linkWith(token) {
    const url = new URL(settings.passwordResetUrl ?? `https://${settings.host}${RESET_PATH}`)
    url.searchParams.set('token', token)
    return url.href
  }

  /** @param {PasswordReset} reset */
  const resetOf = ({ id, userId, email, token, createdAt }) => ({
    object: 'password_reset',
    id,
    user_id: userId,
    email,
    password_reset_token: token,
    password_reset_url: linkWith(token),
    expires_at: new Date(createdAt + RESET_MS).toISOString(),
    created_at: new Date(createdAt).toISOString(),
  })

  /** The reset and the account of a token that is good now. @param {string} token */
  function openReset(token) {
    const reset = store.data().passwordResets.find(own => own.token === token)
    const account = store.data().accounts.find(({ id }) => id === reset?.userId)
    if (reset === undefined || account === undefined)
      throw failed(404, 'password_reset_token_not_found', 'Could not locate user with provided token.')
    if (now() - reset.createdAt >= RESET_MS)
      throw failed(400, 'password_reset_error', 'Could not reset password.', {
        errors: [{ code: 'password_reset_token_expired', message: 'The password reset token has expired.' }],
      })
    return { reset, account }
  }

  /** @param {Record<string, unknown>} asked @returns {{ user: object }} the account as it was, which is what WorkOS answers */
  function setPassword(asked) {
    const token = required(asked, 'token')
    const password = required(asked, 'new_password')
    const { account } = openReset(token)
    const { id } = account
    store.change(draft => {
      // The link was in the mailbox of the account, so its address is confirmed.
      for (const own of draft.accounts) if (own.id === id) Object.assign(own, { password, emailVerified: true, updatedAt: now() })
      draft.passwordResets = draft.passwordResets.filter(({ userId }) => userId !== id)
      draft.sessions = draft.sessions.filter(({ userId }) => userId !== id)
      // Nor may a sign-in that began with the old password still end in a session.
      draft.steps = draft.steps.filter(({ userId }) => userId !== id)
      draft.codes = draft.codes.filter(({ userId }) => userId !== id)
    })
    return { user: userOf(account) }
  }

  return {
    /** The grant `password`. It does not say which of the two was wrong. @param {Record<string, unknown>} asked @returns {import('./sessions.mjs').Proven} */
    signIn(asked) {
      assertNoMore(asked)
      required(asked, 'email')
      const account = store.accountWith(addressIn(asked))
      const password = required(asked, 'password')
      if (account === null || account.password === null || !isSameText(password, account.password))
        throw failed(400, 'invalid_credentials', 'Invalid credentials.')
      return account.emailVerified ? steps.finish(account, 'Password', () => {}) : codes.askToConfirm(account)
    },

    /** `POST /user_management/password_reset`. A new one takes the place of the one before. @param {string} authorization @param {string} body @param {string} contentType */
    create(authorization, body, contentType) {
      assertKey(settings.apiKey, authorization)
      const account = store.accountWith(addressIn(fieldsOf(body, contentType)))
      if (account === null) throw failed(404, 'entity_not_found', 'User not found.')
      /** @type {PasswordReset} */
      const reset = {
        ...{ id: `password_reset_${newNumber()}`, userId: account.id, email: account.email },
        ...{ token: newSecret(), createdAt: now() },
      }
      store.change(draft => {
        draft.passwordResets = [...draft.passwordResets.filter(({ userId }) => userId !== account.id), reset]
      })
      const lines = ['Open this link to choose a new password:', linkWith(reset.token), 'It is good for 15 minutes.']
      send(account.email, 'Reset your password', lines)
      return resetOf(reset)
    },

    /** `GET /user_management/password_reset/<id>`. @param {string} authorization @param {string} id */
    get(authorization, id) {
      assertKey(settings.apiKey, authorization)
      const reset = store.data().passwordResets.find(own => own.id === id)
      if (reset === undefined) throw failed(404, 'entity_not_found', 'Password Reset not found.')
      return resetOf(reset)
    },

    /** `POST /user_management/password_reset/confirm`. @param {string} authorization @param {string} body @param {string} contentType */
    confirm(authorization, body, contentType) {
      assertKey(settings.apiKey, authorization)
      return setPassword(fieldsOf(body, contentType))
    },

    /** The page of the service. @param {URLSearchParams} query @param {URLSearchParams | null} form what the page's own form sent */
    answer(query, form) {
      try {
        const token = query.get('token') ?? ''
        openReset(token)
        if (form === null)
          return page(
            200,
            'OK',
            'Choose a new password',
            [
              '<form method="post">',
              '<p><label>New password <input type="password" name="new_password" autocomplete="new-password" required></label></p>',
              '<p><button type="submit">Save</button></p>',
              '</form>',
            ].join('\n'),
          )
        setPassword({ token, new_password: form.get('new_password') })
        return page(200, 'OK', 'Your password is changed', '<p>You can close this page and sign in to the app again.</p>')
      } catch (error) {
        if (!(error instanceof Refusal)) throw error
        const why =
          error.status === 422 ? 'The new password is empty. Go back and type one.' : 'This link is not good any more. Ask the app for a new one.'
        return refusalPage(error.status, error.code, why)
      }
    },
  }
}
