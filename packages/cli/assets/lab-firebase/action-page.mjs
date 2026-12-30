// The page a mailed link opens, `https://<authDomain>/__/auth/action`: a small page of Kovo's own in place of Google's. It
// does what the link says and goes on to the address the app named, if that is on one of the allowed domains. The code in
// the link is the whole permission, as with the real page, so the page needs no cookie.
import { Refusal, wrongWebKey } from './answers.mjs'
import { checkContinueUrl } from './codes.mjs'

export const ACTION_PATH = '/__/auth/action'

/** @typedef {{ status: number, code: string, headers: Record<string, string>, text: string }} Page */

/** @param {string} text */
const escaped = text => text.replace(/[&<>"']/g, char => `&#${char.charCodeAt(0)};`)

/** @param {number} status @param {string} code @param {string} title @param {string} content HTML @returns {Page} */
function page(status, code, title, content) {
  return {
    status,
    code,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'content-security-policy': "default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
      // The address holds the code.
      'referrer-policy': 'no-referrer',
    },
    text: `<!DOCTYPE html>\n<html lang="en"><meta charset="utf-8"><title>${title}</title>\n<h1>${title}</h1>\n${content}\n</html>\n`,
  }
}

/** The end of a link: on to the app at once, with a link for whoever reads it. @param {string} title @param {string | null} next */
function done(title, next) {
  if (next === null) return page(200, 'OK', title, '<p>You can close this page.</p>')
  const to = escaped(next)
  return page(200, 'OK', title, `<meta http-equiv="refresh" content="0; url=${to}">\n<p><a href="${to}">Continue</a></p>`)
}

/** @param {string} email @param {string | null} problem @param {string} code */
const passwordForm = (email, problem, code) =>
  page(problem === null ? 200 : 400, code, 'Reset your password', [
    `<p>for ${escaped(email)}</p>`,
    ...(problem === null ? [] : [`<p role="alert">${escaped(problem)}</p>`]),
    '<form method="post">',
    '<p><label>New password <input type="password" name="newPassword" autocomplete="new-password" required></label></p>',
    '<p><button type="submit">Save</button></p>',
    '</form>',
  ].join('\n'))

/**
 * @param {{ settings: import('./settings.mjs').Settings, keys: import('./keys.mjs').LabKeys,
 *   calls: Record<string, import('./accounts.mjs').Call> }} lab
 */
export function createActionPage({ settings, keys, calls }) {
  /** @param {URL} url @param {URLSearchParams | null} form what the page's own form sent @returns {Promise<Page>} */
  async function follow(url, form) {
    const asked = name => url.searchParams.get(name) || null
    if (asked('apiKey') !== keys.webKey) throw wrongWebKey()
    const oobCode = asked('oobCode')
    const continueUrl = asked('continueUrl')
    if (continueUrl !== null) checkContinueUrl(continueUrl, settings.allowedDomains)
    const next = continueUrl === null ? null : new URL(continueUrl).href
    switch (asked('mode')) {
      case 'resetPassword': {
        const { email } = /** @type {{ email: string }} */ (await calls.resetPassword({ oobCode }))
        if (form === null) return passwordForm(email, null, 'OK')
        try {
          await calls.resetPassword({ oobCode, newPassword: form.get('newPassword') ?? '' })
        } catch (error) {
          if (error instanceof Refusal && error.code === 'WEAK_PASSWORD')
            return passwordForm(email, 'The password needs at least 6 characters.', error.code)
          throw error
        }
        return done('Your password is changed', next)
      }
      case 'verifyEmail':
        await calls.update({ oobCode })
        return done('Your email address is confirmed', next)
      case 'signIn': {
        // The app's own page finishes this one, with the code: the library there reads it from the address.
        if (next === null) throw new Refusal('MISSING_CONTINUE_URI')
        const to = new URL(next)
        for (const name of ['apiKey', 'oobCode', 'mode', 'lang']) {
          const value = asked(name)
          if (value !== null) to.searchParams.set(name, value)
        }
        const answer = page(302, 'OK', 'Sign in', `<p><a href="${escaped(to.href)}">Continue</a></p>`)
        return { ...answer, headers: { ...answer.headers, location: to.href } }
      }
      default:
        throw new Refusal('INVALID_REQ_TYPE')
    }
  }

  /** @param {URL} url @param {URLSearchParams | null} form @returns {Promise<Page>} */
  return async (url, form) => {
    try {
      return await follow(url, form)
    } catch (error) {
      if (!(error instanceof Refusal)) throw error
      const why = 'It may have been used already, be replaced by a newer one, or lead to an address this lab does not allow.'
      return page(error.status, error.code, 'This link does not work', `<p>${why}</p>\n<p>${escaped(error.code)}</p>`)
    }
  }
}
