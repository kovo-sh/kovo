// The answers of the service: its pages, JSON, and the way back to the app. With them the proof its sign-in page takes in place of a
// password. Kovo's own browser fills the page in: it holds the account's password and types the address and this proof, so the
// password never reaches a page. The rule is that of `labIdpProof` in `src/server/core/auth/lab-idp-challenge.ts`, and the path and
// the names of the fields are those it looks for.
import { createHmac } from 'node:crypto'

/**
 * @typedef {{ status: number, code: string, headers: import('node:http').OutgoingHttpHeaders, body: string }} Answer `code`: for
 *   the log
 */

export const SIGN_IN_PATH = '/kovo/sign-in'

/** What proves an account on one page: the sign-in `request` in the address of the page that `origin` shows. */
export const proofOf = (
  /** @type {string} */ password,
  /** @type {{ origin: string, request: string }} */ { origin, request },
  /** @type {string} */ email,
) => createHmac('sha256', password).update(`${origin}\n${request}\n${email}`).digest('base64url')

/** @param {number} status @param {string} code @param {string} title @param {string} content HTML of the service's own @returns {Answer} */
export const page = (status, code, title, content) => ({
  status,
  code,
  headers: {
    'content-type': 'text/html; charset=utf-8',
    // No `form-action`: Chromium holds the redirect after the form to it as well, and that one leads to the app.
    'content-security-policy': "default-src 'none'; base-uri 'none'; frame-ancestors 'none'",
    'referrer-policy': 'no-referrer',
  },
  body: `<!DOCTYPE html>\n<html lang="en"><meta charset="utf-8"><title>${title}</title>\n<h1>${title}</h1>\n${content}\n</html>\n`,
})

/** @param {string} text */
const escaped = text => text.replace(/[&<>"']/g, char => `&#${char.charCodeAt(0)};`)

/**
 * The end of a way: what is wrong, and never what was asked, which may hold a secret.
 * @param {number} status @param {string} code @param {string} why
 */
export const refusalPage = (status, code, why) => page(status, code, 'This does not work in the lab', `<p>${escaped(why)}</p>`)

export const signInPage = () =>
  page(
    200,
    'OK',
    'Kovo lab sign-in',
    [
      '<p>Only Kovo signs its lab test accounts in here.</p>',
      '<form method="post">',
      '<p><label>Account <input name="account" autocomplete="off"></label></p>',
      '<p><label>Proof <input name="proof" autocomplete="off"></label></p>',
      '<p><button type="submit">Sign in</button></p>',
      '</form>',
    ].join('\n'),
  )

/** @param {object} body @param {number} [status] @param {string} [code] @returns {Answer} */
export const json = (body, status = 200, code = 'OK') => ({
  status,
  code,
  headers: { 'content-type': 'application/json; charset=utf-8' },
  body: JSON.stringify(body),
})

/** @param {string} location @returns {Answer} */
export const redirectTo = location => ({ status: 302, code: 'OK', headers: { location, 'referrer-policy': 'no-referrer' }, body: '' })
