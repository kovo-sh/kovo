import { openAccounts, profileOf, signedIn, signInRoutes } from '../shared/accounts.ts'
import { type App, serve } from '../shared/app.ts'
import { addFirstNotes, NOTES_SCHEMA, noteRoutes } from '../shared/notes.ts'
import { page, redirect, SIGN_OUT_FORM, view } from '../shared/pages.ts'
import { openTokens } from '../shared/signed-token.ts'
import { tokenCookies } from '../shared/token-cookie.ts'

const LINKS =
  '<p><a href="/api/profile">Profile (JSON)</a> <a href="/api/notes">Notes (JSON)</a> <a href="/about-sessions">About sessions</a></p>'
const ABOUT_SESSIONS = `<p>Signing in sets two cookies: a session id, and a signed token that is valid for 60 seconds.
Our pages read only the token. While you are signed in, your session id gets you a new one when it runs out.</p>
<p>Signing out ends your session on our server and clears both cookies. A token that was given before you signed out is not
called back: a copy of it stays valid until its time is over, which is up to a minute.</p>`

export const app: App = context => {
  const accounts = openAccounts(context, {
    people: { alice: 'member', mallory: 'member', admin: 'admin' },
    schema: NOTES_SCHEMA,
    fill: people => addFirstNotes(context, people),
  })
  const { cookieFor, byToken, routes } = tokenCookies(accounts, openTokens(context, accounts))

  return {
    ...signInRoutes(accounts, accounts.checkPassword, user => [cookieFor(user)]),
    ...routes,
    ...noteRoutes(context, byToken),
    'GET /': request => {
      const user = byToken(request)
      return user === null
        ? redirect('/session/renew')
        : page('Profile', `${view(profileOf(user))}${LINKS}${SIGN_OUT_FORM}`)
    },
    'GET /api/profile': signedIn(byToken, user => Response.json(profileOf(user))),
    'GET /about-sessions': () => page('About sessions', ABOUT_SESSIONS),
  }
}

if (import.meta.main) await serve(app)
