import { openAccounts, profileOf, signedIn, signInRoutes, type WhoIs } from '../shared/accounts.ts'
import { type App, serve } from '../shared/app.ts'
import { addFirstNotes, NOTES_SCHEMA, noteRoutes } from '../shared/notes.ts'
import { page, SIGN_OUT_FORM } from '../shared/pages.ts'
import { openTokens } from '../shared/signed-token.ts'

const HOME = `<pre id="profile"></pre><pre id="notes"></pre>
<p><a href="/about-sessions">About sessions</a></p>${SIGN_OUT_FORM}<script type="module" src="/home.js"></script>`
const HOME_POLICY =
  "default-src 'none'; script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
const HOME_SCRIPT = `const renewed = await fetch('/session/renew')
if (renewed.ok) {
  const { token } = await renewed.json()
  for (const name of ['profile', 'notes']) {
    const response = await fetch('/api/' + name, { headers: { authorization: 'Bearer ' + token } })
    document.getElementById(name).textContent = JSON.stringify(await response.json(), null, 2)
  }
} else location.assign('/sign-in')
`
const ABOUT_SESSIONS = `<p>Signing in starts a session, kept in a cookie. With it, <code>GET /session/renew</code> answers with a signed
token, <code>{ "token": "…" }</code>, that is valid for 60 seconds. Every route under <code>/api</code> reads only that token, sent
as <code>Authorization: Bearer …</code>.</p>
<p>Signing out ends the session at once, and it gives no more tokens. The API does not look up sessions, so a token that was
given before you signed out stays valid until its time is over, which is up to a minute.</p>`

export const app: App = context => {
  const accounts = openAccounts(context, {
    people: { alice: 'member', mallory: 'member', admin: 'admin' },
    schema: NOTES_SCHEMA,
    fill: people => addFirstNotes(context, people),
  })
  const tokens = openTokens(context, accounts)
  const byBearer: WhoIs = request => {
    const [, token = ''] = /^Bearer (\S+)$/i.exec(request.headers.get('authorization') ?? '') ?? []
    return tokens.userOf(token)
  }

  return {
    ...signInRoutes(accounts, accounts.checkPassword),
    ...noteRoutes(context, byBearer),
    'GET /session/renew': signedIn(accounts.bySession, user =>
      Response.json({ token: tokens.tokenFor(user) }),
    ),
    'GET /api/profile': signedIn(byBearer, user => Response.json(profileOf(user))),
    'GET /': () => page('Notes', HOME, { headers: { 'content-security-policy': HOME_POLICY } }),
    'GET /home.js': () =>
      new Response(HOME_SCRIPT, { headers: { 'content-type': 'text/javascript; charset=utf-8' } }),
    'GET /about-sessions': () => page('About sessions', ABOUT_SESSIONS),
  }
}

if (import.meta.main) await serve(app)
