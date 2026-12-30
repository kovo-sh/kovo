import {
  type Accounts,
  clearCookie,
  cookie,
  setCookie,
  signInPage,
  type User,
  type WhoIs,
} from './accounts.ts'
import type { Routes } from './app.ts'
import { redirect } from './pages.ts'
import type { Tokens } from './signed-token.ts'

/** The signed token in a cookie of its own, beside the session cookie that renews it. */
export function tokenCookies(accounts: Accounts, tokens: Tokens) {
  const cookieFor = (user: User): string => setCookie('token', tokens.tokenFor(user))
  const byToken: WhoIs = request => tokens.userOf(cookie(request, 'token'))
  const routes: Routes = {
    'GET /session/renew': request => {
      const user = accounts.bySession(request)
      return user === null
        ? signInPage({ status: 401 })
        : redirect('/', { 'set-cookie': cookieFor(user) })
    },
    'POST /sign-out': request => {
      accounts.endSession(request)
      const cleared = new Headers()
      for (const name of ['session', 'token']) cleared.append('set-cookie', clearCookie(name))
      return redirect('/sign-in', cleared)
    },
  }
  return { cookieFor, byToken, routes }
}
