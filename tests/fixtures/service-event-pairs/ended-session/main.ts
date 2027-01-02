import { homeRoutes, openAccounts, profileOf, signInRoutes } from '../shared/accounts.ts'
import { type App, serve } from '../shared/app.ts'
import { openTokens } from '../shared/signed-token.ts'
import { tokenCookies } from '../shared/token-cookie.ts'

export const app: App = context => {
  const accounts = openAccounts(context, {
    people: { alice: 'member', mallory: 'member', admin: 'admin' },
    schema: '',
    fill() {},
  })
  const { byToken, routes } = tokenCookies(accounts, openTokens(context, accounts))

  return {
    ...signInRoutes(accounts, accounts.checkPassword),
    ...homeRoutes(byToken, 'Profile', '/api/profile', profileOf, '/session/renew'),
    ...routes,
  }
}

if (import.meta.main) await serve(app)
