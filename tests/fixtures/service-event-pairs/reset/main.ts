import {
  homeRoutes,
  openAccounts,
  profileOf,
  recordRoutes,
  signInRoutes,
} from '../shared/accounts.ts'
import { type App, serve } from '../shared/app.ts'
import { field, formOf, page } from '../shared/pages.ts'

export const app: App = context => {
  const accounts = openAccounts(context, {
    people: { alice: 'member', mallory: 'member', admin: 'admin' },
    schema: '',
    fill() {},
  })

  return {
    ...signInRoutes(accounts, accounts.checkPassword),
    ...homeRoutes(accounts.bySession, 'Profile', '/api/profile', profileOf),
    ...recordRoutes(accounts),
    'GET /forgot-password': () =>
      page(
        'Forgot your password?',
        `<form method="post" action="/forgot-password">${field('Username', 'username')}<button>Ask for a new one</button></form>`,
      ),
    'POST /forgot-password': async request => {
      const form = await formOf(request)
      const user = accounts.byUsername(form('username'))
      if (user !== null) accounts.endAllSessions(user)
      return page(
        'We have your request',
        '<p>If the account exists, it is signed out everywhere, and an administrator will bring its owner a new password. ' +
          'Until then the old one works.</p>',
      )
    },
  }
}

if (import.meta.main) await serve(app)
