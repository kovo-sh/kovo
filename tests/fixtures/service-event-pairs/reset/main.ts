import {
  adminOnly,
  homeRoutes,
  openAccounts,
  profileOf,
  recordRoutes,
  signInRoutes,
  type User,
} from '../shared/accounts.ts'
import { type App, serve } from '../shared/app.ts'
import { field, formOf, page } from '../shared/pages.ts'

export const app: App = context => {
  const { db, now } = context
  const accounts = openAccounts(context, {
    people: { alice: 'member', mallory: 'member', admin: 'admin' },
    schema: `CREATE TABLE password_requests (
      user_id TEXT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE, asked_at INTEGER NOT NULL
    );`,
    fill() {},
  })

  /** One open request per user, with the time of the first one. */
  const writeDown = ({ id }: User) =>
    db
      .prepare('INSERT INTO password_requests VALUES (?, ?) ON CONFLICT (user_id) DO NOTHING')
      .run(id, now())
  const requests = () =>
    db
      .prepare(
        `SELECT users.id, users.name, asked_at AS askedAt
         FROM password_requests JOIN users ON users.id = user_id ORDER BY asked_at`,
      )
      .all()
      .map(({ id, name, askedAt }) => ({
        id,
        name,
        askedAt: new Date(Number(askedAt)).toISOString(),
      }))

  return {
    ...signInRoutes(accounts, accounts.checkPassword),
    ...homeRoutes(accounts.bySession, 'Profile', '/api/profile', profileOf),
    ...recordRoutes(accounts),
    'GET /api/password-requests': adminOnly(accounts.bySession, () =>
      Response.json({ requests: requests() }),
    ),
    'GET /forgot-password': () =>
      page(
        'Forgot your password?',
        `<form method="post" action="/forgot-password">${field('Username', 'username')}<button>Ask for a new one</button></form>`,
      ),
    'POST /forgot-password': async request => {
      const form = await formOf(request)
      const user = accounts.byUsername(form('username'))
      if (user !== null) writeDown(user)
      return page(
        'We have your request',
        '<p>If the account exists, an administrator will bring its owner a new password. ' +
          'Until then the old one works, and nobody is signed out.</p>',
      )
    },
  }
}

if (import.meta.main) await serve(app)
