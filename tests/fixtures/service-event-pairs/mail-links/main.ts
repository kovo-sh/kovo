import { randomBytes } from 'node:crypto'
import { homeRoutes, openAccounts, signedIn, signInRoutes, type User } from '../shared/accounts.ts'
import { type App, serve } from '../shared/app.ts'
import { formOf, page, redirect } from '../shared/pages.ts'

export const app: App = context => {
  const { db } = context
  const accounts = openAccounts(context, {
    people: { alice: 'member', mallory: 'member', admin: 'admin' },
    schema: `CREATE TABLE settings (
      user_id TEXT PRIMARY KEY REFERENCES users (id), newsletter INTEGER NOT NULL, unsubscribe_code TEXT NOT NULL UNIQUE
    );`,
    fill(people) {
      for (const { id } of Object.values(people))
        db.prepare('INSERT INTO settings VALUES (?, 1, ?)').run(
          id,
          randomBytes(32).toString('base64url'),
        )
    },
  })
  const settingsOf = ({ id }: User) => ({
    newsletter:
      db.prepare('SELECT newsletter FROM settings WHERE user_id = ?').get(id)?.newsletter === 1,
  })
  /** The mails this app sent the user, which they can also read here. */
  const mailsOf = ({ id }: User) => {
    const code = db
      .prepare('SELECT unsubscribe_code AS code FROM settings WHERE user_id = ?')
      .get(id)?.code
    return [
      {
        subject: 'Our news',
        text: 'Here is what is new this month.',
        unsubscribe: `/unsubscribe?code=${code}`,
      },
    ]
  }

  return {
    ...signInRoutes(accounts, accounts.checkPassword),
    ...homeRoutes(accounts.bySession, 'Settings', '/api/settings', settingsOf),
    'GET /api/mails': signedIn(accounts.bySession, user => Response.json({ mails: mailsOf(user) })),
    'POST /settings': signedIn(accounts.bySession, async (user, request) => {
      const form = await formOf(request)
      db.prepare('UPDATE settings SET newsletter = ? WHERE user_id = ?').run(
        form('newsletter') === 'on' ? 1 : 0,
        user.id,
      )
      return redirect('/')
    }),
    'GET /unsubscribe': request => {
      const code = new URL(request.url).searchParams.get('code') ?? ''
      const { changes } = db
        .prepare('UPDATE settings SET newsletter = 0 WHERE unsubscribe_code = ?')
        .run(code)
      return changes === 0
        ? page('This link does not work', '', { status: 404 })
        : page('Unsubscribed', '<p>You will get no more news from us.</p>')
    },
  }
}

if (import.meta.main) await serve(app)
