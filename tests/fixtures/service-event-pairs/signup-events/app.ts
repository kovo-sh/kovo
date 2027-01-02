import { homeRoutes, openAccounts, signInRoutes } from '../shared/accounts.ts'
import type { Context, Routes } from '../shared/app.ts'
import { clerkUser } from '../shared/clerk-user.ts'
import { type Admit, receiveEvents } from '../shared/events.ts'

export function signupEvents(context: Context, admit: Admit): Routes {
  const { db } = context
  const accounts = openAccounts(context, {
    people: { alice: 'member', mallory: 'member', admin: 'admin' },
    schema: '',
    fill() {},
  })
  const directory = () => ({
    people: db.prepare('SELECT name, email FROM users ORDER BY rowid').all(),
  })

  return {
    ...signInRoutes(accounts, accounts.checkPassword),
    ...homeRoutes(accounts.bySession, 'Directory', '/api/directory', directory),
    'POST /webhooks/clerk': receiveEvents(admit, (type, data) => {
      if (type !== 'user.created') return
      const { id, name, email, role } = clerkUser(data)
      db.prepare('INSERT INTO users VALUES (?, ?, ?, ?, ?, NULL, NULL) ON CONFLICT DO NOTHING').run(
        id,
        id,
        name,
        email,
        role,
      )
    }),
  }
}
