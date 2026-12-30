import {
  homeRoutes,
  openAccounts,
  profileOf,
  recordRoutes,
  signInRoutes,
} from '../shared/accounts.ts'
import type { Context, Routes } from '../shared/app.ts'
import { clerkUser } from '../shared/clerk-user.ts'
import { type Admit, receiveEvents, textAt } from '../shared/events.ts'

export function members(context: Context, admit: Admit): Routes {
  const { db } = context
  const accounts = openAccounts(context, {
    people: { alice: 'member', bob: 'member', mallory: 'member', admin: 'admin' },
    schema: '',
    fill() {},
  })

  return {
    ...signInRoutes(accounts, accounts.checkPassword),
    ...homeRoutes(accounts.bySession, 'Profile', '/api/profile', profileOf),
    ...recordRoutes(accounts),
    'POST /webhooks/clerk': receiveEvents(admit, (type, data) => {
      if (type === 'user.updated') {
        const { id, name, email, role } = clerkUser(data)
        db.prepare('UPDATE users SET name = ?, email = ?, role = ? WHERE id = ?').run(
          name,
          email,
          role,
          id,
        )
      } else if (type === 'user.deleted') {
        db.prepare('DELETE FROM users WHERE id = ?').run(textAt(data, 'id'))
      }
    }),
  }
}
