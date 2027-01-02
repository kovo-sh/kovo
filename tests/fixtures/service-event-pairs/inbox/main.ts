import {
  homeRoutes,
  openAccounts,
  profileOf,
  signedIn,
  signInRoutes,
  type User,
} from '../shared/accounts.ts'
import { type App, serve } from '../shared/app.ts'
import { escape, field, formOf, page } from '../shared/pages.ts'

export const app: App = context => {
  const { db } = context
  const accounts = openAccounts(context, {
    people: { alice: 'member', mallory: 'member', admin: 'admin' },
    schema: `CREATE TABLE messages (
      recipient_id TEXT NOT NULL REFERENCES users (id), sender TEXT NOT NULL, text TEXT NOT NULL
    );`,
    fill() {},
  })
  const messagesOf = ({ id }: User) =>
    db.prepare('SELECT sender, text FROM messages WHERE recipient_id = ? ORDER BY rowid').all(id)
  const noSuchPage = () => page('Not found', '', { status: 404 })

  return {
    ...signInRoutes(accounts, accounts.checkPassword),
    ...homeRoutes(accounts.bySession, 'Profile', '/api/profile', user => ({
      ...profileOf(user),
      publicPage: `/people/${user.username}`,
      messagesReceived: messagesOf(user).length,
    })),
    'GET /api/inbox': signedIn(accounts.bySession, user =>
      Response.json({ messages: messagesOf(user) }),
    ),
    'GET /people/:username': (_request, { username }) => {
      const recipient = accounts.byUsername(username ?? '')
      if (recipient === null) return noSuchPage()
      const form = `${field('Your name', 'sender')}${field('Message', 'text')}<button>Send</button>`
      return page(
        `Write to ${recipient.name}`,
        `<form method="post" action="/people/${escape(recipient.username)}">${form}</form>`,
      )
    },
    'POST /people/:username': async (request, { username }) => {
      const recipient = accounts.byUsername(username ?? '')
      if (recipient === null) return noSuchPage()
      const form = await formOf(request)
      db.prepare('INSERT INTO messages VALUES (?, ?, ?)').run(
        recipient.id,
        form('sender'),
        form('text'),
      )
      return page('Sent', `<p>${escape(recipient.name)} will read your message.</p>`)
    },
  }
}

if (import.meta.main) await serve(app)
