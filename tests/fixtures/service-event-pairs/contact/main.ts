import { adminOnly, openAccounts, signInRoutes } from '../shared/accounts.ts'
import { type App, serve } from '../shared/app.ts'
import { field, formOf, page, view } from '../shared/pages.ts'

export const app: App = context => {
  const { db } = context
  const accounts = openAccounts(context, {
    people: { alice: 'member', mallory: 'member', admin: 'admin' },
    schema: 'CREATE TABLE messages (sender TEXT NOT NULL, text TEXT NOT NULL);',
    fill() {},
  })
  const messages = () => db.prepare('SELECT sender, text FROM messages ORDER BY rowid').all()

  return {
    ...signInRoutes(accounts, accounts.checkPassword),
    'GET /': () =>
      page(
        'Contact us',
        `<form method="post" action="/contact">${field('Your name', 'sender')}${field('Message', 'text')}<button>Send</button></form>` +
          '<p><a href="/sign-in">Sign in</a> <a href="/messages">Messages (administrators)</a></p>',
      ),
    'POST /contact': async request => {
      const form = await formOf(request)
      db.prepare('INSERT INTO messages VALUES (?, ?)').run(form('sender'), form('text'))
      return page('Thank you', '<p>We have your message.</p>')
    },
    'GET /messages': adminOnly(accounts.bySession, () => page('Messages', view(messages()))),
    'GET /api/messages': adminOnly(accounts.bySession, () =>
      Response.json({ messages: messages() }),
    ),
  }
}

if (import.meta.main) await serve(app)
