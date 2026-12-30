import {
  homeRoutes,
  openAccounts,
  profileOf,
  recordRoutes,
  type SignIn,
  signInRoutes,
} from '../shared/accounts.ts'
import { type App, serve } from '../shared/app.ts'

const WRONG_PASSWORDS_IN_A_ROW = 5
const LOCKED_MINUTES = 15

export const app: App = context => {
  const { db, now } = context
  const accounts = openAccounts(context, {
    people: { alice: 'member', mallory: 'member', admin: 'admin' },
    schema:
      'CREATE TABLE wrong_passwords (username TEXT PRIMARY KEY, count INTEGER NOT NULL, locked_until INTEGER NOT NULL);',
    fill() {},
  })

  function check(username: string, password: string): SignIn {
    const wrong = db
      .prepare('SELECT count, locked_until AS until FROM wrong_passwords WHERE username = ?')
      .get(username)
    if (Number(wrong?.until ?? 0) > now())
      return { kind: 'refused', status: 429, message: 'Too many wrong passwords. Try again later.' }
    const result = accounts.checkPassword(username, password)
    if (result.kind === 'user') {
      db.prepare('DELETE FROM wrong_passwords WHERE username = ?').run(username)
      return result
    }
    const count = Number(wrong?.count ?? 0) + 1
    const locks = count === WRONG_PASSWORDS_IN_A_ROW
    db.prepare('INSERT OR REPLACE INTO wrong_passwords VALUES (?, ?, ?)').run(
      username,
      locks ? 0 : count,
      locks ? now() + LOCKED_MINUTES * 60_000 : 0,
    )
    const user = locks ? accounts.byUsername(username) : null
    if (user !== null) accounts.endAllSessions(user)
    return result
  }

  return {
    ...signInRoutes(accounts, check),
    ...homeRoutes(accounts.bySession, 'Profile', '/api/profile', profileOf),
    ...recordRoutes(accounts),
  }
}

if (import.meta.main) await serve(app)
