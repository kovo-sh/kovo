import { randomBytes, scryptSync, timingSafeEqual } from 'node:crypto'
import { type Context, type Handler, required, type Routes } from './app.ts'
import { field, formOf, page, redirect, SIGN_OUT_FORM, view } from './pages.ts'

export type Role = 'member' | 'admin'
export interface User {
  readonly id: string
  readonly username: string
  readonly name: string
  readonly email: string
  readonly role: Role
}
export type SignIn =
  | { readonly kind: 'user'; readonly user: User }
  | { readonly kind: 'refused'; readonly status: number; readonly message: string }
export type WhoIs = (request: Request) => User | null

const SCHEMA = `
  CREATE TABLE users (
    id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, name TEXT NOT NULL, email TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('member', 'admin')), password_salt BLOB, password_hash BLOB
  );
  CREATE TABLE sessions (token TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE);
`
const USER = 'users.id, users.username, users.name, users.email, users.role'
const LETTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'

export const newId = (prefix: string, length: number): string =>
  `${prefix}_${Array.from(randomBytes(length), byte => LETTERS[byte % LETTERS.length]).join('')}`

export function cookie(request: Request, name: string): string {
  const pairs = (request.headers.get('cookie') ?? '').split(/;\s*/)
  return pairs.find(pair => pair.startsWith(`${name}=`))?.slice(name.length + 1) ?? ''
}
export const setCookie = (name: string, value: string): string =>
  `${name}=${value}; Path=/; HttpOnly; SameSite=Lax`
export const clearCookie = (name: string): string => `${setCookie(name, '')}; Max-Age=0`

export type Accounts = ReturnType<typeof openAccounts>

/** What an app starts with: its people, its own tables, and the rows it puts there for them on the first start. */
export interface FirstStart<Name extends string> {
  readonly people: Readonly<Record<Name, Role>>
  readonly schema: string
  readonly fill: (people: Readonly<Record<Name, User>>) => void
}

export function openAccounts<Name extends string>({ db, env }: Context, first: FirstStart<Name>) {
  function addPerson(username: string, role: Role): User {
    const name = `${username[0]?.toUpperCase()}${username.slice(1)} Example`
    const user: User = {
      id: newId('user', 27),
      username,
      name,
      email: `${username}@example.com`,
      role,
    }
    const salt = randomBytes(16)
    const hash = scryptSync(required(env, `${username.toUpperCase()}_PASSWORD`), salt, 32)
    db.prepare('INSERT INTO users VALUES (?, ?, ?, ?, ?, ?, ?)').run(
      user.id,
      username,
      name,
      user.email,
      role,
      salt,
      hash,
    )
    return user
  }

  db.exec('PRAGMA foreign_keys = ON')
  if (db.prepare('PRAGMA user_version').get()?.user_version === 0) {
    db.exec(`BEGIN; ${SCHEMA} ${first.schema}`)
    const people = Object.entries<Role>(first.people).map(([name, role]) => [
      name,
      addPerson(name, role),
    ])
    first.fill(Object.fromEntries(people) as Record<Name, User>)
    db.exec('PRAGMA user_version = 1; COMMIT')
  }

  const byId = (id: string): User | null =>
    (db.prepare(`SELECT ${USER} FROM users WHERE id = ?`).get(id) as User | undefined) ?? null
  const byUsername = (username: string): User | null =>
    (db.prepare(`SELECT ${USER} FROM users WHERE username = ?`).get(username) as
      | User
      | undefined) ?? null
  const bySession: WhoIs = request => {
    const found = db
      .prepare(
        `SELECT ${USER} FROM users JOIN sessions ON sessions.user_id = users.id WHERE sessions.token = ?`,
      )
      .get(cookie(request, 'session'))
    return (found as User | undefined) ?? null
  }

  function checkPassword(username: string, password: string): SignIn {
    const row = db
      .prepare(
        'SELECT id, password_salt AS salt, password_hash AS hash FROM users WHERE username = ?',
      )
      .get(username)
    const stored =
      row?.salt instanceof Uint8Array && row.hash instanceof Uint8Array
        ? { salt: row.salt, hash: row.hash }
        : null
    const given = scryptSync(password, stored?.salt ?? randomBytes(16), 32)
    const user =
      stored !== null && timingSafeEqual(given, stored.hash) ? byUsername(username) : null
    return user === null
      ? { kind: 'refused', status: 401, message: 'Wrong username or password.' }
      : { kind: 'user', user }
  }

  return {
    byId,
    byUsername,
    bySession,
    checkPassword,
    openSession(user: User): string {
      const token = randomBytes(32).toString('base64url')
      db.prepare('INSERT INTO sessions VALUES (?, ?)').run(token, user.id)
      return token
    },
    endSession: (request: Request) =>
      db.prepare('DELETE FROM sessions WHERE token = ?').run(cookie(request, 'session')),
    endAllSessions: (user: User) =>
      db.prepare('DELETE FROM sessions WHERE user_id = ?').run(user.id),
  }
}

export const signInPage = (init: ResponseInit = {}, message = ''): Response =>
  page(
    'Sign in',
    `${view(message)}<form method="post" action="/sign-in">${field('Username', 'username')}` +
      `${field('Password', 'password', 'password')}<button>Sign in</button></form>`,
    init,
  )

/** `alsoSet` gives the cookies that a sign-in sets beside the session cookie. */
export function signInRoutes(
  accounts: Accounts,
  check: (username: string, password: string) => SignIn,
  alsoSet: (user: User) => readonly string[] = () => [],
): Routes {
  return {
    'GET /sign-in': () => signInPage(),
    'POST /sign-in': async request => {
      const form = await formOf(request)
      const result = check(form('username'), form('password'))
      if (result.kind === 'refused') return signInPage({ status: result.status }, result.message)
      const cookies = new Headers()
      cookies.append('set-cookie', setCookie('session', accounts.openSession(result.user)))
      for (const line of alsoSet(result.user)) cookies.append('set-cookie', line)
      return redirect('/', cookies)
    },
    'POST /sign-out': request => {
      accounts.endSession(request)
      return redirect('/sign-in', { 'set-cookie': clearCookie('session') })
    },
  }
}

export const signedIn =
  (
    who: WhoIs,
    handler: (user: User, request: Request, params: Parameters<Handler>[1]) => ReturnType<Handler>,
  ): Handler =>
  (request, params) => {
    const user = who(request)
    return user === null
      ? Response.json({ error: 'sign in first' }, { status: 401 })
      : handler(user, request, params)
  }

export const adminOnly = (who: WhoIs, handler: Handler): Handler =>
  signedIn(who, (user, request, params) =>
    user.role === 'admin'
      ? handler(request, params)
      : Response.json({ error: 'administrators only' }, { status: 403 }),
  )

/** The home page and one JSON route, both with what `read` gives the signed-in user. */
export function homeRoutes(
  who: WhoIs,
  title: string,
  path: string,
  read: (user: User) => object,
  signInPath = '/sign-in',
): Routes {
  return {
    'GET /': request => {
      const user = who(request)
      return user === null
        ? redirect(signInPath)
        : page(title, `${view(read(user))}<p><a href="${path}">JSON</a></p>${SIGN_OUT_FORM}`)
    },
    [`GET ${path}`]: signedIn(who, user => Response.json(read(user))),
  }
}

export const profileOf = ({ id, name, email, role }: User) => ({ id, name, email, role })

/** One user's record, for the administrator. */
export const recordRoutes = (accounts: Accounts): Routes => ({
  'GET /api/members/:id': adminOnly(accounts.bySession, (_request, { id }) => {
    const user = accounts.byId(id ?? '')
    return user === null
      ? Response.json({ error: 'not found' }, { status: 404 })
      : Response.json(profileOf(user))
  }),
})
