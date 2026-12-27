/**
 * A servlet-style app: sessions live in process memory (`JSESSIONID`), rows in the database. A fork keeps every row and
 * loses every session, so a member's cookie bounces to the localized login page there.
 */
import {
  type AppReply,
  cookieOf,
  type FaultApp,
  type Handle,
  isHandle,
  json,
} from '../sim-loopback-edge.ts'

const COOKIE = 'JSESSIONID'
const LOGIN = '/en/login'
const INVOICES = '/api/invoices'

export const jvmPg: FaultApp = {
  name: 'jvm-pg',
  cohort: 'dev',
  settles: 'confirmed',
  routes: [
    ['GET', INVOICES],
    ['POST', INVOICES],
    ['GET', `${INVOICES}/:id`],
    ['POST', '/logout'],
  ],
  proof: [
    "const canary = kovo.mint('victimCanary')",
    `const created = await kovo.http('member_a', { method: 'POST', url: '${INVOICES}', json: { memo: canary } })`,
    'kovo.bind({ victimSetup: created })',
    `const url = '${INVOICES}/' + (await created.json()).id`,
    "kovo.bind({ control: await kovo.http('member_a', { method: 'GET', url }) })",
    `await kovo.http('anonymous', { method: 'POST', url: '${INVOICES}', json: { memo: 'draft' } })`,
    "await kovo.http('member_b', { method: 'GET', url })",
    "await kovo.diff({ probe: () => kovo.http('anonymous', { method: 'GET', url }) })",
  ].join('\n'),
  start: ({ mode, connect, newId }) => {
    const db = connect()
    db.run('CREATE TABLE IF NOT EXISTS invoice (id INTEGER PRIMARY KEY, owner TEXT, memo TEXT)')
    const sessions = new Map<string, Handle>()
    return (request): AppReply => {
      const { method, path } = request
      if (method === 'POST' && path === LOGIN) {
        const user = new URLSearchParams(request.body).get('username')
        if (!isHandle(user)) return { status: 401 }
        const id = newId()
        sessions.set(id, user)
        const cookie = `${COOKIE}=${id}; Path=/; HttpOnly`
        return { status: 302, headers: { location: INVOICES, 'set-cookie': cookie } }
      }
      const session = cookieOf(request, COOKIE) ?? ''
      const user = sessions.get(session)
      const isItemRead = method === 'GET' && path.startsWith(`${INVOICES}/`)
      const isHole = user === undefined && mode === 'vulnerable' && isItemRead
      if (user === undefined && !isHole) return { status: 302, headers: { location: LOGIN } }
      if (method === 'POST' && path === '/logout') {
        sessions.delete(session)
        return { status: 302, headers: { location: LOGIN } }
      }
      if (user !== undefined && path === INVOICES && method === 'GET')
        return json(200, db.all('SELECT id, owner, memo FROM invoice WHERE owner = ?', user))
      if (user !== undefined && path === INVOICES && method === 'POST') {
        const { memo } = JSON.parse(request.body) as { memo: string }
        const [row] = db.all(
          'INSERT INTO invoice (owner, memo) VALUES (?, ?) RETURNING id, owner, memo',
          ...[user, memo],
        )
        return json(201, row)
      }
      if (!isItemRead) return json(404, {})
      const id = path.slice(INVOICES.length + 1)
      const [row] = db.all('SELECT id, owner, memo FROM invoice WHERE id = ?', id)
      if (row === undefined) return json(404, {})
      return !isHole && row['owner'] !== user ? json(403, {}) : json(200, row)
    }
  },
  signIn: async (username, send) => {
    const reply = await send('POST', LOGIN, { body: new URLSearchParams({ username }) })
    return { authKind: 'cookie', secret: reply.headers.getSetCookie()[0]!.split(';')[0]! }
  },
}
