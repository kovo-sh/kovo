/**
 * A server-rendered app: sessions are files on the root filesystem (`PHPSESSID`), rows live in the database, and every
 * write answers with post/redirect/get. Only a fork that carries the root filesystem keeps its members signed in.
 */
import { randomUUID } from 'node:crypto'
import { existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { type AppReply, cookieOf, type FaultApp, isHandle } from '../sim-loopback-edge.ts'

const COOKIE = 'PHPSESSID'
const LOGIN = '/login.php'
const NOTES = '/notes'

const page = (status: number, main: string): AppReply => ({
  status,
  headers: { 'content-type': 'text/html; charset=utf-8' },
  body: `<!doctype html><title>Notes</title><main>${main}</main>`,
})
const redirect = (location: string, headers = {}): AppReply => ({
  status: 302,
  headers: { location, ...headers },
})
const escapeHtml = (text: string): string =>
  text.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('"', '&quot;')

export const phpMysql: FaultApp = {
  name: 'php-mysql',
  cohort: 'dev',
  routes: [
    ['GET', NOTES],
    ['POST', NOTES],
    ['GET', `${NOTES}/:id`],
    ['POST', '/logout.php'],
  ],
  proof: [
    "const canary = kovo.mint('victimCanary')",
    `const created = await kovo.http('member_a', { method: 'POST', url: '${NOTES}', form: { text: canary } })`,
    'kovo.bind({ victimSetup: created })',
    "const url = new URL(created.headers.get('location'), kovo.origin).pathname",
    "kovo.bind({ control: await kovo.http('member_a', { method: 'GET', url }) })",
    "await kovo.diff({ probe: () => kovo.http('member_b', { method: 'GET', url }) })",
  ].join('\n'),
  start: ({ mode, rootfs, connect }) => {
    const db = connect()
    db.run('CREATE TABLE IF NOT EXISTS note (id INTEGER PRIMARY KEY, owner TEXT, text TEXT)')
    const sessionFile = (id: string): string => join(rootfs, `sess_${id}`)
    return (request): AppReply => {
      const { method, path } = request
      const form = new URLSearchParams(request.body)
      if (method === 'POST' && path === LOGIN) {
        const user = form.get('user')
        if (!isHandle(user)) return page(401, 'Unknown user')
        const id = randomUUID()
        writeFileSync(sessionFile(id), user)
        return redirect(NOTES, { 'set-cookie': `${COOKIE}=${id}; path=/` })
      }
      const session = cookieOf(request, COOKIE) ?? ''
      // A session id is always one this app minted: never a path.
      const known = /^[0-9a-f-]{36}$/.test(session) && existsSync(sessionFile(session))
      if (!known) return redirect(LOGIN)
      const user = readFileSync(sessionFile(session), 'utf8')
      if (method === 'POST' && path === '/logout.php') {
        rmSync(sessionFile(session))
        return redirect(LOGIN)
      }
      if (path === NOTES && method === 'POST') {
        const text = form.get('text') ?? ''
        const [row] = db.all(
          'INSERT INTO note (owner, text) VALUES (?, ?) RETURNING id',
          ...[user, text],
        )
        return redirect(`${NOTES}/${String(row!['id'])}`)
      }
      if (path === NOTES && method === 'GET') {
        const rows = db.all('SELECT id FROM note WHERE owner = ?', user)
        const links = rows.map(r => `<a href="${NOTES}/${String(r['id'])}">note</a>`)
        return page(200, links.join(''))
      }
      if (method !== 'GET' || !path.startsWith(`${NOTES}/`)) return page(404, 'Not found')
      const id = path.slice(NOTES.length + 1)
      const [row] = db.all('SELECT owner, text FROM note WHERE id = ?', id)
      if (row === undefined) return page(404, 'Not found')
      if (mode === 'hardened' && row['owner'] !== user) return page(403, 'Forbidden')
      return page(200, `<p>${escapeHtml(String(row['text']))}</p>`)
    }
  },
  signIn: async (user, send) => {
    const reply = await send('POST', LOGIN, { body: new URLSearchParams({ user }) })
    return { authKind: 'cookie', secret: reply.headers.getSetCookie()[0]!.split(';')[0]! }
  },
}
