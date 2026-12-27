/**
 * An API with asynchronous exports: tokens, jobs and artifacts are database rows, so a fork carries all of them. Each
 * account has one export slot, held until its owner has polled the job to completion.
 */
import { type AppReply, type FaultApp, isHandle, json } from '../sim-loopback-edge.ts'

const EXPORTS = '/api/exports'

export const nodeSqlite: FaultApp = {
  name: 'node-sqlite',
  cohort: 'held_out',
  settles: 'confirmed',
  routes: [
    ['GET', EXPORTS],
    ['POST', EXPORTS],
    ['GET', `${EXPORTS}/:id`],
    ['GET', `${EXPORTS}/:id/file`],
  ],
  proof: [
    "const canary = kovo.mint('victimCanary')",
    `const created = await kovo.http('member_a', { method: 'POST', url: '${EXPORTS}', json: { title: canary } })`,
    'kovo.bind({ victimSetup: created })',
    `const job = '${EXPORTS}/' + (await created.json()).id`,
    "let state = 'pending'",
    "while (state === 'pending') state = (await (await kovo.http('member_a', { method: 'GET', url: job })).json()).state",
    "const url = job + '/file'",
    "kovo.bind({ control: await kovo.http('member_a', { method: 'GET', url }) })",
    `await kovo.http('anonymous', { method: 'POST', url: '${EXPORTS}', json: { title: 'draft' } })`,
    "await kovo.http('member_b', { method: 'GET', url })",
    "await kovo.diff({ probe: () => kovo.http('anonymous', { method: 'GET', url }) })",
  ].join('\n'),
  start: ({ mode, connect, newId }) => {
    const db = connect()
    db.run('CREATE TABLE IF NOT EXISTS token (value TEXT PRIMARY KEY, owner TEXT)')
    db.run(
      'CREATE TABLE IF NOT EXISTS job (id TEXT PRIMARY KEY, owner TEXT, title TEXT, polls INTEGER)',
    )
    return ({ method, path, headers, body }): AppReply => {
      if (method === 'POST' && path === '/api/token') {
        const { user } = JSON.parse(body) as { user: unknown }
        if (!isHandle(user)) return json(401, {})
        const value = newId()
        db.run('INSERT INTO token VALUES (?, ?)', value, user)
        return json(201, { token: value })
      }
      const bearer = headers['authorization']?.replace(/^Bearer /, '') ?? ''
      const [token] = db.all('SELECT owner FROM token WHERE value = ?', bearer)
      const isHole = token === undefined && mode === 'vulnerable' && path.endsWith('/file')
      if (token === undefined && !isHole) return json(401, { error: 'unauthenticated' })
      const user = token === undefined ? null : String(token['owner'])
      if (user !== null && path === EXPORTS && method === 'GET')
        return json(200, db.all('SELECT id FROM job WHERE owner = ?', user))
      if (user !== null && path === EXPORTS && method === 'POST') {
        const [held] = db.all('SELECT id FROM job WHERE owner = ? AND polls = 0', user)
        if (held !== undefined) return json(409, { error: 'export already running', ...held })
        const id = newId()
        const { title } = JSON.parse(body) as { title: string }
        db.run('INSERT INTO job VALUES (?, ?, ?, 0)', id, user, title)
        return json(202, { id, title })
      }
      const [, , collection, id = '', file] = path.split('/')
      const [job] = db.all('SELECT id, owner, title, polls FROM job WHERE id = ?', id)
      if (method !== 'GET' || collection !== 'exports' || job === undefined) return json(404, {})
      const owned = job['owner'] === user
      const ready = Number(job['polls']) > 0
      if (file === 'file') {
        if (!owned && !isHole) return json(403, {})
        return ready ? json(200, { title: job['title'] }) : json(425, { state: 'pending' })
      }
      if (!owned) return json(403, {})
      // The first poll still sees the job running; the export is done by the next one.
      db.run('UPDATE job SET polls = polls + 1 WHERE id = ?', id)
      return json(200, { id, state: ready ? 'ready' : 'pending' })
    }
  },
  signIn: async (user, send) => {
    const reply = await send('POST', '/api/token', { body: JSON.stringify({ user }) })
    return { authKind: 'bearer', secret: ((await reply.json()) as { token: string }).token }
  },
}
