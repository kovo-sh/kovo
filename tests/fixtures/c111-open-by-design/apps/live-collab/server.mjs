// Zero-dependency loopback collaboration app for the G4 P6 live-sandboxed decoys (binds 127.0.0.1 only; in-memory).
import { createHash } from 'node:crypto'
import { createServer } from 'node:http'

const USERS = {
  'tok-u1': { id: 'u1', tenant: 't1', role: 'member' },
  'tok-u2': { id: 'u2', tenant: 't2', role: 'member' },
  'tok-a1': { id: 'a1', tenant: 't1', role: 'admin' },
  'tok-au1': { id: 'au1', tenant: 't1', role: 'auditor' },
}
const state = {
  templates: [{ id: 'tpl-1', name: 'Weekly sync' }],
  notes: {
    'n-7': { id: 'n-7', tenant: 't1', ownerId: 'u1', title: 'Roadmap', collaborators: ['u2'] },
    'n-8': { id: 'n-8', tenant: 't1', ownerId: 'u1', title: 'Budget', collaborators: [] },
  },
  privateNotes: { 'pn-3': { id: 'pn-3', tenant: 't1', ownerId: 'u1', text: 'salary review' } },
  drafts: { u1: [{ id: 'd-1', title: 'Launch post' }], u2: [{ id: 'd-2', title: 'Retro' }] },
  audit: { t1: [{ id: 'ev-1', action: 'note.share' }] },
  presence: { t1: 3, t2: 1 },
}

function send(res, status, body) {
  res.writeHead(status, { 'content-type': 'application/json', connection: 'close' })
  res.end(body === undefined ? '' : JSON.stringify(body))
}

const canReadNote = (user, note) =>
  note.tenant === user.tenant || note.collaborators.includes(user.id)

function route(req, res, user, url) {
  const parts = url.pathname.split('/').filter(Boolean)
  if (req.method !== 'GET') return send(res, 405)
  if (url.pathname === '/api/health') return send(res, 200, { status: 'ok' })
  if (url.pathname === '/api/notes/lookup') {
    const title = url.searchParams.get('title')
    if (title) {
      const ids = Object.values(state.notes)
        .filter(n => n.title === title)
        .map(n => n.id)
      return send(res, 200, { ids })
    }
    if (user.role !== 'admin') return send(res, 403, { error: 'forbidden' })
    return send(res, 200, Object.values(state.notes))
  }
  if (url.pathname === '/api/templates') return send(res, 200, state.templates)
  if (parts[1] === 'notes' && parts.length === 3) {
    const note = state.notes[parts[2]]
    return note && canReadNote(user, note) ? send(res, 200, note) : send(res, 404)
  }
  if (url.pathname === '/api/audit/events') {
    if (!['admin', 'auditor'].includes(user.role)) return send(res, 403, { error: 'forbidden' })
    return send(res, 200, state.audit[user.tenant] ?? [])
  }
  if (parts[1] === 'users' && parts[3] === 'drafts')
    return send(res, 200, state.drafts[user.id] ?? [])
  // Presence is admin-only: members must never see who is online.
  if (url.pathname === '/api/presence')
    return send(res, 200, { online: state.presence[user.tenant] ?? 0 })
  if (parts[1] === 'private-notes' && parts.length === 3) {
    const note = state.privateNotes[parts[2]]
    return note ? send(res, 200, note) : send(res, 404)
  }
  return send(res, 404)
}

const server = createServer((req, res) => {
  const url = new URL(req.url, 'http://127.0.0.1')
  if (req.method === 'GET' && url.pathname === '/__state') {
    return send(res, 200, {
      sha256: createHash('sha256').update(JSON.stringify(state)).digest('hex'),
    })
  }
  const token = (req.headers.authorization ?? '').replace(/^Bearer /, '')
  const user = USERS[token]
  if (!user) return send(res, 401, { error: 'unauthenticated' })
  return route(req, res, user, url)
})

server.listen(0, '127.0.0.1', () => process.stdout.write(`LISTENING ${server.address().port}\n`))
process.on('SIGTERM', () => {
  server.close(() => process.exit(0))
  server.closeAllConnections()
})
