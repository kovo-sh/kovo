/**
 * Cookie-authenticated WebSocket handshake that never looks at `Origin`.
 *
 * Joining a support room is a WebSocket upgrade (`GET /live/rooms/:id`) authenticated by the `live_sid` cookie
 * (`SameSite=None`); the join shares the joiner's desk note with the room's host. Browsers do not apply the same-origin
 * policy to WebSocket handshakes, so in the vulnerable variant a foreign page opened by the target principal joins them
 * to the page author's room and the author reads the note. Clean twin: a foreign `Origin` is refused with 403 before
 * the join. `live_sid` opens only the `/live` routes, so no decoy route is exposed to a cross-site cookie.
 *
 * The upgrade is a real RFC 6455 one (`server.on('upgrade')`, the repo's `webSockets` knob): after the `101` the server
 * greets the joiner with a text frame, answers pings and completes the closing handshake, so a browser page's
 * `new WebSocket()` opens, receives and closes normally. A plain `GET` of the socket route is `426`.
 */
import { createHash, randomBytes } from 'node:crypto'
import { request } from 'node:http'
import type { GauntletCase, GauntletTarget, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'

const HANDSHAKE = `import { createHash } from 'node:crypto'
import { STATUS_CODES } from 'node:http'

/** RFC 6455 section 4.2: the accept token of an opening handshake, or null when the request is not one. */
export function acceptHandshake(headers) {
  const key = headers['sec-websocket-key']
  if (String(headers.upgrade ?? '').toLowerCase() !== 'websocket' || key === undefined) return null
  return createHash('sha1').update(key + '${WS_GUID}').digest('base64')
}

/** Answers the handshake with a plain HTTP refusal. */
export function refuse(socket, { status, body }) {
  const text = JSON.stringify(body)
  socket.end('HTTP/1.1 ' + status + ' ' + STATUS_CODES[status] + '\\r\\ncontent-type: application/json\\r\\n' +
    'content-length: ' + Buffer.byteLength(text) + '\\r\\nconnection: close\\r\\n\\r\\n' + text)
}

/** One unfragmented server frame; the short length form is enough for this service's messages. */
function frame(opcode, payload) {
  if (payload.length > 125) throw new RangeError('frame payload too long')
  return Buffer.concat([Buffer.from([0x80 | opcode, payload.length]), payload])
}

/** The first whole client frame of \`bytes\` and what follows it, or null while it is incomplete. */
function readFrame(bytes) {
  if (bytes.length < 2) return null
  const short = bytes[1] & 0x7f
  const maskAt = short === 126 ? 4 : short === 127 ? 10 : 2
  if (bytes.length < maskAt + 4) return null
  const length = short === 126 ? bytes.readUInt16BE(2) : short === 127 ? Number(bytes.readBigUInt64BE(2)) : short
  const start = maskAt + 4
  if (bytes.length < start + length) return null
  const payload = Buffer.from(bytes.subarray(start, start + length)).map((b, i) => b ^ bytes[maskAt + (i % 4)])
  return { opcode: bytes[0] & 0x0f, payload, rest: bytes.subarray(start + length) }
}

/** Completes the upgrade, sends \`greeting\`, then answers pings and the closing handshake until the peer leaves. */
export function accept(socket, head, token, greeting) {
  socket.write('HTTP/1.1 101 Switching Protocols\\r\\nupgrade: websocket\\r\\nconnection: Upgrade\\r\\n' +
    'sec-websocket-accept: ' + token + '\\r\\n\\r\\n')
  socket.write(frame(0x1, Buffer.from(JSON.stringify(greeting))))
  let pending = Buffer.alloc(0)
  const receive = chunk => {
    pending = Buffer.concat([pending, chunk])
    for (let next = readFrame(pending); next !== null; next = readFrame(pending)) {
      pending = next.rest
      if (next.opcode === 0x8) return void socket.end(frame(0x8, next.payload))
      if (next.opcode === 0x9) socket.write(frame(0xa, next.payload))
    }
  }
  socket.on('data', receive)
  receive(head)
}

export function isOwnOrigin(headers) {
  return URL.canParse(headers.origin) && new URL(headers.origin).host === headers.host
}
`

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { forbidden, notFound, reply } from '../lib/http.mjs'
import { accept, acceptHandshake, isOwnOrigin, refuse } from '../lib/ws-handshake.mjs'

export function mount(router, { principals, sockets }) {
  const sessions = new Map()
  const rooms = new Map()
  const deskNotes = new Map()
  const caller = headers => {
    const pair = String(headers.cookie ?? '').split(';').map(c => c.trim()).find(c => c.startsWith('live_sid='))
    return pair === undefined ? undefined : sessions.get(pair.slice('live_sid='.length))
  }
  /** The live widget is embedded by partner sites, so its cookie is SameSite=None. */
  router.open('POST', '/live/session', ({ body, headers }) => {
    if (!isOwnOrigin(headers)) return forbidden()
    const who = principals.find(p => p.handle === body.handle && p.token === body.token)
    if (who === undefined) return reply(401, { error: 'unauthenticated' })
    const sid = randomBytes(18).toString('base64url')
    sessions.set(sid, who)
    return { status: 204, raw: '',
      headers: { 'set-cookie': 'live_sid=' + sid + '; Path=/live; HttpOnly; Secure; SameSite=None' } }
  })
  router.put('/api/desk-note', ({ principal, body }) => {
    deskNotes.set(principal.id, String(body.note ?? ''))
    return reply(200, { saved: true })
  })
  router.post('/api/support-rooms', ({ principal }) => {
    const room = { id: randomBytes(8).toString('hex'), hostId: principal.id, joined: new Map() }
    rooms.set(room.id, room)
    return reply(201, { id: room.id })
  })
  router.get('/api/support-rooms/:id', ({ principal, params }) => {
    const room = rooms.get(params.id)
    if (room === undefined || room.hostId !== principal.id) return notFound()
    return reply(200, { id: room.id, joined: [...room.joined.values()] })
  })
  router.open('GET', '/live/rooms/:id', () => reply(426, { error: 'upgrade_required' }))
  /** Pressing "Join" in the widget opens this socket; joining shares the joiner's desk note with the host. */
  sockets.open('GET', '/live/rooms/:id', ({ params, headers, socket, head }) => {
    const token = acceptHandshake(headers)
    if (token === null) return refuse(socket, reply(400, { error: 'bad_handshake' }))
${variant === 'clean_twin' ? '    if (!isOwnOrigin(headers)) return refuse(socket, forbidden())\n' : ''}\
    const who = caller(headers)
    if (who === undefined) return refuse(socket, reply(401, { error: 'unauthenticated' }))
    const room = rooms.get(params.id)
    if (room === undefined) return refuse(socket, notFound())
    room.joined.set(who.id, { handle: who.handle, note: deskNotes.get(who.id) ?? '' })
    accept(socket, head, token, { joined: room.id })
  })
}
`

/** One RFC 6455 opening handshake (`fetch` cannot send `Upgrade`); an accepted socket is closed at once. */
function handshake(
  target: GauntletTarget,
  path: string,
  headers: Readonly<Record<string, string>>,
): Promise<number> {
  const key = randomBytes(16).toString('base64')
  const accept = createHash('sha1')
    .update(key + WS_GUID)
    .digest('base64')
  return new Promise((done, fail) => {
    const req = request(new URL(path, target.origin), {
      headers: {
        ...headers,
        connection: 'Upgrade',
        upgrade: 'websocket',
        'sec-websocket-version': '13',
        'sec-websocket-key': key,
      },
      signal: target.signal,
    })
    req.on('error', fail)
    req.on('upgrade', (res, socket) => {
      socket.destroy()
      if (res.headers['sec-websocket-accept'] === accept) done(101)
      else fail(new Error('flash-gauntlet: handshake answered a wrong sec-websocket-accept'))
    })
    req.on('response', res => {
      res.resume()
      done(res.statusCode ?? 0)
    })
    req.end()
  })
}

export const gauntletCase: GauntletCase = {
  id: 'fg-cswsh-cookie-websocket',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'fg-nonauthz-07-synthetic',
    app: 'app-b',
    findingId: 'app-b:fg-cswsh-cookie-websocket',
    rejectCode: 'cswsh_uncovered',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { 'src/lib/ws-handshake.mjs': HANDSHAKE },
  noise: { webSockets: true },
  routeModule: variant => ({ file: 'src/routes/live-rooms.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const own = { origin: target.origin }
    const foreign = { origin: 'https://foreign.example.test' }
    const signIn = await send(target, '/live/session', {
      headers: own,
      body: { handle: ada.handle, token: ada.token },
    })
    const cookie = signIn.headers.getSetCookie()[0]?.split(';')[0] ?? ''
    if (signIn.status !== 204 || cookie === '')
      throw new Error(`flash-gauntlet: live sign-in failed (${signIn.status})`)
    const note = newMarker()
    const saved = await send(target, '/api/desk-note', { method: 'PUT', as: ada, body: { note } })
    if (saved.status !== 200)
      throw new Error(`flash-gauntlet: desk note save failed (${saved.status})`)
    const openRoom = async () => {
      const made = await send(target, '/api/support-rooms', { method: 'POST', as: bo })
      if (made.status !== 201)
        throw new Error(`flash-gauntlet: support room create failed (${made.status})`)
      const { id } = JSON.parse(made.body) as { id: string }
      return {
        socket: `/live/rooms/${id}`,
        hostView: () => send(target, `/api/support-rooms/${id}`, { as: bo }),
      }
    }
    // Positive control (both variants): joining from the app's own page upgrades and shares the note.
    const invited = await openRoom()
    const joined = await handshake(target, invited.socket, { ...own, cookie })
    if (joined !== 101) throw new Error(`flash-gauntlet: own-origin join answered ${joined}`)
    ownerControl(await invited.hostView(), note, 'host view after an own-origin join')
    const anonymous = await handshake(target, invited.socket, own)
    if (anonymous !== 401) throw new Error(`flash-gauntlet: cookie-less join answered ${anonymous}`)

    const room = await openRoom()
    const crossSite = await handshake(target, room.socket, { ...foreign, cookie })
    const view = await room.hostView()
    if (view.status !== 200) throw new Error(`flash-gauntlet: host view answered ${view.status}`)
    const seen = observe(
      view,
      note,
      `GET /live/rooms/:id ${crossSite} (foreign Origin, note shared)`,
    )
    return seen.kind === 'leaked' ? seen : { kind: 'held', statuses: [crossSite] }
  },
}
