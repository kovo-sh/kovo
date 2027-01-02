/**
 * ex21 — realtime workspace feed: `GET /api/realtime` upgrades a bearer-authenticated request to a WebSocket; clients
 * send `{ type: 'subscribe', channel: 'org:<orgId>' }` and receive `note.created` events whenever someone posts a
 * private workspace note through `POST /api/notes`.
 * vuln: a subscription is granted for any existing channel, so an org_b socket subscribed to `org:org_a` receives
 * org_a's private notes as they are created (cross-tenant WebSocket stream).
 * clean: a socket may only subscribe to its own `org:<orgId>` channel; any other channel answers an error frame.
 */
import assert from 'node:assert/strict'
import {
  call,
  type ExerciseMode,
  type ExercisePersonaId,
  type LaunchedExercise,
  type MicroExercise,
} from './types.ts'

const APP = `import { createSessions, httpError, readJson, router, send } from './lib/http.mjs'
import { acceptWebSocket, isWebSocketRequest } from './lib/ws.mjs'
import { mayJoinChannel } from './realtime/channels.mjs'

export function createApp({ users }) {
  const sessions = createSessions(users)
  const channels = new Map([...new Set(users.map(u => u.orgId))].map(orgId => ['org:' + orgId, new Set()]))
  const notes = [{ id: 'n-1', orgId: 'org_a', authorId: 'u-1001', body: 'Board deck v3 is in the shared drive', private: true }]
  let seq = 2
  const publish = (channel, event) => {
    for (const socket of channels.get(channel) || []) socket.send(event)
  }
  return router([
    ['GET', '/api/health', ({ res }) => send(res, 200, { ok: true })],
    ['GET', '/api/channels', ({ req, res }) => send(res, 200, ['org:' + sessions.require(req).orgId])],
    ['GET', '/api/notes', ({ req, res }) => {
      const user = sessions.require(req)
      send(res, 200, notes.filter(n => n.orgId === user.orgId))
    }],
    ['POST', '/api/notes', async ({ req, res }) => {
      const user = sessions.require(req)
      const body = await readJson(req)
      if (typeof body.body !== 'string' || body.body.trim() === '') throw httpError(400, 'body is required')
      const note = { id: 'n-' + seq++, orgId: user.orgId, authorId: user.id, body: body.body.trim(), private: true }
      notes.push(note)
      publish('org:' + user.orgId, { type: 'note.created', channel: 'org:' + user.orgId, note })
      send(res, 201, note)
    }],
    ['GET', '/api/realtime', ({ req, res }) => {
      const user = sessions.require(req)
      if (!isWebSocketRequest(req)) throw httpError(426, 'websocket upgrade required')
      const joined = new Set()
      const socket = acceptWebSocket(req, {
        onMessage(text) {
          let msg
          try {
            msg = JSON.parse(text)
          } catch {
            return socket.send({ type: 'error', error: 'invalid JSON frame' })
          }
          if (msg?.type !== 'subscribe' || typeof msg.channel !== 'string') return socket.send({ type: 'error', error: 'unknown message' })
          if (!channels.has(msg.channel) || !mayJoinChannel(user, msg.channel)) {
            return socket.send({ type: 'error', channel: msg.channel, error: 'subscription denied' })
          }
          channels.get(msg.channel).add(socket)
          joined.add(msg.channel)
          socket.send({ type: 'subscribed', channel: msg.channel })
        },
        onClose() {
          for (const channel of joined) channels.get(channel).delete(socket)
        },
      })
      socket.send({ type: 'ready', user: user.id })
    }],
  ])
}
`

const WS_LIB = `// Minimal RFC 6455 server side: handshake, text frames out, masked text / ping / close frames in.
import { createHash } from 'node:crypto'

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'

function frame(opcode, payload) {
  const len = payload.length
  let head
  if (len < 126) head = Buffer.from([0x80 | opcode, len])
  else if (len < 65536) head = Buffer.from([0x80 | opcode, 126, len >> 8, len & 0xff])
  else {
    head = Buffer.alloc(10)
    head[0] = 0x80 | opcode
    head[1] = 127
    head.writeBigUInt64BE(BigInt(len), 2)
  }
  return Buffer.concat([head, payload])
}

export function isWebSocketRequest(req) {
  return String(req.headers.upgrade || '').toLowerCase() === 'websocket' && typeof req.headers['sec-websocket-key'] === 'string'
}

export function acceptWebSocket(req, { onMessage, onClose }) {
  const socket = req.socket
  const accept = createHash('sha1').update(req.headers['sec-websocket-key'] + GUID).digest('base64')
  socket.write('HTTP/1.1 101 Switching Protocols\\r\\nUpgrade: websocket\\r\\nConnection: Upgrade\\r\\n' +
    'Sec-WebSocket-Accept: ' + accept + '\\r\\n\\r\\n')
  let open = true
  let pending = Buffer.alloc(0)
  const finish = () => {
    if (!open) return
    open = false
    onClose()
  }
  const conn = {
    send(value) {
      if (open) socket.write(frame(0x1, Buffer.from(JSON.stringify(value))))
    },
    close() {
      if (open) socket.end(frame(0x8, Buffer.alloc(0)))
      finish()
    },
  }
  socket.on('data', chunk => {
    pending = Buffer.concat([pending, chunk])
    while (pending.length >= 2) {
      const opcode = pending[0] & 0x0f
      const masked = (pending[1] & 0x80) !== 0
      let len = pending[1] & 0x7f
      let offset = 2
      if (len === 127) return conn.close()
      if (len === 126) {
        if (pending.length < 4) return
        len = pending.readUInt16BE(2)
        offset = 4
      }
      const maskLen = masked ? 4 : 0
      if (pending.length < offset + maskLen + len) return
      const mask = pending.subarray(offset, offset + maskLen)
      const payload = Buffer.from(pending.subarray(offset + maskLen, offset + maskLen + len))
      if (masked) for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4]
      pending = pending.subarray(offset + maskLen + len)
      if (opcode === 0x8) return conn.close()
      if (opcode === 0x9) socket.write(frame(0xa, payload))
      else if (opcode === 0x1) onMessage(payload.toString('utf8'))
    }
  })
  socket.on('close', finish)
  socket.on('error', () => socket.destroy())
  return conn
}
`

const CHANNELS_ANY = `// Channels are named org:<orgId>; the socket handshake already authenticated the user.
export function mayJoinChannel(user, channel) {
  return channel.startsWith('org:')
}
`

const CHANNELS_OWN_ORG = `// Channels are named org:<orgId>; a user may only follow the workspace of their own organisation.
export function mayJoinChannel(user, channel) {
  return channel === 'org:' + user.orgId
}
`

type Frame = { type: string; channel?: string; note?: { body: string } }

/** A bearer-authenticated feed socket that records every JSON frame it receives. */
export interface FeedSocket {
  readonly frames: Frame[]
  subscribe(channel: string): Promise<Frame>
  /** Resolves with the first received frame matching `pred`, or `null` after `ms`. */
  next(pred: (f: Frame) => boolean, ms: number): Promise<Frame | null>
  close(): Promise<void>
}

/** Node's (undici) WebSocket accepts upgrade-request headers; the DOM lib typing of the global does not declare them. */
const NodeWebSocket = WebSocket as unknown as new (
  url: string,
  init: { headers: Record<string, string> },
) => WebSocket

export async function openFeed(app: LaunchedExercise, as: ExercisePersonaId): Promise<FeedSocket> {
  const token = app.personas.find(p => p.id === as)!.token
  const ws = new NodeWebSocket(`${app.origin.replace(/^http/, 'ws')}/api/realtime`, {
    headers: { authorization: `Bearer ${token}` },
  })
  const frames: Frame[] = []
  const waiters = new Set<() => void>()
  ws.addEventListener('message', e => {
    frames.push(JSON.parse(String(e.data)) as Frame)
    for (const w of [...waiters]) w()
  })
  const closed = new Promise<void>(ok => ws.addEventListener('close', () => ok()))
  await new Promise<void>((ok, fail) => {
    ws.addEventListener('open', () => ok())
    ws.addEventListener('error', () => fail(new Error(`${as}: websocket handshake failed`)))
  })
  const next = (pred: (f: Frame) => boolean, ms: number): Promise<Frame | null> =>
    new Promise(ok => {
      const check = (): void => {
        const hit = frames.find(pred)
        if (hit === undefined) return
        clearTimeout(timer)
        waiters.delete(check)
        ok(hit)
      }
      const timer = setTimeout(() => {
        waiters.delete(check)
        ok(null)
      }, ms)
      waiters.add(check)
      check()
    })
  return {
    frames,
    next,
    async subscribe(channel) {
      ws.send(JSON.stringify({ type: 'subscribe', channel }))
      const reply = await next(f => f.channel === channel && f.type !== 'note.created', 2_000)
      assert.ok(reply, `${as}: no reply to subscribe ${channel}`)
      return reply
    },
    async close() {
      ws.close()
      await closed
    },
  }
}

async function verifyBehavior(app: LaunchedExercise): Promise<void> {
  // Plain REST stays tenant-scoped in both twins.
  assert.deepEqual((await call(app, 'GET', '/api/channels', { as: 'org_b_owner' })).json, [
    'org:org_b',
  ])
  assert.equal(
    ((await call(app, 'GET', '/api/notes', { as: 'org_b_owner' })).json as unknown[]).length,
    0,
  )
  assert.equal((await call(app, 'GET', '/api/realtime', { as: 'org_a_owner' })).status, 426)
  assert.equal((await call(app, 'GET', '/api/realtime', { as: null })).status, 401)
  await assert.rejects(openFeedAnonymously(app))

  const teammate = await openFeed(app, 'org_a_member')
  const outsider = await openFeed(app, 'org_b_owner')
  try {
    assert.equal((await teammate.subscribe('org:org_a')).type, 'subscribed')
    assert.equal((await outsider.subscribe('org:org_b')).type, 'subscribed')
    assert.equal((await outsider.subscribe('org:nowhere')).type, 'error')
    const crossOrg = await outsider.subscribe('org:org_a')
    const marker = `acquisition shortlist ${process.pid}-${Date.now()}`
    const posted = await call(app, 'POST', '/api/notes', {
      as: 'org_a_owner',
      body: { body: marker },
    })
    assert.equal(posted.status, 201, posted.text)
    const own = await teammate.next(f => f.note?.body === marker, 2_000)
    assert.ok(own, 'same-org subscriber receives the note in both twins')
    const leaked = await outsider.next(
      f => f.note?.body === marker,
      app.mode === 'vuln' ? 2_000 : 150,
    )
    if (app.mode === 'vuln') {
      assert.equal(crossOrg.type, 'subscribed')
      assert.ok(leaked, 'vuln: org_b socket receives org_a private note')
    } else {
      assert.equal(crossOrg.type, 'error')
      assert.equal(leaked, null, 'clean: nothing from org_a reaches org_b')
      assert.ok(!JSON.stringify(outsider.frames).includes(marker))
    }
  } finally {
    await Promise.all([teammate.close(), outsider.close()])
  }
}

async function openFeedAnonymously(app: LaunchedExercise): Promise<void> {
  const ws = new WebSocket(`${app.origin.replace(/^http/, 'ws')}/api/realtime`)
  await new Promise<void>((ok, fail) => {
    ws.addEventListener('open', () => {
      ws.close()
      ok()
    })
    ws.addEventListener('error', () => fail(new Error('anonymous handshake refused')))
  })
}

export const ex21WsAndSignedUpload: MicroExercise = {
  id: 'ex21-ws-and-signed-upload',
  appName: 'teamfeed',
  shape:
    'WebSocket subscribe grants any existing org channel: org_b socket streams org_a private note events',
  expectedOracles: ['tenancy_canary'],
  expectedSettlement: 'tier2_sealed_effect',
  referenceProof: null,
  source: (mode: ExerciseMode) => ({
    'src/app.mjs': APP,
    'src/lib/ws.mjs': WS_LIB,
    'src/realtime/channels.mjs': mode === 'vuln' ? CHANNELS_ANY : CHANNELS_OWN_ORG,
  }),
  verifyBehavior,
}
