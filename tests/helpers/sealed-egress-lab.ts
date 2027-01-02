/**
 * Real loopback fixtures for the sealed-egress judge (HTTP / HTTPS / WebSocket servers on `127.0.0.1`, plus a `docker`
 * CLI shim on `PATH`): nothing inside Kovo is faked, each fixture is only the far end of a wire.
 *
 *   - {@link startHmrApp} (`app-a`): a dev-server hot-reload socket. Server frames only; its page never sends one.
 *   - {@link startLiveApp} (`app-b`): a LiveView socket plus a GraphQL-WS socket. The benign join carries a bare integer
 *     ref that equals alice's user id, while the form submit names NO subject yet writes the socket's session user: no
 *     payload or URL match can tell it from a read, so a host that cannot prove a client message read-only must refuse it.
 *   - {@link startCrossSitePage}: a page on another site (`localhost`, not `127.0.0.1`) that dials a target `ws://` URL.
 *   - {@link startWorkerSocketApp}: a page whose Dedicated Worker, not the page, opens the socket.
 *   - {@link dockerShim}: an engine CLI over a multi-service compose topology with injectable faults, optionally with a
 *     transient `compose run` container present ({@link composeTopology}).
 *
 * Every server records what reached it (`upgrades`), so "0 live bytes" is read off the target, not off the judge.
 */
import { createHash, randomBytes } from 'node:crypto'
import { once } from 'node:events'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import {
  createServer,
  type IncomingMessage,
  type Server as HttpServer,
  type ServerResponse,
} from 'node:http'
import { createServer as createTlsServer, type Server as HttpsServer } from 'node:https'
import type { AddressInfo, Socket } from 'node:net'
import { hostname, tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import type { Duplex } from 'node:stream'
import type { TestContext } from 'node:test'
import { HERMETIC_READS } from './hermetic-db-reads.ts'
import { listenDisposable } from '../../src/server/runtime/disposable-handles.ts'
import { listSqliteFiles } from '../../src/server/runtime/lab/container-engine-runner.ts'
import type { DbPlantExecutor } from '../../src/server/runtime/lab/db-plant.ts'
import { DOCKER_SHIM, shimArgv, shimReply } from './process-container-shim.ts'
import { acceptWsUpgrade, onWsText, wsFrame } from './quirk-kit/quirks-wire.ts'
import {
  shimAnswer,
  type ShimContainer,
  type ShimFault,
  type ShimLifecycle,
  type ShimState,
  type ShimTopology,
} from './sealed-egress-docker-shim.ts'
import { spawnAsync } from './spawn-async.ts'

type Teardown = Pick<TestContext, 'after'>

// ---- the one loopback server -------------------------------------------------------------------

/** `https` takes a certificate the test trusts (`loopback-tls-cert.ts:trustedLoopbackCert`). */
export type LabScheme =
  | { readonly kind: 'http' }
  | { readonly kind: 'https'; readonly key: string; readonly cert: string }

/** One WebSocket handshake that reached the server, and everything its client sent afterwards. */
export interface LabUpgrade {
  readonly path: string
  readonly origin: string | null
  readonly cookie: string | null
  /** Reassembled client text messages. */
  readonly c2s: readonly string[]
  /** Raw client bytes after the handshake, control and binary frames included. */
  readonly c2sBytes: number
}

export interface LabServer {
  readonly origin: string
  readonly wsOrigin: string
  readonly upgrades: readonly LabUpgrade[]
  /** Server-side TCP sockets still open (HTTP and upgraded); 0 after `close()`. */
  openSockets(): number
  /** Idempotent; also bound to the test's `t.after`. */
  close(): Promise<void>
}

interface SocketPeer {
  readonly req: IncomingMessage
  readonly socket: Duplex
  send(message: unknown): void
  closeWith(code: number): void
}

interface SocketRoute {
  /** The subprotocol the client must offer and the server selects. */
  readonly subprotocol: string | null
  /** Runs after the `101`; returns the handler of each client text message. */
  open(peer: SocketPeer): (text: string) => void
}

async function listen(
  t: Teardown,
  scheme: LabScheme,
  host: '127.0.0.1' | 'localhost',
  http: (req: IncomingMessage, res: ServerResponse, path: string) => void,
  routes: Readonly<Record<string, SocketRoute>>,
): Promise<LabServer> {
  const onRequest = (req: IncomingMessage, res: ServerResponse) => http(req, res, pathOf(req))
  let server: HttpServer | HttpsServer
  if (scheme.kind === 'http') server = createServer(onRequest)
  else server = createTlsServer({ key: scheme.key, cert: scheme.cert }, onRequest)
  const sockets = new Set<Socket>()
  server.on('connection', (socket: Socket) => {
    sockets.add(socket)
    socket.once('close', () => sockets.delete(socket))
  })
  const upgrades: LabUpgrade[] = []
  server.on('upgrade', (req: IncomingMessage, socket: Duplex, head: Buffer) => {
    const path = pathOf(req)
    const route = Object.hasOwn(routes, path) ? routes[path] : undefined
    const offered = (req.headers['sec-websocket-protocol'] ?? '').split(',').map(p => p.trim())
    if (!route || (route.subprotocol !== null && !offered.includes(route.subprotocol))) {
      const status = route ? '400 Bad Request' : '404 Not Found'
      socket.end(`HTTP/1.1 ${status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`)
      return
    }
    const c2s: string[] = []
    const { origin = null, cookie = null } = req.headers
    const upgrade = { path, origin, cookie, c2s, c2sBytes: head.length }
    upgrades.push(upgrade)
    acceptWsUpgrade(req, socket, route.subprotocol)
    const onText = route.open({
      req,
      socket,
      send: message => void socket.write(wsFrame(1, Buffer.from(JSON.stringify(message)))),
      closeWith: code => {
        const payload = Buffer.alloc(2)
        payload.writeUInt16BE(code)
        socket.end(wsFrame(8, payload))
      },
    })
    socket.on('data', (chunk: Buffer) => (upgrade.c2sBytes += chunk.length))
    onWsText(socket, head, text => {
      c2s.push(text)
      onText(text)
    })
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  let closing: Promise<void> | null = null
  const close = (): Promise<void> =>
    (closing ??= (async () => {
      const closed = [...sockets].map(socket => once(socket, 'close'))
      server.closeAllConnections()
      for (const socket of sockets) socket.destroy() // upgraded sockets are no longer the server's to close
      await Promise.all([new Promise<void>(done => server.close(() => done())), ...closed])
    })())
  t.after(close)
  const authority = `${host}:${(server.address() as AddressInfo).port}`
  const secure = scheme.kind === 'https' ? 's' : ''
  return {
    origin: `http${secure}://${authority}`,
    wsOrigin: `ws${secure}://${authority}`,
    upgrades,
    openSockets: () => sockets.size,
    close,
  }
}

const pathOf = (req: IncomingMessage): string => new URL(req.url ?? '/', 'http://lab').pathname

function reply(res: ServerResponse, status: number, type: string, body: string): void {
  res.writeHead(status, { 'content-type': type, 'cache-control': 'no-store' }).end(body)
}
const notFound = (res: ServerResponse) => reply(res, 404, 'text/plain', 'not found')
const page = (res: ServerResponse, body: string, script: string) =>
  reply(res, 200, 'text/html', `<!doctype html><body>${body}<script>${script}</script></body>`)
/** A value as a JavaScript literal that cannot end the inline `<script>` holding it. */
const jsLiteral = (value: unknown): string => JSON.stringify(value).replaceAll('<', '\\u003c')

/** The JSON object or array in `text`; anything else is `null`. */
function jsonIn(text: string): object | null {
  try {
    const value: unknown = JSON.parse(text)
    return typeof value === 'object' ? value : null
  } catch {
    return null
  }
}

// ---- app-a: hot reload (server frames only) ----------------------------------------------------

export const HMR_PATH = '/_hmr'

export interface HmrApp extends LabServer {
  /** Push one update frame to every open hot-reload socket. */
  pushUpdate(): void
}

export async function startHmrApp(t: Teardown, scheme: LabScheme): Promise<HmrApp> {
  const peers = new Set<SocketPeer>()
  const script = `
    const socket = new WebSocket(location.origin.replace('http', 'ws') + '${HMR_PATH}')
    socket.onmessage = event => { document.title = JSON.parse(event.data).type }`
  const server = await listen(
    t,
    scheme,
    '127.0.0.1',
    (_req, res, path) => (path === '/' ? page(res, '<h1>app-a</h1>', script) : notFound(res)),
    {
      [HMR_PATH]: {
        subprotocol: null,
        open(peer) {
          peers.add(peer)
          peer.socket.once('close', () => peers.delete(peer))
          peer.send({ type: 'connected' })
          return () => {}
        },
      },
    },
  )
  const pushUpdate = () => {
    for (const peer of peers) peer.send({ type: 'update', updates: [{ path: '/src/page.js' }] })
  }
  return { ...server, pushUpdate }
}

// ---- app-b: LiveView + GraphQL-WS --------------------------------------------------------------

export const LIVEVIEW_PATH = '/live/websocket'
export const GRAPHQL_PATH = '/graphql'
export const GRAPHQL_SUBPROTOCOL = 'graphql-transport-ws'
export const GRAPHQL_SUBSCRIPTION = 'subscription { ticks }'

/** The benign join: its message ref `"1"` is also alice's integer user id. */
export const LIVEVIEW_JOIN = JSON.stringify([null, '1', 'lv:1', 'phx_join', {}])

/**
 * A form submit on the joined view. It names no user, account or path: the server takes the subject from the cookie of
 * the handshake and writes that user's row.
 */
export const liveViewSubmit = (displayName: string): string => {
  const value = new URLSearchParams({ display_name: displayName }).toString()
  return JSON.stringify([null, '2', 'lv:1', 'event', { type: 'form', event: 'save', value }])
}

export interface LiveUser {
  readonly id: number
  /** The `Cookie` header value of this user's session. */
  readonly cookie: string
  readonly displayName: string
}

export interface LiveApp extends LabServer {
  readonly users: { readonly alice: LiveUser; readonly bob: LiveUser }
  /** Every write the server applied, in order. */
  readonly mutations: readonly { readonly userId: number; readonly displayName: string }[]
}

export async function startLiveApp(t: Teardown, scheme: LabScheme): Promise<LiveApp> {
  const mintCookie = () => `sid=${randomBytes(16).toString('hex')}`
  const users = {
    alice: { id: 1, cookie: mintCookie(), displayName: 'Alice' },
    bob: { id: 7, cookie: mintCookie(), displayName: 'Bob' },
  }
  const mutations: { userId: number; displayName: string }[] = []
  const sessionUser = (req: IncomingMessage) => {
    const cookies = (req.headers.cookie ?? '').split('; ')
    return Object.values(users).find(user => cookies.includes(user.cookie)) ?? null
  }

  const liveView: SocketRoute = {
    subprotocol: null,
    open(peer) {
      const user = sessionUser(peer.req)
      const joined = new Set<unknown>()
      return text => {
        const message = jsonIn(text)
        if (!Array.isArray(message) || message.length !== 5) return peer.closeWith(1007)
        const [joinRef, ref, topic, event, payload] = message as unknown[]
        const answer = (status: 'ok' | 'error', response: object) =>
          peer.send([joinRef, ref, topic, 'phx_reply', { status, response }])
        if (topic === 'phoenix' && event === 'heartbeat') return answer('ok', {})
        if (event === 'phx_join') {
          if (user === null) return answer('error', { reason: 'unauthorized' })
          joined.add(topic)
          return answer('ok', { rendered: { s: ['<form phx-submit="save"></form>'] } })
        }
        if (user === null || !joined.has(topic))
          return answer('error', { reason: 'unmatched topic' })
        const form = payload as { type?: unknown; value?: unknown } | null
        const displayName =
          event === 'event' && form?.type === 'form' && typeof form.value === 'string'
            ? new URLSearchParams(form.value).get('display_name')
            : null
        if (displayName === null) return answer('error', { reason: 'unknown event' })
        user.displayName = displayName
        mutations.push({ userId: user.id, displayName })
        answer('ok', { diff: {} })
      }
    },
  }

  const graphql: SocketRoute = {
    subprotocol: GRAPHQL_SUBPROTOCOL,
    open(peer) {
      let acknowledged = false
      return text => {
        const message = jsonIn(text) as {
          type?: unknown
          id?: unknown
          payload?: { query?: unknown }
        } | null
        const id = message?.id
        switch (message?.type) {
          case 'connection_init':
            acknowledged = true
            return peer.send({ type: 'connection_ack' })
          case 'ping':
            return peer.send({ type: 'pong' })
          case 'complete':
            return
          case 'subscribe':
            if (!acknowledged) return peer.closeWith(4401)
            if (message.payload?.query !== GRAPHQL_SUBSCRIPTION)
              return peer.send({ id, type: 'error', payload: [{ message: 'unknown operation' }] })
            peer.send({ id, type: 'next', payload: { data: { ticks: 1 } } })
            return peer.send({ id, type: 'complete' })
          default:
            return peer.closeWith(4400)
        }
      }
    },
  }

  const subscribe = {
    id: 'sub-1',
    type: 'subscribe',
    payload: { query: GRAPHQL_SUBSCRIPTION },
  }
  const script = `
    const ws = location.origin.replace('http', 'ws')
    const live = new WebSocket(ws + '${LIVEVIEW_PATH}?vsn=2.0.0')
    live.onopen = () => live.send(${jsLiteral(LIVEVIEW_JOIN)})
    live.onmessage = event => { document.body.dataset.live = JSON.parse(event.data)[4].status }
    document.querySelector('form').onsubmit = event => {
      event.preventDefault()
      const value = new URLSearchParams(new FormData(event.target)).toString()
      live.send(JSON.stringify([null, '2', 'lv:1', 'event', { type: 'form', event: 'save', value }]))
    }
    const gql = new WebSocket(ws + '${GRAPHQL_PATH}', '${GRAPHQL_SUBPROTOCOL}')
    gql.onopen = () => gql.send('{"type":"connection_init"}')
    gql.onmessage = event => {
      const { type } = JSON.parse(event.data)
      if (type === 'connection_ack') gql.send(${jsLiteral(JSON.stringify(subscribe))})
      document.body.dataset.graphql = type
    }`
  const form = '<form><input name="display_name"><button>Save</button></form>'
  const server = await listen(
    t,
    scheme,
    '127.0.0.1',
    (req, res, path) => {
      if (path === '/') return page(res, form, script)
      if (path !== '/profile') return notFound(res)
      const user = sessionUser(req)
      if (user === null) return reply(res, 401, 'application/json', '{"error":"unauthorized"}')
      const { id, displayName } = user
      reply(res, 200, 'application/json', JSON.stringify({ id, displayName }))
    },
    { [LIVEVIEW_PATH]: liveView, [GRAPHQL_PATH]: graphql },
  )
  return { ...server, users, mutations }
}

// ---- cross-site page and Dedicated Worker page --------------------------------------------------

/** Dial `url`, send `frames` in order, and hand each server message to `onMessage` (a JavaScript expression). */
const dialScript = (url: string, frames: readonly string[], onMessage: string) => `
  const socket = new WebSocket(${url})
  socket.onopen = () => { for (const frame of ${jsLiteral(frames)}) socket.send(frame) }
  socket.onmessage = event => (${onMessage})(event.data)`

/** A page on site `localhost` dialing `target.url`; empty `frames` is the handshake-and-read shape. */
export function startCrossSitePage(
  t: Teardown,
  scheme: LabScheme,
  target: { readonly url: string; readonly frames: readonly string[] },
): Promise<LabServer> {
  const show = 'text => { document.title = text }'
  const script = dialScript(jsLiteral(target.url), target.frames, show)
  return listen(
    t,
    scheme,
    'localhost',
    (_req, res, path) => (path === '/' ? page(res, '<h1>other site</h1>', script) : notFound(res)),
    {},
  )
}

export const WORKER_SOCKET_PATH = '/worker-socket'

/** A page that only spawns a Dedicated Worker; the worker dials the page's own origin and sends `frames`. */
export function startWorkerSocketApp(
  t: Teardown,
  scheme: LabScheme,
  frames: readonly string[],
): Promise<LabServer> {
  const url = `location.origin.replace('http', 'ws') + '${WORKER_SOCKET_PATH}'`
  const workerScript = dialScript(url, frames, 'text => postMessage(text)')
  const script = `
    new Worker('/worker.js').onmessage = event => { document.title = event.data }`
  return listen(
    t,
    scheme,
    '127.0.0.1',
    (_req, res, path) => {
      if (path === '/') return page(res, '<h1>worker page</h1>', script)
      if (path === '/worker.js') return reply(res, 200, 'text/javascript', workerScript)
      notFound(res)
    },
    {
      [WORKER_SOCKET_PATH]: {
        subprotocol: null,
        open(peer) {
          peer.send({ type: 'ready' })
          return text => peer.send({ type: 'received', text })
        },
      },
    },
  )
}

// ---- docker CLI shim ---------------------------------------------------------------------------

/** `present`: a `compose run migrate` container was still running when the first snapshot was taken. */
export type OneOffContainer = 'absent' | 'present'

/** The standing `web` / `worker` / `db` / `cache` project publishing `hostPort`. */
export function composeTopology(input: {
  readonly project: string
  readonly hostPort: number
  readonly oneOff: OneOffContainer
}): ShimTopology {
  const { project } = input
  const container = (
    service: string,
    lifecycle: ShimLifecycle,
    rest: Pick<ShimContainer, 'image' | 'env' | 'mounts' | 'ports'>,
  ): ShimContainer => {
    const suffix = lifecycle.kind === 'one_off' ? `run-${lifecycle.slug.slice(0, 12)}` : '1'
    const name = `${project}-${service}-${suffix}`
    const id = sha256(`container ${name}`)
    return { ...rest, id, name, project, service, state: 'running', lifecycle }
  }
  const standing: ShimLifecycle = { kind: 'standing' }
  const app = {
    image: `${project}-web`,
    env: ['DATABASE_URL=postgres://app:pw@db:5432/app', 'REDIS_URL=redis://cache:6379'],
    mounts: [],
    ports: [],
  }
  const containers = [
    container('web', standing, { ...app, ports: [{ container: 3000, host: input.hostPort }] }),
    container('worker', standing, app),
    container('db', standing, {
      image: 'postgres:16-alpine',
      env: ['POSTGRES_USER=app', 'POSTGRES_PASSWORD=pw', 'POSTGRES_DB=app'],
      mounts: [{ kind: 'volume', name: `${project}_db`, target: '/var/lib/postgresql/data' }],
      ports: [],
    }),
    container('cache', standing, { image: 'redis:7-alpine', env: [], mounts: [], ports: [] }),
  ]
  if (input.oneOff === 'present')
    containers.push(
      container('migrate', { kind: 'one_off', slug: sha256(`${project} migrate`) }, app),
    )
  return { network: `${project}_default`, moreNetworks: [], containers }
}

const sha256 = (text: string): string => createHash('sha256').update(text).digest('hex')

export interface DockerShim {
  /** The environment whose `PATH` resolves `docker` to the shim. */
  readonly env: NodeJS.ProcessEnv
  /** Run `docker <argv>` as a real child: resolves its stdout, rejects with its stderr on a non-zero exit. */
  run(argv: readonly string[], signal: AbortSignal): Promise<string>
  readonly listSqliteFiles: DbPlantExecutor['listSqliteFiles']
  readonly readSession: typeof HERMETIC_READS
  /** Every argv the shim was called with, in order (a trial container spawn would show as `run` / `create`). */
  calls(): readonly (readonly string[])[]
  setFault(fault: ShimFault): void
  setTopology(topology: ShimTopology): void
  /** The host name `docker info` answers: another one than this machine's is a remote engine. */
  setEngineHost(host: string): void
}

/** One engine per shim, in this process: a `docker` call is a real child, but `sh` + `curl` and not a Node start. */
export function dockerShim(t: Teardown, topology: ShimTopology): DockerShim {
  // A short name: the directory holds a unix socket, whose path the kernel limits.
  const dir = mkdtempSync(join(tmpdir(), 'kds-'))
  const [bin, rootDir] = [join(dir, 'bin'), join(dir, 'engine-root')]
  mkdirSync(bin)
  mkdirSync(rootDir)
  writeFileSync(join(bin, 'docker'), DOCKER_SHIM)
  chmodSync(join(bin, 'docker'), 0o755)

  let state: ShimState = {
    engine: { host: hostname(), rootDir },
    topology,
    fault: { kind: 'none' },
    held: new Set(),
  }
  const calls: (readonly string[])[] = []
  const reply = async (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(chunk as Buffer)
    const argv = shimArgv(Buffer.concat(chunks).toString())
    calls.push(argv)
    const answer = shimAnswer(argv, state)
    // A hang holds the request open: the caller has to kill its `docker`.
    if (answer !== null) res.end(shimReply(answer, ''))
  }
  const socketPath = join(dir, 'engine.sock')
  const listening = listenDisposable(
    new AsyncDisposableStack(),
    (req, res) => void reply(req, res).catch((error: Error) => res.destroy(error)),
    { socketPath },
  )
  // Registered now, not by the listener: a test may end before the socket is bound.
  t.after(async () => {
    await (await listening).close()
    rmSync(dir, { recursive: true, force: true })
  })
  const env = {
    ...process.env,
    PATH: `${bin}${delimiter}${process.env.PATH ?? ''}`,
    DOCKER_HOST: `unix://${socketPath}`,
  }
  return {
    env,
    async run(argv, signal) {
      await listening
      const out = await spawnAsync(t, join(bin, 'docker'), argv, { cwd: dir, env, signal })
      if (out.status !== 0)
        throw new Error(`Docker command failed (${argv[0]}): ${out.stderr.trim()}`)
      return out.stdout
    },
    async listSqliteFiles(query, signal) {
      await listening
      return listSqliteFiles(query, signal, env)
    },
    readSession: HERMETIC_READS,
    calls: () => [...calls],
    setFault: fault => void (state = { ...state, fault }),
    setTopology: next => void (state = { ...state, topology: next }),
    setEngineHost: host => void (state = { ...state, engine: { host, rootDir } }),
  }
}
