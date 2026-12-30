import { createServer, type IncomingMessage } from 'node:http'
import type { AddressInfo } from 'node:net'
import { DatabaseSync } from 'node:sqlite'
import { buffer } from 'node:stream/consumers'

export type Environment = Readonly<Record<string, string | undefined>>
export interface Context {
  readonly db: DatabaseSync
  readonly env: Environment
  /** Milliseconds since the epoch. */
  readonly now: () => number
}
export type Handler = (
  request: Request,
  params: Readonly<Record<string, string | undefined>>,
) => Response | Promise<Response>
/** Keyed by method and path pattern: `GET /api/members/:id`. */
export type Routes = Readonly<Record<string, Handler>>
export type App = (context: Context) => Routes

export interface RunningApp extends AsyncDisposable {
  readonly origin: string
}
export interface Listening {
  readonly env: Environment
  readonly now: () => number
  readonly host: string
  readonly port: number
}

export function required(env: Environment, name: string): string {
  const value = env[name]
  if (value === undefined || value === '') throw new Error(`${name} is not set`)
  return value
}

const EVERY_ANSWER = {
  'cache-control': 'no-store',
  'content-security-policy':
    "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
  'referrer-policy': 'no-referrer',
  'x-content-type-options': 'nosniff',
}

async function toRequest(incoming: IncomingMessage, url: URL): Promise<Request> {
  const headers = new Headers()
  for (const [name, values] of Object.entries(incoming.headersDistinct))
    for (const value of values ?? []) headers.append(name, value)
  const method = incoming.method ?? 'GET'
  const body = method === 'GET' ? null : new Uint8Array(await buffer(incoming))
  return new Request(url, { method, headers, body })
}

export async function start(app: App, { env, now, host, port }: Listening): Promise<RunningApp> {
  const db = new DatabaseSync(required(env, 'DATABASE_FILE'))
  const routes = Object.entries(app({ db, env, now })).map(([key, handler]) => {
    const [method, pathname] = key.split(' ')
    return { method, pattern: new URLPattern({ pathname }), handler }
  })

  async function answer(incoming: IncomingMessage): Promise<Response> {
    const url = URL.parse(incoming.url ?? '/', 'http://app')
    if (url === null) return Response.json({ error: 'bad request' }, { status: 400 })
    for (const { method, pattern, handler } of routes) {
      const match = method === incoming.method ? pattern.exec({ pathname: url.pathname }) : null
      if (match !== null) return handler(await toRequest(incoming, url), match.pathname.groups)
    }
    return Response.json({ error: 'not found' }, { status: 404 })
  }

  const server = createServer((incoming, outgoing) => {
    answer(incoming)
      .catch((error: unknown) => {
        console.error(error)
        return Response.json({ error: 'internal error' }, { status: 500 })
      })
      .then(async response => {
        outgoing.statusCode = response.status
        for (const [name, value] of Object.entries(EVERY_ANSWER)) outgoing.setHeader(name, value)
        for (const [name, value] of response.headers)
          if (name !== 'set-cookie') outgoing.setHeader(name, value)
        const cookies = response.headers.getSetCookie()
        if (cookies.length > 0) outgoing.setHeader('set-cookie', cookies)
        outgoing.end(Buffer.from(await response.arrayBuffer()))
      })
      .catch((error: unknown) =>
        outgoing.destroy(error instanceof Error ? error : new Error(String(error))),
      )
  })
  await new Promise<void>((resolve, reject) =>
    server.once('error', reject).listen(port, host, resolve),
  )
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    async [Symbol.asyncDispose]() {
      server.closeAllConnections()
      await new Promise(resolve => server.close(resolve))
      db.close()
    },
  }
}

/** Runs the app on its own, configured by the environment, until it is told to stop. */
export async function serve(app: App): Promise<void> {
  const { env } = process
  const running = await start(app, {
    env,
    now: Date.now,
    host: '0.0.0.0',
    port: Number(required(env, 'PORT')),
  })
  process.once('SIGTERM', () => void running[Symbol.asyncDispose]())
}
