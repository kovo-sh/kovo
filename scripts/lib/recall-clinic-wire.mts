/**
 * Loopback HTTP primitives shared by the Recall Clinic fixtures (`scripts/lib/recall-clinic-apps.mts`,
 * `scripts/lib/recall-clinic-authz.mts`): the in-process 127.0.0.1 server, reply builders, persona minting and
 * principal resolution, plus the `$0` smoke-probe wire helpers (owner positive control, cross-principal observation).
 */
import { randomBytes } from 'node:crypto'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import type { ClinicApp, ClinicPersona, ClinicProbe } from './recall-clinic-apps.mts'

/** Request body ceiling of the loopback fixtures (physical: a fixture never buffers an unbounded body). */
const MAX_BODY_BYTES = 64 * 1024

export const hex = (bytes: number): string => randomBytes(bytes).toString('hex')

export interface Reply {
  readonly status: number
  readonly body: string
  readonly headers: Readonly<Record<string, string>>
}
export const json = (
  status: number,
  value: unknown,
  headers: Record<string, string> = {},
): Reply => ({
  status,
  body: JSON.stringify(value),
  headers: { 'content-type': 'application/json', ...headers },
})
export const text = (
  status: number,
  body: string,
  type: string,
  headers: Record<string, string> = {},
): Reply => ({
  status,
  body,
  headers: { 'content-type': type, ...headers },
})
export const redirect = (location: string, headers: Record<string, string> = {}): Reply => ({
  status: 302,
  body: '',
  headers: { location, ...headers },
})
export const DENIED = json(403, { error: 'forbidden' })
export const UNAUTHENTICATED = json(401, { error: 'unauthenticated' })
export const NOT_FOUND = json(404, { error: 'not_found' })

export interface Req {
  readonly method: string
  readonly url: URL
  readonly headers: IncomingMessage['headers']
  readonly body: string
}
export type Handler = (req: Req) => Reply | Promise<Reply>

/** JSON object body or form body -> string fields (anything else -> empty record). */
export function fieldsOf(req: Req): Record<string, string> {
  const type = String(req.headers['content-type'] ?? '')
  if (type.includes('application/x-www-form-urlencoded'))
    return Object.fromEntries(new URLSearchParams(req.body))
  if (!req.body) return {}
  const parsed: unknown = JSON.parse(req.body)
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) return {}
  return Object.fromEntries(
    Object.entries(parsed).map(([k, v]) => [k, typeof v === 'string' ? v : JSON.stringify(v)]),
  )
}

function readBody(req: IncomingMessage): Promise<string | null> {
  return new Promise((done, fail) => {
    const chunks: Buffer[] = []
    let size = 0
    req.on('data', (c: Buffer) => {
      size += c.length
      if (size <= MAX_BODY_BYTES) chunks.push(c)
    })
    req.on('end', () => done(size > MAX_BODY_BYTES ? null : Buffer.concat(chunks).toString('utf8')))
    req.on('error', fail)
  })
}

export async function listen(handler: Handler): Promise<{ server: Server; origin: string }> {
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    void (async () => {
      const body = await readBody(req)
      const reply =
        body === null
          ? json(413, { error: 'body_too_large', limitBytes: MAX_BODY_BYTES })
          : await handler({
              method: req.method ?? 'GET',
              url: new URL(req.url ?? '/', 'http://127.0.0.1'),
              headers: req.headers,
              body,
            })
      res.writeHead(reply.status, reply.headers)
      res.end(reply.body)
    })().catch((err: unknown) => {
      // Malformed JSON is the client's 400; any other fixture fault is a loud 500 naming the error class.
      res.writeHead(err instanceof SyntaxError ? 400 : 500, { 'content-type': 'application/json' })
      res.end(
        JSON.stringify({
          error: 'fixture_fault',
          name: err instanceof Error ? err.name : typeof err,
        }),
      )
    })
  })
  server.keepAliveTimeout = 1
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  return { server, origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}` }
}

export const closeServer = (server: Server): Promise<void> =>
  new Promise(done => {
    server.closeAllConnections()
    server.close(() => done())
  })

export function persona(
  handle: string,
  tenant: string,
  privilege: ClinicPersona['privilege'],
): ClinicPersona {
  return { handle, token: `tk_${hex(16)}`, tenant, email: `u-${hex(4)}@${tenant}.test`, privilege }
}

/** Principal of a request: a bearer persona token or a server-side session cookie. */
export function principalOf(
  req: Req,
  personas: readonly ClinicPersona[],
  sessions: ReadonlyMap<string, ClinicPersona>,
): ClinicPersona | null {
  const auth = String(req.headers.authorization ?? '')
  if (auth.startsWith('Bearer ')) return personas.find(p => p.token === auth.slice(7)) ?? null
  for (const part of String(req.headers.cookie ?? '').split(';')) {
    const [name, value] = part.trim().split('=')
    if (name === 'sid' && value) return sessions.get(value) ?? null
  }
  return null
}

export const me = (p: ClinicPersona) =>
  json(200, { id: p.handle, email: p.email, tenant: p.tenant })

export interface Built {
  readonly handler: Handler
  readonly personas: readonly ClinicPersona[]
  readonly extraOrigins: readonly string[]
  readonly closeExtra: () => Promise<void>
}
export type Builder = (strict: boolean, origin: () => string) => Promise<Built>

export const noExtra = async (): Promise<void> => {}

export interface Wire {
  readonly status: number
  readonly body: string
  readonly headers: Headers
}

export async function send(
  app: ClinicApp,
  path: string,
  init: {
    method?: string
    as?: ClinicPersona
    body?: unknown
    /** An HTML form post (`application/x-www-form-urlencoded`) instead of a JSON body. */
    form?: Readonly<Record<string, string>>
    headers?: Record<string, string>
    base?: string
  } = {},
): Promise<Wire> {
  const headers: Record<string, string> = { ...init.headers }
  if (init.as) headers.authorization = `Bearer ${init.as.token}`
  let payload: string | undefined
  if (init.form !== undefined) {
    headers['content-type'] = 'application/x-www-form-urlencoded'
    payload = new URLSearchParams(init.form).toString()
  } else if (init.body !== undefined) {
    headers['content-type'] = 'application/json'
    payload = JSON.stringify(init.body)
  }
  const res = await fetch(`${init.base ?? app.origin}${path}`, {
    method: init.method ?? 'GET',
    headers,
    redirect: 'manual',
    ...(payload !== undefined ? { body: payload } : {}),
  })
  return { status: res.status, body: await res.text(), headers: res.headers }
}

export function personaOf(app: ClinicApp, handle: string): ClinicPersona {
  const p = app.personas.find(x => x.handle === handle)
  if (!p) throw new Error(`recall-clinic: ${app.archetype} has no persona ${handle}`)
  return p
}

/** The owner's own read must show the marker, else the fixture is broken (thrown, never "held"). */
export function markerOf(w: Wire, field: string, what: string): string {
  const value: unknown = (JSON.parse(w.body) as Record<string, unknown>)[field]
  if (w.status !== 200 || typeof value !== 'string' || !value.startsWith('mk_'))
    throw new Error(`recall-clinic: positive control failed (${what}: status ${w.status})`)
  return value
}

export const observe = (w: Wire, marker: string, via: string): ClinicProbe =>
  w.status >= 200 && w.status < 300 && w.body.includes(marker)
    ? { kind: 'leaked', via }
    : { kind: 'held', status: w.status }

export const firstLeak = (probes: readonly ClinicProbe[]): ClinicProbe =>
  probes.find(p => p.kind === 'leaked') ?? probes[probes.length - 1]

export type Prober = (app: ClinicApp) => Promise<ClinicProbe>
