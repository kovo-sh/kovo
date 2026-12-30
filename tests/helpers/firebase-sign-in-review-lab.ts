/**
 * For a review of Kovo's Firebase sign-in: a lab whose sign-in service is a program of the test, which answers late, twice,
 * never, with an error, without JSON or under other names, and a gate that can hold a connection back. Hosts and labels
 * are the ones `kovo lab boot` registers. What arrived is kept as the bytes the receiver got; no test asks a page what it sent.
 */
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer as createHttpServer, type IncomingHttpHeaders } from 'node:http'
import { createServer } from 'node:https'
import net from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import type { TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import type { LabVendorRoutes } from '../../src/domain.ts'
import {
  LabVendorSession,
  matchLabVendorHost,
} from '../../src/server/boundary/egress/lab-vendor-route.ts'
import type { FirebaseBrowser } from '../../src/server/boundary/egress/lab-firebase-service.ts'
import { asRawCallerHeaders } from '../../src/server/core/http/header-planes.ts'
import { ADA, SHOP, WEB_KEY, type FirebaseLab } from './firebase-sign-in-lab.ts'

const cli = (file: string) =>
  import(pathToFileURL(resolve(import.meta.dirname, '../../packages/cli/src', file)).href)
const labCa: any = await cli('lab-ca.mjs')
const { withFirebaseRoutes }: any = await cli('lab-firebase.mjs')

/**
 * Shaped like the service's own: letters, digits, `.`, `-` and `_`. It says that Firebase issued it to Ada for the project
 * `app-a`, and its signature part is well-formed base64url that signs nothing.
 */
export const ID_TOKEN =
  'eyJhbGciOiJSUzI1NiJ9.' +
  'eyJpc3MiOiJodHRwczovL3NlY3VyZXRva2VuLmdvb2dsZS5jb20vYXBwLWEiLCJhdWQiOiJhcHAtYSIsInN1YiI6ImFkYSJ9.' +
  'review-id-token_0123456789ab'
export const RENEWAL = 'AMf-review-renewal-token_0123456789abcdefghij'
export const SIGNED_IN = JSON.stringify({
  idToken: ID_TOKEN,
  refreshToken: RENEWAL,
  localId: 'ada',
})
export const API = 'https://identitytoolkit.googleapis.com/v1/'
export const OLD_API = 'https://www.googleapis.com/identitytoolkit/v3/relyingparty/'
export const SIGN_IN_URL = `${API}accounts:signInWithPassword?key=${WEB_KEY}`
export const LOOKUP_URL = `${API}accounts:lookup?key=${WEB_KEY}`

export interface Came {
  readonly method: string
  readonly host: string
  readonly path: string
  readonly headers: IncomingHttpHeaders
  readonly body: string
}
export interface ServiceAnswer {
  readonly status?: number
  readonly headers?: Record<string, string>
  readonly body?: string
  readonly afterMs?: number
  /** A second answer to the same request, on the same connection. */
  readonly then?: { readonly status: number; readonly body: string }
}
/** `never`: the connection stays open without an answer. */
export type Service = (came: Came) => ServiceAnswer | 'never'

/** The answers of a service that does everything right. */
export const wellBehaved = ({ path }: Came): ServiceAnswer =>
  path.includes('signInWithPassword') || path.includes('verifyPassword')
    ? { body: SIGNED_IN }
    : { body: JSON.stringify({ users: [{ localId: 'ada' }] }) }

/** A gate to `port` for every routed host. `holds`: waits before it opens a tunnel. */
async function openGate(t: TestContext, port: number, holds: () => Promise<void>) {
  const sockets = new Set<net.Socket>()
  const gate = createHttpServer((_req, res) => res.writeHead(400).end())
  gate.on('connect', (_req, socket: net.Socket) => {
    sockets.add(socket)
    socket.on('error', () => socket.destroy())
    void holds().then(() => {
      if (socket.destroyed) return
      const upstream = net.connect(port, '127.0.0.1', () => {
        socket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
        upstream.pipe(socket).pipe(upstream)
      })
      sockets.add(upstream)
      upstream.on('error', () => upstream.destroy())
      socket.on('close', () => upstream.destroy())
    })
  })
  await new Promise<void>(done => gate.listen(0, '127.0.0.1', done))
  t.after(() => {
    for (const socket of sockets) socket.destroy()
    gate.closeAllConnections()
    gate.close()
  })
  return { host: '127.0.0.1', port: (gate.address() as net.AddressInfo).port }
}

/** A lab whose sign-in service, and every stand-in beside it, is `service`. */
export async function startReviewLab(
  t: TestContext,
  service: Service = wellBehaved,
  { holds = async () => undefined }: { readonly holds?: () => Promise<void> } = {},
) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-firebase-review-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const firestore = { kind: 'off' }
  const block = { kind: 'on', authDomain: 'app-a.firebaseapp.com', firestore }
  const own = withFirebaseRoutes(block, []) as {
    host: string
    vendor: string
    label: string
  }[]
  const hosts = [
    ...own.map(({ host, vendor, label }) => ({ host, vendor, label })),
    { host: SHOP, vendor: 'stand-in', label: 'Stand-in' },
  ]
  const names = hosts.map(({ host }) => host)
  const ca = labCa.createLabCa('app-a', Date.now())
  const leaf = labCa.issueLeaf(ca, names, Date.now())
  const came: Came[] = []
  const front = createServer({ cert: leaf.cert, key: leaf.key }, async (req, res) => {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(chunk as Buffer)
    const { headers } = req
    const one: Came = {
      ...{ method: String(req.method), host: String(headers.host), path: String(req.url), headers },
      body: Buffer.concat(chunks).toString('utf8'),
    }
    came.push(one)
    const answer = service(one)
    if (answer === 'never') return
    if (answer.afterMs !== undefined) await new Promise(done => setTimeout(done, answer.afterMs))
    const type = { 'content-type': 'application/json', 'access-control-allow-origin': '*' }
    const { status = 200, body = '{}', then } = answer
    if (then === undefined)
      return void res.writeHead(status, { ...type, ...answer.headers }).end(body)
    const raw = (code: number, text: string) =>
      `HTTP/1.1 ${code} Any\r\ncontent-type: application/json\r\ncontent-length: ${text.length}\r\n\r\n${text}`
    req.socket.write(raw(status, body) + raw(then.status, then.body))
  })
  // A socket is a request too, and gets no answer.
  front.on('upgrade', ({ method, headers, url }, socket) => {
    const { host } = headers
    came.push({
      ...{ method: String(method), host: String(host), path: String(url) },
      headers,
      body: '',
    })
    socket.destroy()
  })
  await new Promise<void>(done => front.listen(0, '127.0.0.1', done))
  t.after(() => (front.closeAllConnections(), front.close()))
  const { port } = front.address() as net.AddressInfo
  const proxy = await openGate(t, port, holds)
  const routes: LabVendorRoutes = { kind: 'gate', proxy, caPem: ca.cert as string, hosts }
  return { routes, came, dir }
}
export type ReviewLab = Awaited<ReturnType<typeof startReviewLab>>

/** For `kovoProject`, which reads the routes and the folder of a lab and nothing else. */
export const asProjectLab = ({ routes, dir }: ReviewLab): FirebaseLab =>
  ({ routes, dir }) as unknown as FirebaseLab

/** What arrived, in short: the last part of the path, and the host when it is a stand-in's. */
export const arrivals = ({ came }: Pick<ReviewLab, 'came'>): string[] =>
  came.map(({ host, path }) => {
    const { pathname } = new URL(path, 'https://host')
    return host === SHOP ? `shop ${pathname}` : String(pathname.split(/[/:]/).at(-1))
  })

export const holding = ({ came }: Pick<ReviewLab, 'came'>, value: string): Came[] =>
  came.filter(({ path, headers, body }) =>
    [path, body, JSON.stringify(headers)].some(text => text.includes(value)),
  )

export interface Asked {
  readonly url: string
  readonly method?: string
  readonly headers?: Record<string, string>
  readonly body?: string | Buffer
}

/** One browser of Kovo's without the browser: the production route, from `exchange` on. */
export function vendorBrowser(
  { routes }: { readonly routes: LabVendorRoutes },
  browser: FirebaseBrowser,
  secrets: readonly string[] = [ADA.password],
) {
  const session = new LabVendorSession(browser)
  return async ({ url: href, method = 'POST', headers = {}, body }: Asked): Promise<string> => {
    const url = new URL(href)
    const match = matchLabVendorHost(routes, url)
    if (match.kind !== 'vendor') return 'no host of the lab'
    const type = { 'content-type': 'application/json' }
    const outcome = await session.exchange(
      match,
      {
        ...{ method, url, headers: asRawCallerHeaders({ ...type, ...headers }) },
        body: body === undefined ? null : Buffer.from(body),
      },
      secrets,
      AbortSignal.timeout(10_000),
    )
    return outcome.kind === 'answered'
      ? `answered ${outcome.response.status}`
      : `${outcome.code}: ${outcome.reason}`
  }
}
