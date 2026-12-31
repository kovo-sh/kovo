/**
 * For a review of what a sign-in browser of Kovo's may do at the lab's Firestore: hosts of the lab that are programs of the test, put
 * before a lab of `helpers/firebase-sign-in-lab.ts`. One can be another site, whose pages stand in a frame, or a Firestore that
 * misbehaves. Whatever arrives at one is kept as it came, with whether its sender is still there.
 */
import { createServer as createHttpServer, type ServerResponse } from 'node:http'
import { createServer } from 'node:https'
import net from 'node:net'
import { resolve } from 'node:path'
import type { TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import type { LabVendorRoutes } from '../src/domain.ts'
import {
  LabVendorSession,
  matchLabVendorHost,
} from '../src/server/boundary/egress/lab-vendor-route.ts'
import { OUTSIDE_SCAN } from '../src/server/boundary/egress/lab-firestore-turns.ts'
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import { ADA, WEB_KEY, type FirebaseLab } from './helpers/firebase-sign-in-lab.ts'
import type { Came } from './helpers/firebase-sign-in-review-lab.ts'

const labCa: any = await import(
  pathToFileURL(resolve(import.meta.dirname, '../packages/cli/src/lab-ca.mjs')).href
)

export const FIRESTORE = 'firestore.googleapis.com'
/** Another site: no origin of the app's, and one the sign-in browser can load. */
export const SITE = 'site-b.example.test'
export const SIGN_IN = `https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${WEB_KEY}`
export const DATABASE = 'projects/app-a-lab/databases/(default)'
export const DOCUMENTS = `https://${FIRESTORE}/v1/${DATABASE}/documents`
export const LISTEN = `https://${FIRESTORE}/google.firestore.v1.Firestore/Listen/channel`
export const NOTE = `${DATABASE}/documents/kc_notes/ada`

/** `isThere`: whoever asked still waits for the answer. */
export interface Visit extends Came {
  readonly isThere: () => boolean
}
export type Program = (visit: Visit, res: ServerResponse) => unknown
type GateRoutes = Extract<LabVendorRoutes, { kind: 'gate' }>

/** `lab` with `programs` at hosts of their own. What else is asked goes on to the lab as before. */
export async function withPrograms<Lab extends Pick<FirebaseLab, 'routes'>>(
  t: TestContext,
  lab: Lab,
  programs: Readonly<Record<string, Program>>,
) {
  const behind = lab.routes as GateRoutes
  const names = Object.keys(programs)
  const ca = labCa.createLabCa('app-b', Date.now())
  const leaf = labCa.issueLeaf(ca, names, Date.now())
  const came: Visit[] = []
  const front = createServer({ cert: leaf.cert, key: leaf.key }, async (req, res) => {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(chunk as Buffer)
    const { headers, method, url } = req
    const host = String(headers.host)
    const visit = {
      ...{ method: String(method), host, path: String(url), headers },
      ...{ body: Buffer.concat(chunks).toString('utf8'), isThere: () => !res.closed },
    }
    came.push(visit)
    await programs[host]?.(visit, res)
  })
  await new Promise<void>(done => front.listen(0, '127.0.0.1', done))
  const { port } = front.address() as net.AddressInfo
  const sockets = new Set<net.Socket>()
  const gate = createHttpServer((_req, res) => res.writeHead(400).end())
  gate.on('connect', ({ url }, socket: net.Socket) => {
    const own = names.some(name => url === `${name}:443`)
    const to = own ? { host: '127.0.0.1', port } : behind.proxy
    const upstream = net.connect(to, () => {
      if (own) socket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      else upstream.write(`CONNECT ${url} HTTP/1.1\r\nhost: ${url}\r\n\r\n`)
      upstream.pipe(socket).pipe(upstream)
    })
    for (const one of [socket, upstream]) {
      sockets.add(one)
      one.on('error', () => one.destroy())
    }
    socket.on('close', () => upstream.destroy())
  })
  await new Promise<void>(done => gate.listen(0, '127.0.0.1', done))
  /** The gate is gone, as when somebody ends the lab. */
  const goes = (): void => {
    for (const socket of sockets) socket.destroy()
    gate.closeAllConnections()
    gate.close()
  }
  t.after(() => {
    goes()
    front.closeAllConnections()
    front.close()
  })
  const added = names.map(host =>
    host === FIRESTORE
      ? { host, vendor: 'firebase', label: 'Firestore' }
      : { host, vendor: 'stand-in', label: 'Stand-in' },
  )
  const routes: GateRoutes = {
    ...{ kind: 'gate', caPem: `${behind.caPem}\n${ca.cert}` },
    proxy: { host: '127.0.0.1', port: (gate.address() as net.AddressInfo).port },
    hosts: [...behind.hosts.filter(({ host }) => !names.includes(host)), ...added],
  }
  return { ...lab, routes, came, goes }
}

/** What Firestore answers to the opening of a channel, and one piece of news in it. */
export const piece = (messages: unknown): string => {
  const text = JSON.stringify(messages)
  return `${text.length}\n${text}`
}
export const opened = (id: string): string => piece([[0, ['c', id, '', 8, 12, 30_000]]])

/** Every answer of a Firestore that a page of another origin may read. */
export const readable = { 'access-control-allow-origin': '*', 'content-type': 'text/plain' }

/** Whether a request is the one in which a page waits for news. */
export const isWait = ({ method, path }: Pick<Came, 'method' | 'path'>): boolean =>
  method === 'GET' && path.includes('SID=')

export interface Asked {
  readonly url: string
  readonly method?: string
  readonly headers?: Record<string, string>
  readonly body?: string
}
export interface Answered {
  /** `answered`, or why Kovo refused. */
  readonly code: string
  readonly status: number
  readonly text: string
}

/** One sign-in browser of Kovo's without the browser: the production route, from `exchange` on. */
export function signInBrowser({ routes }: { readonly routes: LabVendorRoutes }) {
  const typed = { password: ADA.password, account: ADA.email }
  const session = new LabVendorSession({ kind: 'sign_in', turns: OUTSIDE_SCAN, typed: () => typed })
  const over = new AbortController()
  const send = async ({ url: href, method, headers = {}, body }: Asked): Promise<Answered> => {
    const url = new URL(href)
    const match = matchLabVendorHost(routes, url)
    if (match.kind !== 'vendor') return { code: 'not_vendor', status: 0, text: '' }
    const outcome = await session.exchange(
      match,
      {
        ...{ method: method ?? (body === undefined ? 'GET' : 'POST'), url },
        headers: asRawCallerHeaders({ origin: 'https://app-a.example', ...headers }),
        body: body === undefined ? null : Buffer.from(body),
      },
      [ADA.password],
      over.signal,
    )
    return outcome.kind === 'refused'
      ? { code: outcome.code, status: 0, text: outcome.reason }
      : {
          ...{ code: 'answered', status: outcome.response.status },
          text: outcome.response.body.toString(),
        }
  }
  const signIn = async (): Promise<string> => {
    const account = { email: ADA.email, password: ADA.password, returnSecureToken: true }
    const { text } = await send({ url: SIGN_IN, body: JSON.stringify(account) })
    return JSON.parse(text).idToken
  }
  /** What the end of the sign-in does. */
  const endsChanges = () => session.endChanges(over.signal)
  return { send, signIn, endsChanges, end: () => session.end() }
}

export const listens = (more: object = {}): string =>
  JSON.stringify({
    database: DATABASE,
    addTarget: { targetId: 2, documents: { documents: [NOTE] } },
    ...more,
  })
/** The messages of a page, from number `first` on. */
export const messages = (texts: readonly string[], first = 0): Record<string, string> => ({
  ...{ count: String(texts.length), ofs: String(first) },
  ...Object.fromEntries(texts.map((text, i) => [`req${i}___data__`, text])),
})
/** The first request of a channel. `form`: more fields of it, header lines among them. */
export const opening = (form: Record<string, string> = {}, query = ''): Asked => ({
  url: `${LISTEN}?VER=8&database=${encodeURIComponent(DATABASE)}&RID=1&CVER=22${query}`,
  body: String(new URLSearchParams({ ...messages([listens()]), ...form })),
})
export const inChannel = (
  id: string,
  more: string,
  texts?: readonly string[],
  first = 1,
): Asked => ({
  url: `${LISTEN}?VER=8&database=${encodeURIComponent(DATABASE)}&SID=${id}${more}`,
  ...(texts === undefined ? {} : { body: String(new URLSearchParams(messages(texts, first))) }),
})
export const line = (token: string): string => `Authorization:Bearer ${token}\r\n`
export const idIn = (answer: string): string =>
  /"c","([^"]+)"/.exec(answer)?.[1] ?? `no id: ${answer}`
