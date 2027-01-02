/**
 * What the review of a lab's secure address (`http://<service>.<app>-<8 hex digits>.localhost`) runs against: a name service
 * whose answers a test sets, once for Kovo's own lookup and once for the system's, and a server on this computer that counts
 * what arrives. For the name service "this computer" is loopback, so whatever the server counts under such an answer has
 * reached a program that is not the lab.
 */
import dns from 'node:dns'
import dnsPromises from 'node:dns/promises'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { syncBuiltinESMExports } from 'node:module'
import type { TestContext } from 'node:test'
import type { PersonaCookieRecord } from '../../src/server/boundary/custody/vault-bundle.ts'
import {
  RequestBroker,
  type BrokerHttpRequest,
  type Grant,
} from '../../src/server/boundary/transport/broker.ts'
import { makeLabGrant } from '../v4-tier-helpers.ts'
import { listenDisposable } from './disposable.ts'

export const WEB = 'web.shop-0123abcd.localhost'
/** Another service of the same lab. */
export const API = 'api.shop-0123abcd.localhost'
/** The same service of another lab. */
export const OTHER = 'web.other-89abcdef.localhost'
/** An address on a lab's network. No test connects to it. */
export const LAB_ADDRESS = '172.30.0.9'

type Hook = Pick<TestContext, 'after'>
type Lookup = (host: string, options: unknown, done: (...said: unknown[]) => void) => void

interface Answers {
  /** What Kovo's own lookup is told (`node:dns/promises`, asked by `defaultResolveHost`). */
  readonly kovo: readonly string[]
  /** What Node's `fetch` and `http.request` are told, which look a name up by themselves. */
  readonly system: readonly string[]
}

const recordOf = (address: string) => ({ address, family: address.includes(':') ? 6 : 4 })

/** A name service for the names a test gives it; every other name is asked of the real one. */
export function nameService(t: Hook) {
  const answers = new Map<string, Answers>()
  const real = { promises: dnsPromises.lookup, callback: dns.lookup }
  const known = (host: string) => answers.get(host.toLowerCase().replace(/\.$/, ''))
  dnsPromises.lookup = (async (host: string, options: never) => {
    const said = known(host)
    return said === undefined ? await real.promises(host, options) : said.kovo.map(recordOf)
  }) as typeof dnsPromises.lookup
  dns.lookup = ((host: string, options: { all?: boolean }, done: Parameters<Lookup>[2]) => {
    const said = known(host)
    if (said === undefined) return void (real.callback as unknown as Lookup)(host, options, done)
    const records = said.system.map(recordOf)
    const [first] = records
    queueMicrotask(() =>
      options.all ? done(null, records) : done(null, first?.address, first?.family),
    )
  }) as unknown as typeof dns.lookup
  syncBuiltinESMExports()
  t.after(() => {
    dnsPromises.lookup = real.promises
    dns.lookup = real.callback
    syncBuiltinESMExports()
  })
  return {
    says: (host: string, kovo: readonly string[], system = kovo) =>
      void answers.set(host, { kovo, system }),
  }
}

export interface Arrival {
  /** `<method> <host without port><path>`; the method of a WebSocket is `WS`. */
  readonly asked: string
  readonly cookie: string
  readonly authorization: string
  readonly body: string
}

/** A server on this computer. It answers for whatever host it is asked for, and keeps each connection open. */
export async function receiver(
  t: Hook,
  answer: (req: IncomingMessage, res: ServerResponse) => void = (_req, res) => void res.end('ok'),
) {
  const came: Arrival[] = []
  const noted = (req: IncomingMessage, method: string, body: string) => {
    const host = (req.headers.host ?? '').replace(/:\d+$/, '')
    const { cookie = '', authorization = '' } = req.headers
    // A browser that takes the server for its proxy asks for the whole address.
    const { pathname, search } = new URL(req.url ?? '/', 'http://app')
    came.push({ asked: `${method} ${host}${pathname}${search}`, cookie, authorization, body })
  }
  const { port, server } = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (chunk: Buffer) => chunks.push(chunk))
    req.on('end', () => {
      noted(req, req.method ?? '', Buffer.concat(chunks).toString('utf8'))
      answer(req, res)
    })
  })
  server.keepAliveTimeout = 60_000
  server.on('upgrade', (req, socket) => {
    noted(req, 'WS', '')
    socket.end('HTTP/1.1 403 Forbidden\r\nconnection: close\r\n\r\n')
  })
  return {
    port,
    came,
    asked: () => came.map(({ asked }) => asked),
    at: (host: string) => `http://${host}:${port}`,
  }
}

const sessionCookie = (domain: string): PersonaCookieRecord => ({
  ...{ name: 'sid', value: `session_of_${domain}`, domain, path: '/' },
  // Over plain HTTP a browser takes a `Secure` cookie at these names alone.
  ...{ secure: domain.endsWith('localhost'), httpOnly: true },
  ...{ sameSite: 'Lax', issuedSameSite: 'Lax' },
})

/** A scan's grant for `origins`, whose account `owner` is signed in with one cookie on each of `signedInAt`. */
export function grantFor(
  origins: readonly string[],
  { allowLocalLab = true, signedInAt = origins.map(origin => new URL(origin).hostname) } = {},
): Grant {
  const cookies = signedInAt.map(sessionCookie)
  const value = cookies.map(cookie => `${cookie.name}=${cookie.value}`).join('; ')
  const session = { headerType: 'cookie', value, adapterUsed: 'test', bundle: { cookies } }
  const owner = {
    ...{ id: 'owner', handle: 'owner', authKind: 'login', secret: '', secretRef: '' },
    ...{ originAllowlist: [...origins], session },
  }
  return {
    ...makeLabGrant(origins[0]!, { allowLocalLab, canRead: origin => origins.includes(origin) }),
    personas: new Map([['owner', owner]]),
  } as unknown as Grant
}

/** A broker whose every lookup is `resolve`; without it, Kovo's own. */
export function brokerOf(t: Hook, resolve?: (host: string) => Promise<readonly string[]>) {
  const pinned = async (host: string) =>
    (await resolve!(host)).map(address => ({ address, family: address.includes(':') ? 6 : 4 }))
  const broker = new RequestBroker(resolve === undefined ? {} : { resolve: pinned as never })
  t.after(() => broker.closeTransport())
  return broker
}

/** One request of `owner`, by the way every scan, proof and retest sends. */
export const sendAs = (
  broker: RequestBroker,
  grant: Grant,
  origin: string,
  pathAndQuery = '/',
  over: Partial<BrokerHttpRequest> = {},
) =>
  broker.executeHttp(
    {
      ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
      ...{ origin, method: 'GET', pathAndQuery, persona: 'owner', session: 'round' },
      ...over,
    } as BrokerHttpRequest,
    grant,
    AbortSignal.timeout(10_000),
  )
