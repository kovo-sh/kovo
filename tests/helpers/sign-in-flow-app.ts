/** Loopback apps for sign-in flows given as a route table, and an identity provider the lab gate routes to. */
import { once } from 'node:events'
import { createServer } from 'node:https'
import type { IncomingMessage, ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { resolve } from 'node:path'
import type { TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import type { LabVendorRoutes } from '../../src/domain.ts'
import {
  LAB_IDP_FIELDS,
  LAB_IDP_SIGN_IN_PATH,
} from '../../src/server/core/auth/lab-idp-challenge.ts'
import { serveWriteLedger } from './chatty-login-app.ts'
import { connectGate } from './lab-idp-lab.ts'

/** One canned answer: an HTML `body`, or `json`. */
export interface FlowAnswer {
  readonly status?: number
  readonly headers?: Record<string, string | string[]>
  readonly body?: string | Buffer
  readonly json?: unknown
  /** How long the app takes to answer. */
  readonly afterMs?: number
}

/** The answer of one route, or what it says to each request (a cookie that rotates, an answer that waits for an event). */
export type FlowRoute =
  | FlowAnswer
  | ((req: IncomingMessage, body: string) => FlowAnswer | Promise<FlowAnswer>)

/** A page that writes as soon as it loads, and then says what became of it. */
export const ON_LOAD_WRITE = `<script>
  fetch('/graphql', { method: 'POST', body: '{}' }).then(() => 'sent', () => 'refused')
    .then(how => fetch('/seen?landing=' + how))
</script>`

async function send(
  res: ServerResponse,
  { status = 200, headers, body = '<p>ok</p>', json, afterMs = 0 }: FlowAnswer,
) {
  if (afterMs > 0) await new Promise(done => setTimeout(done, afterMs))
  const type = json === undefined ? 'text/html; charset=utf-8' : 'application/json'
  res.writeHead(status, { 'content-type': type, ...headers })
  if (typeof body !== 'string') return void res.end(body)
  res.end(json === undefined ? `<!doctype html>${body}` : JSON.stringify(json))
}

/** A request as a server got it: its address, its headers and its body. */
const asArrived = (req: IncomingMessage, body: string): string =>
  [`${req.method} ${req.url}`, ...req.rawHeaders, body].join('\n')

/** An app answering `METHOD /path` from `routes`; `writes` reached it, `seen` is what its pages reported. */
export async function signInFlowApp(t: TestContext, routes: Readonly<Record<string, FlowRoute>>) {
  const seen: string[] = []
  const arrived: string[] = []
  const app = await serveWriteLedger(t, async (req, res, body) => {
    arrived.push(asArrived(req, body))
    const { pathname, search } = new URL(req.url ?? '/', 'http://app-a.test')
    if (pathname === '/seen') seen.push(search.slice(1))
    const route = routes[`${req.method} ${pathname}`] ?? {}
    await send(res, typeof route === 'function' ? await route(req, body) : route)
  })
  return { ...app, seen, arrived }
}

const labCa: any = await import(
  pathToFileURL(resolve(import.meta.dirname, '../../packages/cli/src/lab-ca.mjs')).href
)
const IDP_HOST = 'idp.example.test'

/** An HTTPS origin the lab gate routes to, answering each request by `answer`; `vendor` names who fakes it. */
export async function routedProvider(
  t: TestContext,
  vendor: string,
  answer: (req: IncomingMessage, body: string) => FlowAnswer,
) {
  const ca = labCa.createLabCa('app-a', Date.now())
  const leaf = labCa.issueLeaf(ca, [IDP_HOST], Date.now())
  const server = createServer({ cert: leaf.cert, key: leaf.key }, async (req, res) => {
    let body = ''
    for await (const chunk of req) body += String(chunk)
    await send(res, answer(req, body))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => (server.closeAllConnections(), server.close()))
  const port = (server.address() as AddressInfo).port
  const proxy = await connectGate(t, new Map([[`${IDP_HOST}:443`, port]]))
  const routes: LabVendorRoutes = {
    ...{ kind: 'gate', proxy, caPem: ca.cert as string },
    hosts: [{ host: IDP_HOST, vendor, label: 'IdP' }],
  }
  return { routes, origin: `https://${IDP_HOST}` }
}

/** An HTTPS provider with the lab provider's sign-in form, and `beside` it; `handBack` is its answer to every sign-in. */
export async function formPostIdp(
  t: TestContext,
  handBack: (appOrigin: string) => FlowAnswer,
  beside = '',
) {
  const signIns: string[] = []
  const arrived: string[] = []
  let appOrigin = ''
  const { routes, origin } = await routedProvider(t, 'mock-idp', (req, form) => {
    arrived.push(asArrived(req, form))
    if (req.method === 'POST') {
      signIns.push(new URLSearchParams(form).get(LAB_IDP_FIELDS.account) ?? form)
      return handBack(appOrigin)
    }
    return {
      body: `<form method="post"><input name="${LAB_IDP_FIELDS.account}">
        <input name="${LAB_IDP_FIELDS.proof}"><button type="submit">Sign in</button></form>${beside}`,
    }
  })
  return {
    ...{ routes, signIns, arrived },
    signInUrl: `${origin}${LAB_IDP_SIGN_IN_PATH}?request=r-1`,
    returnTo: (app: string) => void (appOrigin = app),
  }
}
