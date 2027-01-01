/**
 * A lab whose app signs its users in with Firebase, as Kovo's own browsers meet it: the real `kovo-firebase` program behind the
 * lab gate, on the routes `kovo lab boot` registers, beside a stand-in for an outside company and one for Google. A recorder in
 * front of the program keeps what arrived there, whole; no test trusts what a page says it sent. With `startFirestore` the lab has
 * Kovo's Firestore server too, in front of the stand-in for Google's emulator.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import type { IncomingHttpHeaders } from 'node:http'
import { createServer, request as httpsRequest } from 'node:https'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import type { TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import {
  type LabGateway,
  registerLabGatewaySchema,
  registerLabVendorRoutesSchema,
  type LabVendorRoutes,
} from '../../src/domain.ts'
import { testPersonaAuth } from '../../src/server/boundary/auth/persona-auth-probe.ts'
import { PersonaAuthManager } from '../../src/server/boundary/auth/persona-auth.ts'
import {
  CLOSE_AFTER_SIGN_IN,
  type AfterSignIn,
} from '../../src/server/boundary/auth/persona-auth-types.ts'
import { launchChromium } from '../../src/server/boundary/browser/scoped-browser-launch-guards.ts'
import {
  type PlaywrightBrowserLike,
  ScopedBrowser,
} from '../../src/server/boundary/browser/scoped-browser.ts'
import type { BrowserRequestGuard } from '../../src/server/boundary/browser/wire-tap-request-guard.ts'
import { registerLabGateway } from '../../src/server/boundary/custody/lab-gateway.ts'
import { registerLabVendorRoutes } from '../../src/server/boundary/custody/lab-vendor-routes.ts'
import {
  createProjectPersona,
  resolveRunPersonas,
} from '../../src/server/boundary/custody/vault.ts'
import { HOP_LEASE_ONLY } from '../../src/server/boundary/browser/wire-tap.ts'
import { type Grant, RequestBroker } from '../../src/server/boundary/transport/broker.ts'
import { CANONICAL_LOGIN } from '../../src/server/broker-session-isolation.ts'
import { Store } from '../../src/server/store.ts'
import { bindLiveSeamBrowser } from '../../src/server/engine/live-seam-browser.ts'
import { listenDisposable } from './disposable.ts'
import { startFakeEmulator } from './fake-firestore-emulator.ts'
import { FIRESTORE, startFirestoreLab } from './firestore-lab.ts'
import { connectGate } from './lab-idp-lab.ts'
import { PLAIN_LIVE_PAGE } from './live-page-test-fakes.ts'
import { SealedRunBroker } from './sealed-run-broker.ts'
import { UNGUARDED_REQUESTS } from './unguarded-requests.ts'
import { succeeded } from './sign-in-result.ts'

const cli = (file: string) =>
  import(pathToFileURL(resolve(import.meta.dirname, '../../packages/cli/src', file)).href)
const labCa: any = await cli('lab-ca.mjs')
const { FIREBASE }: any = await cli('lab-firebase.mjs')
const { firestoreGateway }: any = await cli('lab-firestore.mjs')
const { listening, startRig }: any = await import('./lab-firebase-rig.mjs' as string)

export const WEB_KEY = `AIza${'Ab1_-'.repeat(7)}`
export const ADA = { email: 'ada@app-a.test', password: 'lab-ada-pass-1', localId: 'ada' }
export const BOB = { email: 'bob@app-a.test', password: 'lab-bob-pass-2', localId: 'bob' }
/** A stand-in for an outside company, and one for Google's own sign-in on a host of its own. */
export const SHOP = 'api.shop.example.test'
export const GOOGLE = 'accounts.google.com'

export interface Arrived {
  readonly method: string
  readonly host: string
  /** Path and query. */
  readonly path: string
  readonly headers: IncomingHttpHeaders
  readonly body: string
  readonly status: number
  readonly answer: string
}

const RULES = readFileSync(
  new URL('../fixtures/firestore-questions.rules', import.meta.url),
  'utf8',
)

/**
 * The lab's Firestore beside the sign-in service of `rig`: whatever arrives there is kept before it is answered. `behind`: the emulator
 * that judges and keeps the data, unless it is the stand-in for Google's.
 */
export async function startFirestore(
  t: TestContext,
  rig: any,
  behind?: { host: string; port: number },
) {
  const emulator = await startFakeEmulator(t)
  const { ask, started, startsAnew, place, log } = await startFirestoreLab(t, {
    ...{ emulator: behind ?? emulator.address, rules: RULES, beside: rig },
  })
  const arrived: Omit<Arrived, 'status' | 'answer'>[] = []
  return {
    ...{ emulator, arrived, log, startsAnew, port: started.port as number },
    /** Where a scan asks for the same data by plain calls. */
    data: `http://127.0.0.1:${started.plainPort as number}`,
    /** How long a request in which a page waits for news is on its way to the server. */
    slow: { newsMs: 0 },
    /** What an administrator changes, as somebody else than the page. */
    async put(path: string, fields: object): Promise<void> {
      const name = `/v1/projects/${place.project}/databases/(default)/documents/${path}`
      const headers = { authorization: `Bearer ${await place.administrator()}` }
      const body = JSON.stringify({ fields })
      const { status, text } = await ask(name, { method: 'PATCH', headers, body })
      assert.equal(status, 200, text)
    },
    /** The fields of a document as an administrator reads them, from whichever emulator. */
    async fieldsAt(path: string): Promise<any> {
      const name = `/v1/projects/${place.project}/databases/(default)/documents/${path}`
      const headers = { authorization: `Bearer ${await place.administrator()}` }
      const { status, text } = await ask(name, { headers })
      assert.equal(status, 200, text)
      return JSON.parse(text).fields
    },
  }
}
export type LabFirestore = Awaited<ReturnType<typeof startFirestore>>

/**
 * The service behind the gate, and everything that arrived at any host of the lab. `data`: whether it has a Firestore; `behind`: see
 * {@link startFirestore}.
 */
export async function startFirebaseLab<Data extends 'no_data' | 'firestore' = 'no_data'>(
  t: TestContext,
  data?: Data,
  behind?: { host: string; port: number },
) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-firebase-sign-in-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const accounts = [ADA, BOB].map(account => ({
    ...account,
    ...{ emailVerified: true, disabled: false },
  }))
  const rig = await startRig(t, { webKey: WEB_KEY, accounts })
  const firestore = (
    data === 'firestore' ? await startFirestore(t, rig, behind) : null
  ) as Data extends 'firestore' ? LabFirestore : null
  const block = {
    kind: 'on',
    authDomain: 'app-a.firebaseapp.com',
    firestore: { kind: firestore === null ? 'off' : 'on' },
  }
  const firebase = FIREBASE.routes(block, []) as {
    host: string
    vendor: string
    label: string
  }[]
  const others = [SHOP, GOOGLE].map(host => ({ host, vendor: 'stand-in', label: 'Stand-in' }))
  const hosts = [...firebase, ...others].map(({ host, vendor, label }) => ({ host, vendor, label }))
  const ca = labCa.createLabCa('app-a', Date.now())
  const leaf = labCa.issueLeaf(
    ca,
    hosts.map(({ host }) => host),
    Date.now(),
  )
  const arrived: Arrived[] = []
  const isFirebase = (host: string) => firebase.some(routed => routed.host === host)
  const front = createServer({ cert: leaf.cert, key: leaf.key }, async (req, res) => {
    let body = ''
    for await (const chunk of req) body += String(chunk)
    const [host, path, method] = [String(req.headers.host), String(req.url), String(req.method)]
    const { headers } = req
    if (host === FIRESTORE && firestore !== null) {
      firestore.arrived.push({ method, host, path, headers, body })
      if (method === 'GET' && path.includes('SID='))
        await new Promise(done => setTimeout(done, firestore.slow.newsMs))
      const to = { ...{ host: '127.0.0.1', port: firestore.port }, servername: host, agent: false }
      const asked = httpsRequest(
        { ...to, rejectUnauthorized: false, method, path, headers },
        answer => {
          res.writeHead(answer.statusCode ?? 0, answer.headers)
          answer.on('error', () => res.destroy()).pipe(res)
        },
      )
      asked.on('error', () => res.destroy()).end(body)
      // Whoever gave up the request gave it up at the server too.
      return void res.on('close', () => asked.destroy())
    }
    const answer = isFirebase(host)
      ? await rig.ask(host, path, { method, headers, body })
      : { status: 200, headers: { 'access-control-allow-origin': '*' }, text: '{}' }
    arrived.push({
      ...{ method, host, path, headers, body },
      status: answer.status,
      answer: answer.text,
    })
    res.writeHead(answer.status, answer.headers).end(answer.text)
  })
  const port: number = await listening(front)
  t.after(() => (front.closeAllConnections(), front.close()))
  const proxy = await connectGate(t, new Map(hosts.map(({ host }) => [`${host}:443`, port])))
  const routes: LabVendorRoutes = { kind: 'gate', proxy, caPem: ca.cert as string, hosts }
  return { rig, routes, arrived, dir, firestore }
}
export type FirebaseLab = Omit<Awaited<ReturnType<typeof startFirebaseLab>>, 'firestore'>

interface AppAnswer {
  readonly status?: number
  readonly headers?: Record<string, string>
  readonly body?: string
}
/** What the app of a test answers, by `METHOD /path`; every other path gets an empty page. */
export type AppRoutes = Readonly<
  Record<
    string,
    (request: {
      readonly url: URL
      readonly headers: IncomingHttpHeaders
      readonly body: string
    }) => AppAnswer | Promise<AppAnswer>
  >
>

/** An app of the lab, whose writes and what its pages told it (`/seen?<text>`) are kept. */
export async function startApp(t: TestContext, routes: AppRoutes) {
  const writes: string[] = []
  const seen: string[] = []
  const { port } = await listenDisposable(t, async (req, res) => {
    let body = ''
    for await (const chunk of req) body += String(chunk)
    const url = new URL(String(req.url), 'http://app')
    if (req.method !== 'GET') writes.push(`${req.method} ${req.url} ${body}`)
    if (url.pathname === '/seen') seen.push(decodeURIComponent(url.search.slice(1)))
    const answer = await routes[`${req.method} ${url.pathname}`]?.({
      url,
      headers: req.headers,
      body,
    })
    const { status = 200, headers = {}, body: text = '<!doctype html><p>ok</p>' } = answer ?? {}
    res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', ...headers }).end(text)
  })
  return { origin: `http://127.0.0.1:${port}`, writes, seen }
}
export type App = Awaited<ReturnType<typeof startApp>>

const VISIT_MS = 30_000

/**
 * The project of the lab in Kovo's own store: its accounts sign in as in a run, and a scan's browser opens their pages. `data`: where a
 * scan asks for the app's data, registered as a boot registers it; without it the project has no such address.
 */
export function kovoProject(
  t: TestContext,
  lab: FirebaseLab,
  app: App,
  timeoutMs = 5_000,
  data: string | null = null,
) {
  const store = new Store(join(lab.dir, 'data'))
  t.after(() => store.close())
  const { id: projectId } = store.createProject({
    ...{ requestId: randomUUID(), name: 'Lab', environment: 'local-lab' },
    seeds: data === null ? [app.origin] : [app.origin, data],
  })
  const gateway: LabGateway =
    data === null
      ? { kind: 'none' }
      : { ...firestoreGateway('app-a-lab', (name: string) => `app-a-${name}`), origin: data }
  const boot = { requestId: randomUUID(), projectId, gateway }
  registerLabGateway(store, registerLabGatewaySchema.parse(boot))
  const requestId = randomUUID()
  registerLabVendorRoutes(
    store,
    registerLabVendorRoutesSchema.parse({ requestId, projectId, routes: lab.routes }),
  )
  const sessionPoolOptions = { minRefreshIntervalMs: 0 }
  const resolveHost = async () => ['127.0.0.1']
  const manager = new PersonaAuthManager({ resolveHost, timeoutMs, sessionPoolOptions })
  t.after(() => manager.stopAll())
  const ids = new Map<string, string>()
  const signIn = async (
    handle: string,
    account: { email: string; password: string },
    path = '/login',
    afterSignIn: AfterSignIn = CLOSE_AFTER_SIGN_IN,
    refreshIntervalSec?: number,
  ) => {
    const { id } = createProjectPersona(store, {
      ...{ requestId: randomUUID(), projectId, handle, roleLabel: handle, authKind: 'login' },
      originAllowlist: data === null ? [app.origin] : [app.origin, data],
      loginConfig: {
        ...(refreshIntervalSec === undefined ? {} : { refreshIntervalSec }),
        ...{ adapter: 'browser_session', email: account.email, loginUrl: `${app.origin}${path}` },
      },
      ...{ secret: account.password, canaryMarkers: [] },
    })
    ids.set(handle, id)
    const options = { afterSignIn }
    return succeeded(
      await manager.authenticatePersona(store, projectId, id, undefined, undefined, options),
    )
  }
  /** A new scan browser, and the grant of a run with every account that signed in. */
  const scanBrowser = async (handle: string | null) => {
    const personas = resolveRunPersonas(store, projectId, [...ids.values()])
    if (handle !== null) assert.ok(personas.has(handle), handle)
    const browser = await launchChromium({ env: process.env })
    const scoped = new ScopedBrowser(new SealedRunBroker(), {
      launchBrowser: async () => browser as unknown as PlaywrightBrowserLike,
    })
    const grant: Grant = {
      ...{ origin: app.origin, tier: 3, maxRpsPerOrigin: 1000, personas },
      labVendorRoutes: lab.routes,
      canRead: origin => origin === app.origin,
      audit: () => undefined,
      isStateChangeApproved: () => ({ kind: 'approved' as const }),
    }
    return { browser, scoped, grant }
  }
  /**
   * Open `path` in a new scan browser that holds the saved session of `handle`, or none. `shows`: what the page has to show before it
   * is read, within the time a visit has anyway.
   */
  const visit = async (
    handle: string | null,
    path: string,
    {
      requestGuard = UNGUARDED_REQUESTS,
      shows = [],
    }: { readonly requestGuard?: BrowserRequestGuard; readonly shows?: readonly string[] } = {},
  ) => {
    const { browser, scoped, grant } = await scanBrowser(handle)
    try {
      return await scoped.visitPage(
        {
          ...{ origin: app.origin, pathAndQuery: path, persona: handle ?? undefined },
          runId: 'run-firebase',
          ...{ assignmentId: 'w1', requestGuard },
          actions: shows.map(selector => ({
            ...{ type: 'wait_for_selector', selector, timeoutMs: VISIT_MS },
          })),
        },
        grant,
        AbortSignal.timeout(VISIT_MS),
      )
    } finally {
      await browser.close()
    }
  }
  /**
   * One scan browser as a run holds it, for the pages of every account that signed in; a visitor is `anonymous`. `recorded`: the
   * exchanges that the run could take for evidence.
   */
  const scan = async () => {
    const { browser, scoped, grant } = await scanBrowser(null)
    t.after(() => browser.close())
    const recorded: string[] = []
    const runtime = bindLiveSeamBrowser(scoped, grant, [app.origin], exchange => {
      recorded.push(JSON.stringify(exchange))
      return `ex_${recorded.length}`
    })
    assert.ok(runtime !== null)
    /** A page that a script opens and that stays open. `heldBack`: what the script is told of it. */
    const open = async (persona: string) => {
      const heldBack: string[] = []
      const page = await runtime.openLivePage(persona, {
        ...PLAIN_LIVE_PAGE,
        ...{ signal: AbortSignal.timeout(VISIT_MS), universe: CANONICAL_LOGIN },
        ...{ quiesceOf: HOP_LEASE_ONLY, requestGuard: UNGUARDED_REQUESTS, dialogNonces: () => [] },
        ...{ entry: { kind: 'navigate' }, jar: { jar: 'lease' } },
        onHeldBack: reason => void heldBack.push(reason),
      })
      return { page, heldBack }
    }
    return { runtime, recorded, open }
  }
  /** What `kovo persona test --verify-path <path> --fresh` gets from the server for an account that signed in before. */
  const check = async (handle: string, path: string) => {
    const personaId = ids.get(handle) ?? assert.fail(handle)
    const asked = { projectId, personaId, path, fresh: true }
    return await testPersonaAuth(store, new RequestBroker(), asked, manager)
  }
  return {
    store,
    projectId,
    manager,
    ids,
    signIn,
    check,
    visit,
    scan,
    personasOf: (handle: string) => resolveRunPersonas(store, projectId, [ids.get(handle)!]),
  }
}
