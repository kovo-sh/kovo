/**
 * A cross-origin request the other app permits only without credentials (its preflight answers `*`) carries no cookie,
 * whoever the page belongs to: measured against the same Chromium without interception. The other app sets an
 * `HttpOnly` session cookie first, tells the page which cookies each request brought, and tries to set one more with
 * every answer to such a request. The scan browser alone adds a persona's header credential.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test, type TestContext } from 'node:test'
import type { Browser, Page } from 'playwright-core'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../../src/server/boundary/browser/launch.ts'
import { ScopedBrowser } from '../../src/server/boundary/browser/scoped-browser.ts'
import type { LiveRoundTap } from '../../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import { HOP_LEASE_ONLY } from '../../src/server/boundary/browser/wire-tap.ts'
import type { ResolvedPersona } from '../../src/server/boundary/custody/vault-types.ts'
import { operationLedgerForRun } from '../../src/server/boundary/ledger/operation-ledger.ts'
import type { Grant } from '../../src/server/boundary/transport/broker.ts'
import { CANONICAL_LOGIN } from '../../src/server/broker-session-isolation.ts'
import { bindLiveSeamBrowser } from '../../src/server/engine/live-seam-browser.ts'
import { mintedLogin } from '../helpers/isolated-mint.ts'
import { PLAIN_LIVE_PAGE } from '../helpers/live-page-test-fakes.ts'
import { SealedRunBroker } from '../helpers/sealed-run-broker.ts'
import { UNGUARDED_REQUESTS } from '../helpers/unguarded-requests.ts'
import { makeLabGrant } from '../v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const STORED = 'stored=cookieFreeStored42'
const TOKEN = 'cookieFreeHostToken42'
/** The token of a login the broker opened for one page alone. */
const OWN_TOKEN = 'cookieFreeOwnLoginToken42'

async function serve(t: TestContext, app: (req: IncomingMessage, res: ServerResponse) => void) {
  const server = createServer(app)
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

interface Arrival {
  readonly cookies: string
  readonly authorization: string
}

const cookieNames = (header = ''): string =>
  header
    .split(';')
    .map(pair => pair.split('=', 1)[0]!.trim())
    .filter(name => name !== '')
    .sort()
    .join(' ')

/** `/post` and `/authorized` are permitted without credentials only; `/session` and `/held` with them. */
async function twoApps(t: TestContext) {
  const arrivals: Record<string, Arrival> = {}
  const other = await serve(t, (req, res) => {
    const name = (req.url ?? '/').slice(1)
    const free = name === 'post' || name === 'authorized'
    const allow = {
      'access-control-allow-origin': free ? '*' : (req.headers.origin ?? ''),
      'access-control-allow-headers': '*',
      ...(free ? {} : { 'access-control-allow-credentials': 'true' }),
    }
    if (req.method === 'OPTIONS') return void res.writeHead(204, allow).end()
    const cookies = cookieNames(req.headers.cookie)
    arrivals[name] = { cookies, authorization: req.headers.authorization ?? '' }
    const set = name === 'session' ? 'sid=cookieFreeSession42' : free ? `late_${name}=1` : null
    const cookie = set === null ? {} : { 'set-cookie': `${set}; Path=/; HttpOnly` }
    res.writeHead(200, { 'content-type': 'text/plain', ...allow, ...cookie }).end(`[${cookies}]`)
  })
  const own = await serve(t, (_req, res) => {
    res.writeHead(200, { 'content-type': 'text/html' }).end(
      `<!doctype html><script>
      const read = (name, init) => fetch('${other}/' + name, init).then(r => r.text(), () => 'refused')
      addEventListener('load', async () => {
        await read('session', { credentials: 'include' })
        const post = await read('post', { method: 'POST', body: '{}', headers: { 'content-type': 'application/json' } })
        const authorized = await read('authorized', { headers: { authorization: 'Bearer page-token' } })
        const held = await read('held', { credentials: 'include' })
        const p = document.createElement('p'); p.id = 'done'
        p.textContent = JSON.stringify({ post, authorized, held })
        document.body.append(p)
      })</script>`,
    )
  })
  return { own, other, arrivals }
}

/** A proof round's jar; the round itself commits nothing here. */
const ROUND: LiveRoundTap = {
  scopeRef: 'jar-0123456789abcdef',
  assignment: { kind: 'bound', assignmentId: 'w1' },
  jarFork: () => ({ kind: 'round' }),
  tick: () => 0,
  commit: () => null,
  beforeSend: async () => undefined,
  onUnrecorded: () => undefined,
  onUnsent: () => undefined,
  onStaticHop: () => undefined,
  onExposedSocketFrame: () => undefined,
  onJarRotated: () => () => undefined,
}

const readsOf = async (page: Page, origin: string) => {
  await page.goto(`${origin}/`)
  await page.locator('#done').waitFor({ state: 'attached' })
  return JSON.parse((await page.locator('#done').textContent()) ?? 'null')
}

/** What each page reads, and so which cookies each request brought. `holdsStored`: a cookie the browser held before. */
const expectedReads = (holdsStored: boolean) => ({
  post: '[]',
  authorized: '[]',
  held: holdsStored ? '[sid stored]' : '[sid]',
})

interface PersonaCase {
  readonly name: string
  readonly persona: Partial<ResolvedPersona> | null
  readonly holdsStored: boolean
  /** A proof round's page rides the round's jar (absent), or one the page alone has. */
  readonly jar?: 'lease'
  /** The page of this `kovo.diff` phase: it rides a fork of the round's jar and the persona's shared login. */
  readonly phase?: 'control' | 'probe'
  /** The page opens a login of its own (absent: every request rides the persona's). */
  readonly ownLogin?: true
  /** Whom each request speaks for, and the header credential the host gives it. */
  readonly post: { readonly speaker: string | null; readonly authorization: string }
  readonly authorized: { readonly speaker: string | null; readonly authorization: string }
}

const NOBODY = { speaker: null, authorization: '' }
const BY_TOKEN = { speaker: 'viewer', authorization: `Bearer ${TOKEN}` }
const BY_OWN_TOKEN = { speaker: 'viewer', authorization: `Bearer ${OWN_TOKEN}` }
const [storedName, storedValue] = STORED.split('=') as [string, string]
const SIGNED_IN: Partial<ResolvedPersona> = {
  ...{ authKind: 'login', headerName: null, secret: '' },
  session: {
    ...{ headerType: 'cookie', value: STORED, adapterUsed: 'browser_session' },
    bundle: {
      cookies: [{ name: storedName, value: storedValue, domain: '127.0.0.1', path: '/' }],
      headers: { Authorization: `Bearer ${TOKEN}` },
    },
  } as unknown as NonNullable<ResolvedPersona['session']>,
}
const CASES: readonly PersonaCase[] = [
  {
    ...{ name: 'an anonymous page', persona: null, holdsStored: false },
    ...{ post: NOBODY, authorized: NOBODY },
  },
  {
    ...{ name: 'a cookie persona', holdsStored: true, post: NOBODY, authorized: NOBODY },
    persona: { authKind: 'cookie', headerName: 'Cookie', secret: STORED },
  },
  {
    ...{ name: 'a bearer persona', holdsStored: false, post: BY_TOKEN, authorized: BY_TOKEN },
    persona: { authKind: 'bearer', headerName: null, secret: TOKEN },
  },
  {
    ...{ name: 'a bearer persona that was given a cookie too', holdsStored: true },
    ...{ post: BY_TOKEN, authorized: BY_TOKEN },
    persona: {
      ...{ authKind: 'bearer', headerName: null, secret: TOKEN },
      extraHeaders: { Cookie: STORED } as unknown as NonNullable<ResolvedPersona['extraHeaders']>,
    },
  },
  {
    // Its page says which credential it sends: the token only where it set `Authorization` itself.
    ...{ name: 'a signed-in persona with a cookie and a token', holdsStored: true },
    ...{ persona: SIGNED_IN, post: NOBODY, authorized: BY_TOKEN },
  },
  {
    ...{ name: 'an anonymous page with a jar of its own', persona: null, holdsStored: false },
    ...{ jar: 'lease', post: NOBODY, authorized: NOBODY },
  },
  {
    // Such a page rides a login of its own: its token is that login's.
    ...{ name: 'a signed-in persona with a jar of its own', holdsStored: true, ownLogin: true },
    ...{ jar: 'lease', persona: SIGNED_IN, post: NOBODY, authorized: BY_OWN_TOKEN },
  },
  ...(['control', 'probe'] as const).map((phase): PersonaCase => ({
    ...{ name: `a signed-in persona in a ${phase} phase`, holdsStored: true, phase },
    ...{ persona: SIGNED_IN, post: NOBODY, authorized: BY_TOKEN },
  })),
  {
    ...{ name: 'a cookie persona that was given a key too', holdsStored: true },
    ...{ post: BY_TOKEN, authorized: BY_TOKEN },
    persona: {
      ...{ authKind: 'cookie', headerName: 'Cookie', secret: STORED },
      extraHeaders: { Authorization: `Bearer ${TOKEN}` } as unknown as NonNullable<
        ResolvedPersona['extraHeaders']
      >,
    },
  },
  {
    // A tenant selector signs nobody in: without the cookie the request is nobody's, and carries none.
    ...{ name: 'a cookie persona with a routing header', holdsStored: true },
    ...{ post: NOBODY, authorized: NOBODY },
    persona: {
      ...{ authKind: 'cookie', headerName: 'Cookie', secret: STORED },
      routingHeaders: { 'X-Shard': 'north' } as unknown as NonNullable<
        ResolvedPersona['routingHeaders']
      >,
    },
  },
]

describe('a cross-origin request permitted without credentials only', () => {
  for (const holdsStored of [false, true])
    test(`plain Chromium${holdsStored ? ' that holds a cookie of the other app' : ''}`, async t => {
      const { own, other } = await twoApps(t)
      const browser = await launchPlaywrightChromium<Browser>(
        buildPlaywrightChromiumLaunchOptions({ env: process.env }),
      )
      t.after(() => browser.close())
      const context = await browser.newContext()
      if (holdsStored)
        await context.addCookies([{ name: storedName, value: storedValue, url: other }])
      assert.deepEqual(await readsOf(await context.newPage(), own), expectedReads(holdsStored))
    })

  for (const [at, { name, persona, holdsStored, jar, phase, ownLogin, ...by }] of CASES.entries())
    test(`the scan browser as ${name}`, async t => {
      const { own, other, arrivals } = await twoApps(t)
      const viewer = {
        ...{ id: 'p_viewer', handle: 'viewer', roleLabel: 'viewer', tenantRef: 'org-a' },
        ...{ privilege: 'member', originAllowlist: [own, other], canaryMarkers: [] },
        ...persona,
      } as unknown as ResolvedPersona
      const runId = `run-cors-cookie-free-${at}`
      const grant = {
        ...makeLabGrant(own, { tier: 3, personas: new Map([['viewer', viewer]]) }),
        canRead: (o: string) => o === own || o === other,
        scopePolicy: { mode: 'ephemeral_lab', targetOrigins: [own, other], runId },
        isStateChangeApproved: () => ({ kind: 'approved' }),
      } as unknown as Grant
      const broker = new SealedRunBroker({ rejectUnauthorized: false })
      const logins: string[] = []
      broker.setMintIsolatedSession(async ({ sessionKey }) => {
        logins.push(sessionKey)
        return mintedLogin({
          headers: { Cookie: STORED, Authorization: `Bearer ${OWN_TOKEN}` },
        })
      })
      const scoped = new ScopedBrowser(broker)
      t.after(() => scoped.close())
      const recorded = new Map<string, string | null>()
      const runtime = bindLiveSeamBrowser(scoped, grant, [own, other], ex => {
        recorded.set(ex.pathAndQuery, ex.personaHandle)
        return 'ex'
      })
      assert.ok(runtime !== null)
      const tap: LiveRoundTap =
        phase === undefined
          ? ROUND
          : { ...ROUND, jarFork: () => ({ kind: 'fork', sessionGroupRole: phase }) }
      const page = await runtime.openLivePage(persona === null ? 'anonymous' : 'viewer', {
        signal: new AbortController().signal,
        universe: CANONICAL_LOGIN,
        quiesceOf: HOP_LEASE_ONLY,
        requestGuard: UNGUARDED_REQUESTS,
        dialogNonces: () => ['scanBrowserCookieFreeNonce0123456789abcd'],
        entry: { kind: 'navigate' },
        jar: jar === 'lease' ? { jar } : { jar: 'round', tap },
        ...PLAIN_LIVE_PAGE,
      })
      t.after(() => page.close())
      const seen = await readsOf(page as unknown as Page, own)
      assert.deepEqual(seen, expectedReads(holdsStored))
      assert.equal(new Set(logins).size, ownLogin ? 1 : 0, 'which logins were opened')
      const { rows } = operationLedgerForRun(runId).snapshot()
      for (const request of ['post', 'authorized'] as const) {
        const { speaker, authorization } = by[request]
        assert.deepEqual(arrivals[request], { cookies: '', authorization }, request)
        assert.equal(
          recorded.get(`/${request}`),
          speaker,
          `${request} is recorded as its speaker's`,
        )
        const row = rows.find(r => r.origin === other && r.routeTemplate === `/${request}`)
        assert.equal(row?.persona, speaker, `the ledger names the speaker of ${request}`)
      }
    })
})
