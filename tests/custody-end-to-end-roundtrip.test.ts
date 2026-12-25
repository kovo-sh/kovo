/**
 * One persona session snapshot end to end: a browser sign-in's whole state (partitioned and far-future cookies, long
 * tokens, web storage, IndexedDB) survives its 0600 file, reaches the wire, a scoped browser context and the redaction
 * keyring, and keeps doing so across a refresh, an edit, a rollback and a server's `Max-Age=0`. Real vault, broker and
 * wire tap over loopback; Playwright's context is a recorder but in the last test, which drives Chromium.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, statSync, utimesSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, test, type TestContext } from 'node:test'
import { runInNewContext } from 'node:vm'
import { chromium } from 'playwright-core'
import { readContextStorageState } from '../src/server/boundary/auth/context-storage-state.ts'
import type { PlaywrightContextLike } from '../src/server/boundary/auth/browser-session-auth-types.ts'
import {
  type PlaywrightBrowserLike,
  ScopedBrowser,
} from '../src/server/boundary/browser/scoped-browser.ts'
import { wireTapDeps } from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import { pageSeedOf } from '../src/server/boundary/browser/session-seed.ts'
import {
  HOP_LEASE_ONLY,
  interceptBrowserRequest,
  type WireTapRoute,
} from '../src/server/boundary/browser/wire-tap.ts'
import {
  captureDocumentOf,
  decodeCapture,
  playwrightStorageStateOf,
  sessionStorageInitScript,
} from '../src/server/boundary/custody/session-snapshot-codec.ts'
import {
  buildPersonaHeader,
  commitCapturedSession,
  commitPersonaSessionSnapshot,
  createBrowserSessionPersona,
  createProjectPersona,
  personaSecrets,
  readPersonaCapture,
  resolveRunPersonas,
  type ResolvedPersona,
  scopeToPersona,
  updateBrowserSessionPersona,
} from '../src/server/boundary/custody/vault.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { personaCredentialCarrier } from '../src/server/boundary/transport/persona-credential-carrier.ts'
import { Store } from '../src/server/store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'

const RUN = 'run-custody-roundtrip'
const YEAR_9999_S = 253_402_300_799
const SID = 'sid-0123456789abcdef-first'
const LONG_BEARER = `Bearer ${'t'.repeat(9_000)}`

const segment = (claims: object) => Buffer.from(JSON.stringify(claims)).toString('base64url')
const jwt = (sub: string) => `${segment({ alg: 'HS256' })}.${segment({ sub })}.c2lnbmF0dXJl`
const databases = (token: string) => [
  {
    name: 'auth',
    version: 1,
    stores: [{ name: 'users', records: [{ key: 'me', value: { token } }] }],
  },
]

/** `/clear` ends the `/app/` CSRF cookie alone; every `Cookie` header is recorded. */
const wire: Array<{ readonly key: string; readonly headers: Record<string, unknown> }> = []
const server = createServer({ maxHeaderSize: 64 * 1024 }, (req, res) => {
  req.resume()
  wire.push({ key: `${req.method} ${req.url}`, headers: req.headers })
  const cookies: Record<string, string[]> = {
    '/issue': ['csrf=root-csrf-value; Path=/', 'csrf=app-csrf-value; Path=/app/'],
    '/clear': ['csrf=; Path=/app/; Max-Age=0'],
    '/login': [`sid=${SID}; Path=/; HttpOnly`],
  }
  const issued = cookies[req.url ?? '']
  res.writeHead(200, { 'content-type': 'text/html', ...(issued ? { 'set-cookie': issued } : {}) })
  res.end(SPA)
})
let origin = ''
before(async () => {
  process.env.KOVO_ALLOW_LOCAL_LAB = '1' // this test file's own process: a loopback app is a lab app
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(async () => {
  server.closeAllConnections()
  await new Promise(resolve => server.close(resolve))
})

const cookie = (name: string, value: string, extra: object = {}) => ({
  ...{ name, value, domain: '127.0.0.1', path: '/', expires: -1, httpOnly: false, secure: false },
  ...{ sameSite: 'Lax', ...extra },
})

interface Tokens {
  readonly sid: string
  readonly access: string
  readonly tab: string
  readonly db: string
}
const FIRST: Tokens = {
  ...{ sid: SID, access: 'access-0123456789-first', tab: 'tab-0123456789-first' },
  db: jwt('first'),
}
const SECOND: Tokens = {
  ...{ sid: 'sid-0123456789abcdef-second', access: 'access-0123456789-second' },
  ...{ tab: 'tab-0123456789-second', db: jwt('second') },
}

/** A whole browser sign-in, as a capture document. */
const documentOf = (tokens: Tokens) => ({
  ...{ v: 1, kind: 'browser_session', targetOrigin: origin, capturedAt: 1 },
  storageState: {
    cookies: [
      cookie('sid', tokens.sid, { httpOnly: true, issuedSameSite: 'omitted' }),
      cookie('app[theme]', 'dark', { path: '/app/', expires: YEAR_9999_S }),
      cookie('embed', 'embedded', { partitionKey: 'https://top.example' }),
      cookie('idp', 'idp-session-0123456789', { domain: 'idp.example', httpOnly: true }),
    ],
    origins: [
      {
        origin,
        localStorage: [
          { name: 'access', value: tokens.access },
          ...Array.from({ length: 200 }, (_, i) => ({ name: `k${i}`, value: `v${i}` })),
        ],
        sessionStorage: [{ name: 'tab', value: tokens.tab }],
        indexedDB: databases(tokens.db),
      },
      {
        origin: 'https://idp.example',
        localStorage: [{ name: 'idp', value: 'idp-token-01234567' }],
      },
    ],
  },
  observedHeadersByOrigin: { [origin]: { Authorization: LONG_BEARER } },
  custodyManifest: {
    ...{ v: 1, capturedAt: 1, loginEntryRoutes: [], sessionEndRoutes: [], truncated: false },
    refreshTuples: [{ origin, method: 'POST', path: '/token' }],
  },
})

function openVault(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-custody-e2e-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { id: projectId } = store.createProject({
    ...{ requestId: randomUUID(), name: 'Custody', seeds: [origin], environment: 'local-lab' },
  })
  const register = (storageState: unknown): string =>
    createBrowserSessionPersona(store, {
      ...{ requestId: randomUUID(), projectId, handle: 'ada', roleLabel: 'member' },
      ...{ originAllowlist: [origin], storageState },
    }).id
  const resolve = (id: string): ResolvedPersona =>
    resolveRunPersonas(store, projectId, [id]).get('ada')!
  return { store, projectId, register, resolve }
}

const needlesOf = (persona: ResolvedPersona): string[] =>
  personaSecrets(new Map([[persona.handle, persona]])).map(({ value }) => value)

const grantOf = (persona: ResolvedPersona): Grant => ({
  ...{ origin, tier: 3, maxRpsPerOrigin: 1000, personas: new Map([[persona.handle, persona]]) },
  canRead: o => o === origin,
  audit: () => undefined,
  isStateChangeApproved: () => ({ kind: 'approved' as const }),
})

const refresh = (persona: ResolvedPersona, tokens: Tokens) => {
  const capture = decodeCapture(documentOf(tokens))
  const session = scopeToPersona(capture, [origin])
  commitCapturedSession(persona.secretPath!, { capture, session })
}

describe('disk', () => {
  test('a capture document reads back to the same snapshot, seconds and milliseconds kept apart', () => {
    const capture = decodeCapture(documentOf(FIRST))
    assert.deepEqual(decodeCapture(JSON.stringify(captureDocumentOf(capture))), capture)
    const theme = capture.cookies.find(c => c.name === 'app[theme]')
    assert.deepEqual(theme?.lifetime, { kind: 'until', at: YEAR_9999_S * 1000 })
    assert.equal(theme?.path, '/app/')
    const seeded = playwrightStorageStateOf(capture).cookies
    assert.equal(seeded.find(c => c.name === 'app[theme]')?.expires, YEAR_9999_S)
    assert.equal(seeded.find(c => c.name === 'embed')?.partitionKey, 'https://top.example')
  })

  test('the vault stores the whole state 0600 and the persona sees only its own origin', async t => {
    const vault = openVault(t)
    const persona = vault.resolve(vault.register(documentOf(FIRST)))
    assert.match(persona.sessionPath!, /\.v3\.session$/)
    assert.equal(statSync(persona.sessionPath!).mode & 0o777, 0o600)
    assert.deepEqual(
      readPersonaCapture(persona.secretPath!).capture,
      decodeCapture(documentOf(FIRST)),
    )
    const scoped = JSON.stringify(persona.session?.bundle)
    assert.ok(!scoped.includes('idp'), 'identity-provider state never crosses')
    const headers = buildPersonaHeader(persona, origin)!
    await (await fetch(`${origin}/whoami`, { headers })).arrayBuffer()
    const sent = wire.at(-1)?.headers
    assert.equal(sent?.authorization, LONG_BEARER)
    assert.match(String(sent?.cookie), new RegExp(`sid=${SID}`))
    for (const secret of Object.values(FIRST)) assert.ok(needlesOf(persona).includes(secret))
  })

  test('a session held in IndexedDB alone registers, and no request pretends to carry it', t => {
    const vault = openVault(t)
    const state = {
      cookies: [],
      origins: [{ origin, localStorage: [], indexedDB: databases(FIRST.db) }],
    }
    const persona = vault.resolve(vault.register(state))
    assert.equal(persona.session?.value, '')
    assert.equal(buildPersonaHeader(persona, origin), null)
    assert.ok(needlesOf(persona).includes(FIRST.db))
  })
})

describe('rotation, edit and rollback', () => {
  test('a refresh retires every plane of the state it replaced, for this server and an older one', t => {
    const vault = openVault(t)
    const id = vault.register(documentOf(FIRST))
    const credential = readFileSync(vault.resolve(id).secretPath!, 'utf8')
    refresh(vault.resolve(id), SECOND)
    const persona = vault.resolve(id)
    assert.match(persona.session!.bundle!.cookies!.map(c => c.value).join(), /second/)
    for (const secret of [...Object.values(FIRST), ...Object.values(SECOND)])
      assert.ok(needlesOf(persona).includes(secret), secret)
    assert.equal(JSON.parse(readFileSync(persona.sessionPath!, 'utf8')).revision, 2)
    // Rolled back: an older server knows only the credential file and the retired needles.
    assert.equal(readFileSync(persona.secretPath!, 'utf8'), credential, 'still readable as written')
    const retired = JSON.parse(readFileSync(`${persona.secretPath!}.retired`, 'utf8')).values
    for (const secret of [...Object.values(FIRST), ...Object.values(SECOND)])
      assert.ok(retired.includes(secret), secret)
  })

  test('an edit signs the persona out but keeps the refreshed browser state', t => {
    const vault = openVault(t)
    const personaId = vault.register(documentOf(FIRST))
    refresh(vault.resolve(personaId), SECOND)
    updateBrowserSessionPersona(vault.store, {
      ...{ requestId: randomUUID(), projectId: vault.projectId, personaId, roleLabel: 'admin' },
      originAllowlist: [origin],
    })
    const persona = vault.resolve(personaId)
    assert.equal(persona.session, null)
    const { capture } = readPersonaCapture(persona.secretPath!)
    assert.equal(capture.cookies.find(c => c.name === 'sid')?.value, SECOND.sid)
  })

  test('a legacy session file is read, and one a rolled-back server wrote later wins', t => {
    const vault = openVault(t)
    const persona = vault.resolve(vault.register(documentOf(FIRST)))
    const legacyPath = `${persona.secretPath!}.session`
    const storage = { localStorage: { access: 'legacy-access-0123456789' } }
    const legacy = {
      ...{ headerType: 'bearer', value: 'legacy-bearer-0123456789', adapterUsed: 'json' },
      bundle: { v: 2, headers: { 'X-Org': 'o1' }, storage, storageOrigins: [origin] },
    }
    writeFileSync(legacyPath, JSON.stringify(legacy), { mode: 0o600 })
    utimesSync(legacyPath, 1, 1)
    assert.notEqual(vault.resolve(persona.id).session?.value, legacy.value)
    utimesSync(legacyPath, new Date(), new Date(Date.now() + 60_000))
    const { session } = vault.resolve(persona.id)
    assert.equal(session?.value, legacy.value)
    assert.deepEqual(session?.bundle?.storageByOrigin, { [origin]: storage })
  })

  test('a corrupt snapshot fails closed instead of dropping its needles', t => {
    const vault = openVault(t)
    const persona = vault.resolve(vault.register(documentOf(FIRST)))
    const file = JSON.parse(readFileSync(persona.sessionPath!, 'utf8'))
    file.session.cookies[0].lifetime = { kind: 'until', at: 'soon' }
    writeFileSync(persona.sessionPath!, JSON.stringify(file), { mode: 0o600 })
    assert.throws(() => vault.resolve(persona.id), /snapshot is corrupted/)
    const next = { headerType: 'bearer', value: 'next-0123456789', adapterUsed: 'json' } as const
    assert.throws(() => commitPersonaSessionSnapshot(persona.sessionPath!, next), /corrupted/)
  })

  test('a credential adopted mid-run is redacted by a later read of the vault', t => {
    const vault = openVault(t)
    const { id } = createProjectPersona(vault.store, {
      ...{
        requestId: randomUUID(),
        projectId: vault.projectId,
        handle: 'ada',
        roleLabel: 'member',
      },
      ...{ originAllowlist: [origin], authKind: 'bearer', secret: 'static-0123456789' },
      canaryMarkers: [],
    })
    const carrier = personaCredentialCarrier(vault.resolve(id))
    assert.ok(carrier?.kind === 'header')
    carrier.adopt('adopted-0123456789')
    const needles = needlesOf(vault.resolve(id))
    assert.ok(needles.includes('adopted-0123456789') && needles.includes('static-0123456789'))
  })
})

describe('scoped browser', () => {
  const scope = { runId: RUN }

  /** One page request through the real wire tap, over a context that records its cookie writes. */
  async function tapped(
    broker: SealedRunBroker,
    persona: ResolvedPersona,
    method: string,
    path: string,
  ) {
    const writes: Array<readonly [string, unknown]> = []
    const denied: string[] = []
    const route: WireTapRoute = {
      request: () => ({
        url: () => origin + path,
        method: () => method,
        headers: () => ({}),
        postData: () => (method === 'GET' ? null : '{}'),
        resourceType: () => 'fetch',
        isNavigationRequest: () => false,
        frame: () => ({ parentFrame: () => null }),
      }),
      abort: async () => undefined,
      fulfill: async () => undefined,
    }
    const context = {
      addInitScript: async () => undefined,
      route: async () => undefined,
      clearCookies: async (filter?: object) => void writes.push(['clear', filter]),
      addCookies: async (cookies: { name: string; path: string }[]) =>
        void writes.push(['set', cookies.map(c => `${c.name}${c.path}`)]),
    }
    await interceptBrowserRequest(route, context, wireTapDeps, {
      ...{ broker, grant: grantOf(persona), tier: 3, allowLocalLab: true, assetScope: undefined },
      ...{ pageOrigin: origin, persona: persona.handle, brokerScope: scope, secrets: [] },
      ...{ quiesceOf: HOP_LEASE_ONLY, requestGuard: UNGUARDED_REQUESTS, timeoutMs: 2_000 },
      ...{ signal: AbortSignal.timeout(2_000), xhrBodyBudget: { chars: 0 } },
      onDenied: d => void denied.push(d.reason.kind === 'policy' ? d.reason.code : d.reason.kind),
      onRecord: () => undefined,
    })
    return { writes, denied }
  }

  test('a persona page opens on what page script could read; HttpOnly and headers stay out', t => {
    const vault = openVault(t)
    const persona = vault.resolve(vault.register(documentOf(FIRST)))
    const page = { persona: 'ada', scope, requestGuard: UNGUARDED_REQUESTS }
    const { storageState, initScript } = pageSeedOf(new SealedRunBroker(), grantOf(persona), page)
    assert.deepEqual(storageState.cookies.map(c => c.name).sort(), ['app[theme]', 'embed'])
    assert.deepEqual(
      storageState.origins.map(o => o.origin),
      [origin],
    )
    assert.equal(storageState.origins[0]?.localStorage.length, 201)
    assert.deepEqual(storageState.origins[0]?.indexedDB, databases(FIRST.db))
    const seeded = JSON.stringify([storageState, initScript])
    assert.ok(!seeded.includes(SID) && !seeded.includes(LONG_BEARER))
    for (const bare of [
      { ...page, persona: undefined },
      { ...page, scope: { ...scope, sessionGroupRole: 'control' as const } },
    ])
      assert.deepEqual(pageSeedOf(new SealedRunBroker(), grantOf(persona), bare).storageState, {
        cookies: [],
        origins: [],
      })
  })

  test('sessionStorage is seeded once per tab, on its own origin only', () => {
    const script = sessionStorageInitScript(new Map([[origin, { tab: FIRST.tab }]]))!
    const tab = (at: string, held = new Map<string, string>()) => {
      const sessionStorage = {
        getItem: (k: string) => held.get(k) ?? null,
        setItem: (k: string, v: string) => void held.set(k, v),
      }
      runInNewContext(script, { sessionStorage, location: { origin: at }, console })
      return held
    }
    const held = tab(origin)
    assert.equal(held.get('tab'), FIRST.tab)
    held.delete('tab') // the app signs out, then navigates
    assert.equal(tab(origin, held).has('tab'), false)
    assert.equal(tab('https://other.example').size, 0)
    assert.equal(sessionStorageInitScript(new Map([[origin, {}]])), null)
  })

  test('a cookie the server clears leaves an open page by exact path; its root twin stays', async t => {
    const vault = openVault(t)
    const persona = vault.resolve(vault.register(documentOf(FIRST)))
    const broker = new SealedRunBroker()
    await tapped(broker, persona, 'GET', '/issue')
    const { writes } = await tapped(broker, persona, 'GET', '/clear')
    assert.deepEqual(writes, [
      ['clear', { name: 'csrf', domain: '127.0.0.1', path: '/app/' }],
      ['set', ['csrf/']],
    ])
    const page = { persona: 'ada', scope, requestGuard: UNGUARDED_REQUESTS }
    const { cookies } = pageSeedOf(broker, grantOf(persona), page).storageState
    assert.deepEqual(
      cookies.filter(c => c.name === 'csrf').map(c => c.path),
      ['/'],
    )
  })

  test('a page never spends the refresh token it was seeded with; everything beside it is sent', async t => {
    const vault = openVault(t)
    const persona = vault.resolve(vault.register(documentOf(FIRST)))
    const broker = new SealedRunBroker()
    wire.length = 0
    const spent = await tapped(broker, persona, 'POST', '/token')
    assert.deepEqual(spent.denied, ['persona_refresh_custody'])
    assert.equal(wire.length, 0)
    // Adjacent requests: a read of the endpoint, another write, and a session with nothing in web storage.
    for (const [method, path] of [
      ['GET', '/token'],
      ['POST', '/orders'],
    ] as const)
      assert.deepEqual((await tapped(broker, persona, method, path)).denied, [])
    const { storageByOrigin: _none, ...bundle } = persona.session!.bundle!
    const cookieOnly = { ...persona, session: { ...persona.session!, bundle } }
    assert.deepEqual((await tapped(broker, cookieOnly, 'POST', '/token')).denied, [])
    assert.deepEqual(
      wire.map(w => w.key),
      ['GET /token', 'POST /orders', 'POST /token'],
    )
  })
})

/** `/login` signs in to every plane a page can write; any other page reports what it finds there. */
const SPA = `<body><pre></pre><script>
const users = mode => new Promise(resolve => {
  const open = indexedDB.open('auth', 1)
  open.onupgradeneeded = () => open.result.createObjectStore('users')
  open.onsuccess = () => resolve(open.result.transaction('users', mode).objectStore('users'))
})
const settled = request => new Promise(resolve => (request.onsuccess = () => resolve(request.result)))
void (async () => {
  if (location.pathname === '/login') {
    localStorage.plane = 'local'
    sessionStorage.plane = 'tab'
    document.cookie = 'plane=cookie; path=/'
    await settled((await users('readwrite')).put('database', 'plane'))
  } else {
    const database = await settled((await users('readonly')).get('plane'))
    const planes = [localStorage.plane, sessionStorage.plane, database, document.cookie]
    document.querySelector('pre').textContent = planes.join('|')
  }
  document.title = 'ready'
})()
</script></body>`

test('real Chromium: a page of the persona opens signed in on every client-readable plane', async t => {
  const browser = await chromium.launch().catch((err: unknown) => String(err))
  if (typeof browser === 'string') return t.skip(browser)
  t.after(() => browser.close())
  const context = await browser.newContext()
  const login = await context.newPage()
  await login.goto(`${origin}/login`)
  await login.waitForFunction(() => document.title === 'ready')
  const state = await readContextStorageState(context as unknown as PlaywrightContextLike, login)
  const vault = openVault(t)
  const persona = vault.resolve(vault.register(state))
  const scoped = new ScopedBrowser(new SealedRunBroker(), {
    launchBrowser: async () => browser as unknown as PlaywrightBrowserLike,
  })
  const page = await scoped.visitPage(
    {
      ...{ origin, pathAndQuery: '/home', persona: 'ada', runId: RUN, assignmentId: 'w1' },
      requestGuard: UNGUARDED_REQUESTS,
    },
    grantOf(persona),
    AbortSignal.timeout(20_000),
  )
  assert.deepEqual(page.sessionStorageKeys, ['plane'], "Kovo's own mark is not reported")
  assert.match(page.domSnippet, /local\|tab\|database\|plane=cookie</, 'no HttpOnly cookie either')
  assert.ok(wire.some(w => w.key === 'GET /home' && String(w.headers.cookie).includes(SID)))
})
