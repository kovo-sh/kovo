/**
 * An app that signs in and serves its data on one `POST /graphql`: a persona page keeps using the app, and still never
 * spends the refresh token it was seeded with. Real sign-in manifest, vault, broker and wire tap over loopback.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, test, type TestContext } from 'node:test'
import { captureCustodyManifest } from '../src/server/boundary/auth/observed-custody-manifest.ts'
import { wireTapDeps } from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import {
  HOP_LEASE_ONLY,
  interceptBrowserRequest,
  type WireTapRoute,
} from '../src/server/boundary/browser/wire-tap.ts'
import {
  createBrowserSessionPersona,
  resolveRunPersonas,
  type ResolvedPersona,
} from '../src/server/boundary/custody/vault.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { Store } from '../src/server/store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'

const ACCESS = 'access-0123456789-abcdef'
const REFRESH = 'refresh+0123456789/abcdef=='
const REFUSED = ['persona_refresh_custody']

const wire: Array<{ readonly body: string; readonly authorization: string | undefined }> = []
const server = createServer((req, res) => {
  let body = ''
  req.on('data', chunk => (body += String(chunk)))
  req.on('end', () => {
    wire.push({ body, authorization: req.headers.authorization })
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end('{"data":{}}')
  })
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

type Entry = { readonly name: string; readonly value: string }
interface Stored {
  readonly localStorage?: readonly Entry[]
  readonly sessionStorage?: readonly Entry[]
  readonly indexedDB?: readonly object[]
}

/** A persona whose recorded sign-in minted its bearer at `POST signInPath`; `refreshPath` is the operator's `refreshUrl`. */
function personaOf(
  t: TestContext,
  stored: Stored,
  signInPath = '/graphql',
  refreshPath?: string,
): ResolvedPersona {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-refresh-custody-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const seen = { status: 200, responseHeaders: {} }
  const custodyManifest = captureCustodyManifest({
    exchanges: [
      {
        requestBody: { kind: 'empty' },
        ...{ ...seen, method: 'POST', url: origin + signInPath, requestHeaders: {} },
        responseBody: JSON.stringify({ data: { login: { access: ACCESS, refresh: REFRESH } } }),
      },
      {
        requestBody: { kind: 'empty' },
        ...{ ...seen, method: 'POST', url: `${origin}/graphql` },
        requestHeaders: { authorization: `Bearer ${ACCESS}` },
      },
    ],
    onEvent: () => {},
  })
  assert.deepEqual(custodyManifest.refreshTuples, [{ origin, method: 'POST', path: signInPath }])
  const { id: projectId } = store.createProject({
    ...{ requestId: randomUUID(), name: 'Custody', seeds: [origin] },
  })
  const { id } = createBrowserSessionPersona(store, {
    ...{ requestId: randomUUID(), projectId, handle: 'ada', roleLabel: 'member' },
    originAllowlist: [origin],
    ...(refreshPath === undefined ? {} : { refreshUrl: origin + refreshPath }),
    storageState: {
      ...{ v: 1, kind: 'browser_session', targetOrigin: origin, capturedAt: 1 },
      storageState: { cookies: [], origins: [{ origin, localStorage: [], ...stored }] },
      observedHeadersByOrigin: { [origin]: { Authorization: `Bearer ${ACCESS}` } },
      custodyManifest,
    },
  })
  return resolveRunPersonas(store, projectId, [id]).get('ada')!
}

/** One page `fetch` through the real wire tap: the refusals it met, and whether it reached the app. */
async function post(
  persona: ResolvedPersona,
  body: string,
  { path = '/graphql', contentType = 'application/json' } = {},
) {
  wire.length = 0
  const denied: string[] = []
  const route: WireTapRoute = {
    request: () => ({
      url: () => origin + path,
      method: () => 'POST',
      headers: () => ({ 'content-type': contentType }),
      postData: () => body,
      resourceType: () => 'fetch',
      isNavigationRequest: () => false,
      frame: () => ({ parentFrame: () => null }),
    }),
    abort: async () => undefined,
    fulfill: async () => undefined,
  }
  const context = { addInitScript: async () => undefined, route: async () => undefined }
  const grant: Grant = {
    ...{ origin, tier: 3, maxRpsPerOrigin: 1000, personas: new Map([[persona.handle, persona]]) },
    canRead: o => o === origin,
    audit: () => undefined,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
  }
  await interceptBrowserRequest(route, context, wireTapDeps, {
    ...{ broker: new SealedRunBroker(), grant, tier: 3, allowLocalLab: true },
    ...{ assetScope: undefined, pageOrigin: origin, persona: persona.handle, secrets: [] },
    beforeWireSend: async () => undefined,
    ...{ brokerScope: { runId: 'run-shared-graphql' }, quiesceOf: HOP_LEASE_ONLY },
    ...{ requestGuard: UNGUARDED_REQUESTS, timeoutMs: 2_000, signal: AbortSignal.timeout(2_000) },
    xhrBodyBudget: { chars: 0 },
    onDenied: d => void denied.push(d.reason.kind === 'policy' ? d.reason.code : d.reason.kind),
    onRecord: () => undefined,
  })
  return { denied, sent: [...wire] }
}

const gql = (query: string, variables: object = {}) => JSON.stringify({ query, variables })
const READ = gql('query Invoice($id: ID!) { invoice(id: $id) { total } }', { id: 'inv-2' })
const WRITE = gql('mutation Rename($id: ID!) { rename(id: $id) { id } }', { id: 'inv-2' })
const SPEND = gql('mutation R($t: String!) { refresh(token: $t) { access } }', { t: REFRESH })
const TOKENS = [
  { name: 'access', value: ACCESS },
  { name: 'refresh', value: REFRESH },
]

test('app queries and mutations on the sign-in endpoint reach the app as the persona', async t => {
  const persona = personaOf(t, { localStorage: TOKENS })
  for (const body of [READ, WRITE])
    assert.deepEqual(await post(persona, body), {
      denied: [],
      sent: [{ body, authorization: `Bearer ${ACCESS}` }],
    })
})

test('a mutation carrying the stored refresh token never leaves, wherever the page keeps it', async t => {
  const blob = [{ name: 'auth', value: JSON.stringify({ session: { refresh: REFRESH } }) }]
  const record = { key: 'me', value: { refresh: REFRESH } }
  const indexedDB = [{ name: 'auth', version: 1, stores: [{ name: 's', records: [record] }] }]
  for (const stored of [
    { localStorage: TOKENS },
    { localStorage: blob },
    { sessionStorage: TOKENS },
    { indexedDB },
  ])
    assert.deepEqual(await post(personaOf(t, stored), SPEND), { denied: REFUSED, sent: [] })
  const persona = personaOf(t, { localStorage: TOKENS })
  const inline = gql(`mutation { refresh(token: ${JSON.stringify(REFRESH)}) { access } }`)
  const batch = `[${READ},${SPEND}]`
  for (const body of [inline, batch])
    assert.deepEqual(await post(persona, body), { denied: REFUSED, sent: [] })
})

test('a page opened before a host refresh cannot replay the token that refresh retired', async t => {
  const persona = personaOf(t, {
    localStorage: [{ name: 'refresh', value: 'next-0123456789-abc' }],
  })
  const session = { ...persona.session!, scrubTokens: [REFRESH] }
  assert.deepEqual((await post({ ...persona, session }, SPEND)).denied, REFUSED)
  assert.deepEqual((await post({ ...persona, session }, WRITE)).denied, [])
})

test('a REST sign-in route stays refused whatever it carries, and leaves /graphql alone', async t => {
  const persona = personaOf(t, { localStorage: TOKENS }, '/token')
  const form = { path: '/token', contentType: 'application/x-www-form-urlencoded' }
  const grant = new URLSearchParams({ grant_type: 'refresh_token', refresh_token: REFRESH })
  for (const [body, at] of [
    ['{}', { path: '/token' }],
    [grant.toString(), form],
  ] as const)
    assert.deepEqual(await post(persona, body, at), { denied: REFUSED, sent: [] })
  assert.deepEqual((await post(persona, WRITE)).denied, [])
})

test('a renewal route only the operator declared is refused, and everything beside it is sent', async t => {
  const renew = { path: '/session/renew' }
  const body = JSON.stringify({ refresh: REFRESH })
  const declared = personaOf(t, { localStorage: TOKENS }, '/token', renew.path)
  assert.deepEqual(await post(declared, body, renew), { denied: REFUSED, sent: [] })
  // The sign-in route the capture did see stays refused too.
  assert.deepEqual(await post(declared, body, { path: '/token' }), { denied: REFUSED, sent: [] })
  for (const path of ['/session', '/session/renew/history', '/graphql'])
    assert.deepEqual((await post(declared, WRITE, { path })).denied, [])
  // The same route on a persona with no declaration is an ordinary app write.
  const undeclared = personaOf(t, { localStorage: TOKENS }, '/token')
  assert.deepEqual((await post(undeclared, WRITE, renew)).denied, [])
})

test('a declared renewal route the whole app shares refuses only the write that spends a token', async t => {
  const persona = personaOf(t, { localStorage: TOKENS }, '/token', '/graphql')
  assert.deepEqual(await post(persona, SPEND), { denied: REFUSED, sent: [] })
  for (const body of [READ, WRITE]) assert.deepEqual((await post(persona, body)).denied, [])
})
