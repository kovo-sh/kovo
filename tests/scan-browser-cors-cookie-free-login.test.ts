/**
 * Which login a cross-origin request the app permits only without credentials rides, and that no cookie comes back into
 * it: after a renewal, inside a lab fork, on a page with a jar of its own. Real wire tap, broker and loopback apps, no
 * Chromium. (The pages themselves are in `ui/scan-browser-cors-cookie-free.test.ts`.)
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { test, type TestContext } from 'node:test'
import { markerCookiesOf } from '../src/server/boundary/browser/browser-credentials-mode.ts'
import {
  classifyBrowserHttpRequest,
  resolvePersonaForBrowserRequest,
} from '../src/server/boundary/browser/scoped-browser.ts'
import {
  HOP_LEASE_ONLY,
  interceptBrowserRequest,
  type WireTapBrokerScope,
  type WireTapRoute,
  type WireTapSite,
} from '../src/server/boundary/browser/wire-tap.ts'
import { answeredExchangeOf } from '../src/server/boundary/browser/wire-tap-delivery.ts'
import { operationLedgerForRun } from '../src/server/boundary/ledger/operation-ledger.ts'
import type { ProveHopRequest } from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import { toBrokerRequest } from '../src/server/engine/live-egress.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  dispatchPreparedExchange,
  prepareExchange,
} from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { realEgressContext } from './helpers/real-egress-context.ts'
import { realGrant, type RealPersona, type SignedIn } from './helpers/real-grant.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PAGE = 'http://127.0.0.1:9'

/** One session of the persona, by its number: a cookie and a token. */
const cookieOf = (n: number) => `sid=loginFreeSession${n}`
const tokenOf = (n: number) => `Bearer loginFreeToken${n}`
const signedInAs = (n: number): SignedIn => ({
  cookies: [{ name: 'sid', value: `loginFreeSession${n}`, domain: '127.0.0.1', path: '/' }],
  headers: { Authorization: tokenOf(n) },
})

interface Arrival {
  readonly url: string
  readonly cookie: string
  readonly authorization: string
}

/** An app that permits every cross-origin request, without credentials only. */
async function app(
  t: TestContext,
  answer: (arrival: Arrival, res: ServerResponse) => void = (_arrival, res) => void res.end('ok'),
) {
  const arrivals: Arrival[] = []
  const { origin } = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    res.setHeader('access-control-allow-origin', '*')
    res.setHeader('access-control-allow-headers', '*')
    res.setHeader('access-control-allow-methods', '*')
    if (req.method === 'OPTIONS') return void res.writeHead(204).end()
    const { cookie = '', authorization = '' } = req.headers
    const arrival = { url: req.url ?? '/', cookie, authorization }
    arrivals.push(arrival)
    res.setHeader('content-type', 'text/plain')
    answer(arrival, res)
  })
  return { origin, arrivals }
}

/** How `viewer` signs in: with the login, or with a credential of its own. */
type Credential<P = RealPersona> = P extends RealPersona ? Omit<P, 'handle'> : never
const LOGIN: Credential = { authKind: 'login', signedIn: signedInAs(1) }

/** A page of `viewer` whose requests to `target` go through the wire tap and one broker. */
function pageOf(
  t: TestContext,
  target: string,
  credential: Credential = LOGIN,
  scope: WireTapBrokerScope = {},
) {
  const { grant, broker, run, signInAgain } = realGrant(t, {
    origins: [PAGE, target],
    personas: [
      { ...credential, handle: 'viewer', tenantRef: 'org-a' },
      { authKind: 'login', handle: 'peer', tenantRef: 'org-a', signedIn: signedInAs(9) },
    ],
  })
  const runId = run.id
  /**
   * Send one request; `origin`: the page's (`null`: none, a request of the app to itself); `cookie`: what Chromium showed.
   */
  const send = async (
    path: string,
    origin: string | null,
    as = 'viewer',
    method = 'GET',
    cookie?: string,
  ) => {
    let status = 0
    let speaker: string | null | undefined
    const headers = {
      authorization: 'Bearer page-token',
      ...(origin === null ? {} : { origin }),
      ...(cookie === undefined ? {} : { cookie }),
    }
    const route: WireTapRoute = {
      request: () => ({
        ...{ url: () => `${target}${path}`, method: () => method, headers: () => headers },
        ...{ postData: () => null, resourceType: () => 'fetch', isNavigationRequest: () => false },
        frame: () => ({ parentFrame: () => null }),
      }),
      abort: async () => undefined,
      fulfill: async res => void (status = res.status ?? 0),
    }
    const site: WireTapSite = {
      ...{ broker, tier: 3, allowLocalLab: true, assetScope: undefined, grant },
      ...{ persona: as, pageOrigin: origin === PAGE ? PAGE : target },
      beforeWireSend: async () => undefined,
      ...{ brokerScope: { runId, ...scope }, quiesceOf: HOP_LEASE_ONLY },
      ...{ requestGuard: UNGUARDED_REQUESTS, secrets: [], timeoutMs: 4_000 },
      ...{ signal: AbortSignal.timeout(8_000), xhrBodyBudget: { chars: 0 } },
      onDenied: () => undefined,
      onRecord: (_record, event) => void (speaker = answeredExchangeOf(event)?.personaHandle),
    }
    await interceptBrowserRequest(
      route,
      { route: async () => undefined },
      { classify: classifyBrowserHttpRequest, resolvePersona: resolvePersonaForBrowserRequest },
      site,
    )
    const row = operationLedgerForRun(runId)
      .snapshot()
      .rows.find(r => r.routeTemplate === path)
    return { status, speaker, ledger: row?.persona }
  }
  return { broker, send, signInAgain }
}

const sentOf = (arrivals: readonly Arrival[]) =>
  arrivals.map(({ cookie, authorization }) => ({ cookie, authorization }))

test('a renewed login retries with its new token and no cookie', async t => {
  const { origin, arrivals } = await app(t, ({ authorization }, res) =>
    res.writeHead(authorization === tokenOf(2) ? 200 : 401).end('answer'),
  )
  const page = pageOf(t, origin)
  let renewals = 0
  page.broker.setReauth(async () => {
    renewals += 1
    page.signInAgain('viewer', signedInAs(2))
    return { kind: 'refreshed' }
  })
  const got = await page.send('/items', PAGE)
  assert.deepEqual(sentOf(arrivals), [
    { cookie: '', authorization: tokenOf(1) },
    { cookie: '', authorization: tokenOf(2) },
  ])
  assert.equal(renewals, 1)
  assert.deepEqual(got, { status: 200, speaker: 'viewer', ledger: 'viewer' })
})

test('in a lab fork the token goes out alone, and so does that of a login on the fork', async t => {
  const live = await app(t)
  const fork = await app(t, ({ url, authorization }, res) =>
    res.writeHead(url === '/expired' && authorization !== tokenOf(2) ? 401 : 200).end('answer'),
  )
  const forkDial = {
    ...{ forkId: 'f1', loopbackOrigin: fork.origin, canonicalOrigin: live.origin },
    ...{ s0Epoch: null, templateId: null },
  }
  const page = pageOf(t, live.origin, LOGIN, { forkDial })
  const logins: string[] = []
  page.broker.setMintIsolatedSession(async ({ universe }) => {
    logins.push(universe.kind)
    return mintedLogin({ headers: { Cookie: cookieOf(2), Authorization: tokenOf(2) } })
  })
  // A sandboxed frame of the target's own page: the only cross-origin page a fork's target sees.
  const byToken = { status: 200, speaker: 'viewer', ledger: 'viewer' }
  assert.deepEqual(await page.send('/items', 'null'), byToken)
  assert.deepEqual(sentOf(fork.arrivals), [{ cookie: '', authorization: tokenOf(1) }])
  assert.deepEqual(logins, [])
  assert.deepEqual(await page.send('/expired', 'null'), byToken)
  assert.deepEqual(sentOf(fork.arrivals.slice(1)), [
    { cookie: '', authorization: tokenOf(1) },
    { cookie: '', authorization: tokenOf(2) },
  ])
  assert.deepEqual(logins, ['fork'])
  assert.deepEqual(live.arrivals, [])
})

test("a page with a jar of its own sends its own login's token, and its jar stays as it was", async t => {
  const { origin, arrivals } = await app(t, ({ url }, res) =>
    res.setHeader('set-cookie', `seen_${url.slice(1)}=cookieValue1; Path=/`).end('ok'),
  )
  const page = pageOf(t, origin, LOGIN, { session: 'page-lease-1' })
  let logins = 0
  page.broker.setMintIsolatedSession(async () => {
    const n = 5 + (logins += 1)
    return mintedLogin({ headers: { Cookie: cookieOf(n), Authorization: tokenOf(n) } })
  })
  await page.send('/enter', null)
  const free = await page.send('/free', PAGE)
  await page.send('/again', null)
  const jarred = `${cookieOf(6)}; seen_enter=cookieValue1`
  assert.deepEqual(
    sentOf(arrivals).map(({ cookie, ...rest }) => ({
      cookie: cookie.split('; ').sort().reverse().join('; '),
      ...rest,
    })),
    [
      { cookie: cookieOf(6), authorization: tokenOf(6) },
      { cookie: '', authorization: tokenOf(6) },
      { cookie: jarred, authorization: tokenOf(6) },
    ],
  )
  assert.equal(logins, 1)
  assert.deepEqual(free, { status: 200, speaker: 'viewer', ledger: 'viewer' })
})

test('the header a persona declares as its credential speaks for it, whatever its name', async t => {
  // Elsewhere a header of this name selects a tenant and signs nobody in.
  const keys: unknown[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    const permits = { 'access-control-allow-origin': '*', 'access-control-allow-headers': '*' }
    if (req.method !== 'OPTIONS')
      keys.push([req.headers['x-tenant-id'], req.headers['x-region'], req.headers.cookie])
    res.writeHead(200, permits).end('ok')
  })
  const routingHeaders = { 'X-Region': 'eu-1' }
  const declared = {
    authKind: 'header',
    headerName: 'X-Tenant-Id',
    secret: 'tenantPass42',
  } as const
  const byHeader = pageOf(t, origin, { ...declared, routingHeaders })
  assert.equal((await byHeader.send('/items', PAGE)).speaker, 'viewer')
  // Clean twin: with the credential in a cookie, the header beside it names a region and nobody.
  const cookie = { authKind: 'cookie', secret: cookieOf(1) } as const
  const byCookie = pageOf(t, origin, { ...cookie, routingHeaders })
  assert.equal((await byCookie.send('/items', PAGE)).speaker, null)
  assert.deepEqual(keys, [
    ['tenantPass42', 'eu-1', undefined],
    [undefined, undefined, undefined],
  ])
})

test("the broker's own read before such a write carries no cookie either", async t => {
  const { origin, arrivals } = await app(t, ({ url, authorization }, res) => {
    const id = authorization === tokenOf(1) ? 3 : 2
    const me = { id, username: `user${id}`, email: `user${id}@app-a.example` }
    res.setHeader('content-type', 'application/json')
    res.end(JSON.stringify(url.startsWith('/api/users/') ? me : { ok: true }))
  })
  const page = pageOf(t, origin)
  // Two accounts read who they are, so the host knows the page's own id and looks it up before a write that names it.
  await page.send('/api/users/me', null, 'peer')
  await page.send('/api/users/me', null)
  await page.send('/api/timesheets/3', PAGE, 'viewer', 'PATCH')
  assert.deepEqual(arrivals.slice(2), [
    { url: '/api/users/3', cookie: '', authorization: tokenOf(1) },
    { url: '/api/timesheets/3', cookie: '', authorization: tokenOf(1) },
  ])
})

test('a request that fails on the wire is listed as whoever it was sent for', async t => {
  const { origin } = await app(t, (_arrival, res) => void res.destroy())
  assert.equal((await pageOf(t, origin).send('/items', PAGE)).ledger, 'viewer')
  const page = pageOf(t, origin, { authKind: 'cookie', secret: cookieOf(1) })
  assert.equal((await page.send('/items', PAGE)).ledger, null)
})

for (const [sameSite, rides] of [
  ['Lax', false],
  ['Strict', false],
  ['None', true],
] as const)
  test(`a request from another site is listed as whoever it was sent for: a ${sameSite} session`, async t => {
    for (const breaks of [false, true]) {
      const cookies: (string | undefined)[] = []
      const { origin } = await listenDisposable(t, (req, res) => {
        const permits = {
          'access-control-allow-origin': PAGE,
          'access-control-allow-headers': 'authorization',
          'access-control-allow-credentials': 'true',
        }
        if (req.method !== 'OPTIONS') cookies.push(req.headers.cookie)
        if (req.method !== 'OPTIONS' && breaks) return void res.destroy()
        res.writeHead(200, permits).end('ok')
      })
      const [name, value] = cookieOf(1).split('=') as [string, string]
      const held = {
        ...{ name, value, domain: '127.0.0.1', path: '/', sameSite, issuedSameSite: sameSite },
        ...(rides ? { secure: true } : {}),
      }
      const page = pageOf(t, origin, { authKind: 'login', signedIn: { cookies: [held] } })
      const marker = markerCookiesOf('127.0.0.1').find(m => m.sameSite === 'None')!
      const shown = `${marker.name}=${marker.value}`
      const got = await page.send('/items', PAGE, 'viewer', 'GET', shown)
      const who = rides ? 'viewer' : null
      assert.deepEqual([cookies.at(-1), got.ledger], [rides ? cookieOf(1) : undefined, who])
      if (!breaks) assert.deepEqual([got.status, got.speaker], [200, who])
    }
  })

test('neither a proof script nor an agent request reaches the fields', async t => {
  const sent: ProveHopRequest[] = []
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    ...{ runId: 'run-cors-login-script', targetOrigin: 'https://app-a.example' },
    send: async (_persona, req) => {
      sent.push(req)
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{}' }
    },
    personas: attestedPersonas([
      { id: 'viewer', tenant: 't1', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
  })
  const { state } = openRoundSandbox(
    ...([core, 1, 1, { args: {} }, new Set<string>(), new Map()] as const),
    [],
    ...([PROOF_ROUND_IO, null] as const),
  )
  const hostFields = { hostTokenAlone: true, hostCrossSite: 'subresource' } as const
  const script = { url: '/items', method: 'GET', ...hostFields }
  const prepared = await prepareExchange(core, state, 'viewer', script, false)
  await dispatchPreparedExchange(core, state, prepared)
  assert.equal(sent.length, 1)
  for (const field of Object.keys(hostFields))
    assert.ok(!(field in sent[0]!), 'the prove host copies the fields it knows')

  // The one map of a script's and an agent's request onto the broker's.
  const asked: Parameters<typeof toBrokerRequest>[1] & typeof hostFields = {
    ...{ origin: 'https://app-a.example', method: 'GET', path: '/items', ...hostFields },
    ...{ headers: {}, hopCustody: 'isolated_prove', round: { kind: 'no_round', reason: 'test' } },
  }
  const engine = realEgressContext(
    realGrant(t, { environment: 'public', origins: ['https://app-a.example'] }),
  )
  const { brokerReq } = toBrokerRequest(engine, asked, () => {})
  assert.equal(brokerReq.pathAndQuery, '/items')
  for (const field of Object.keys(hostFields)) assert.ok(!(field in brokerReq))
})
