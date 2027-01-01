/**
 * Kovo's browsers follow a lab's faked vendor pages (transparent mode) through the lab's egress gate:
 *
 * - a lab context reaches a faked host (`checkout.stripe.com`) through the gate's CONNECT and accepts the lab-CA
 *   certificate; the same host outside the lab (no routes, or another lab's CA) is refused; a non-declared host is
 *   never a vendor hop;
 * - a vendor hop carries no persona credential or cookie (only the cookies the vendor itself set);
 * - the scan browser answers vendor hops outside the broker (never recorded) and follows the app's redirect there; the
 *   sign-in browser's route guard answers them the same way;
 * - only a local-lab project registers routes, and scan scope never admits a vendor host.
 *
 * Outer edges only: a 127.0.0.1 CONNECT proxy stands in for the lab gate, a 127.0.0.1 HTTPS server for the Emulate
 * sidecar's front, its leaf issued by the CLI's real lab CA code. Nothing resolves real DNS or touches the network.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import http from 'node:http'
import https from 'node:https'
import net, { type AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, test } from 'node:test'
import tls from 'node:tls'
import { pathToFileURL } from 'node:url'

const DATA = mkdtempSync(join(tmpdir(), 'kovo-lab-vendor-routes-'))
process.env.KOVO_ALLOW_LOCAL_LAB = '1'
after(() => rmSync(DATA, { recursive: true, force: true }))

const { registerLabVendorRoutesSchema } = await import('../src/domain.ts')
const { answerLabVendorHop } = await import('../src/server/boundary/egress/lab-vendor-hop.ts')
const { LabVendorSession, matchLabVendorHost } =
  await import('../src/server/boundary/egress/lab-vendor-route.ts')
const { registerLabVendorRoutes, projectLabVendorRoutes } =
  await import('../src/server/boundary/custody/lab-vendor-routes.ts')
const { HOP_LEASE_ONLY, interceptBrowserRequest } =
  await import('../src/server/boundary/browser/wire-tap.ts')
const { documentRedirectTarget } =
  await import('../src/server/boundary/browser/wire-tap-navigation.ts')
const { classifyBrowserHttpRequest, resolvePersonaForBrowserRequest } =
  await import('../src/server/boundary/browser/scoped-browser.ts')
const { createSubresourcePinStore, gatedSiteOf, PassiveSubresourceGate } =
  await import('../src/server/boundary/browser/passive-subresource-gate.ts')
const { forkConfinedGrant, PassiveSubresourceLedger } =
  await import('../src/server/boundary/browser/scoped-browser-request-policy.ts')
const { resolveAuthOriginPolicy } =
  await import('../src/server/boundary/auth/auth-origin-policy.ts')
const { createAuthWireObserver } = await import('../src/server/boundary/auth/auth-wire-observer.ts')
const { RequestBroker } = await import('../src/server/boundary/transport/broker.ts')
const { asRawCallerHeaders } = await import('../src/server/core/http/header-planes.ts')
type AuthBrowserContext =
  import('../src/server/boundary/auth/auth-browser-driver.ts').AuthBrowserContext
const { installFormLoginRouteGuard } =
  await import('../src/server/boundary/auth/persona-auth-browser.ts')
const { Store } = await import('../src/server/store.ts')
type WireTapSite = import('../src/server/boundary/browser/wire-tap.ts').WireTapSite
type WireTapRoute = import('../src/server/boundary/browser/wire-tap.ts').WireTapRoute
type Grant = import('../src/server/boundary/transport/broker.ts').Grant
type LabVendorRoutes = import('../src/domain.ts').LabVendorRoutes

const ROOT = resolve(import.meta.dirname, '..')
const cli = (rel: string) => import(pathToFileURL(join(ROOT, 'packages', 'cli', 'src', rel)).href)
const labCa = await cli('lab-ca.mjs')
const vendorRoutesCli = await cli('lab-vendor-routes.mjs')

const CHECKOUT = 'checkout.stripe.com'
const PORTAL = 'billing.stripe.com'
const APP = 'http://app-a-web:3000'
const PERSONA_SESSION = 'sid=persona-session-cookie-0001'
const PERSONA_PASSWORD = 'persona-password-Zx81'
const NOW = Date.now()

interface SeenRequest {
  readonly method: string
  readonly url: string
  readonly headers: http.IncomingHttpHeaders
  readonly body: string
}

/** The Emulate sidecar's HTTPS front (a lab-CA leaf for the faked hosts) and a CONNECT gate in front of it. */
async function labFixture(
  t: { after: (fn: () => void | Promise<void>) => void },
  leafCa = labCa.createLabCa('app-a', NOW),
) {
  const ca = leafCa
  const leaf = labCa.issueLeaf(ca, [CHECKOUT, PORTAL], NOW)
  const seen: SeenRequest[] = []
  const front = https.createServer({ key: leaf.key, cert: leaf.cert }, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c))
    req.on('end', () => {
      seen.push({
        method: req.method ?? '',
        url: req.url ?? '',
        headers: req.headers,
        body: Buffer.concat(chunks).toString(),
      })
      if (req.url === '/session') {
        res.writeHead(200, {
          'content-type': 'text/html',
          'set-cookie': '__vendor_sid=v1; Path=/; Secure',
        })
        res.end('<p>fake checkout</p>')
        return
      }
      res.writeHead(200, { 'content-type': 'text/html' })
      res.end(`<p>fake ${req.headers.host}${req.url}</p>`)
    })
  })
  await new Promise<void>(r => front.listen(0, '127.0.0.1', r))
  const frontPort = (front.address() as AddressInfo).port
  const connects: string[] = []
  const gate = http.createServer((_req, res) => {
    res.writeHead(400)
    res.end()
  })
  const tunnels = new Set<net.Socket>()
  gate.on('connect', (req, socket: net.Socket, head) => {
    connects.push(String(req.url))
    tunnels.add(socket)
    const [host, port] = String(req.url).split(':')
    if ((host !== CHECKOUT && host !== PORTAL) || port !== '443') {
      socket.end('HTTP/1.1 403 Forbidden\r\nconnection: close\r\n\r\n')
      return
    }
    const upstream = net.connect(frontPort, '127.0.0.1', () => {
      tunnels.add(upstream)
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      if (head.length > 0) upstream.write(head)
      upstream.pipe(socket).pipe(upstream)
    })
    upstream.on('error', () => socket.destroy())
    socket.on('error', () => upstream.destroy())
  })
  await new Promise<void>(r => gate.listen(0, '127.0.0.1', r))
  const gatePort = (gate.address() as AddressInfo).port
  t.after(async () => {
    for (const s of tunnels) s.destroy()
    gate.closeAllConnections()
    front.closeAllConnections()
    await Promise.all([new Promise(r => gate.close(r)), new Promise(r => front.close(r))])
  })
  const routes: LabVendorRoutes = {
    kind: 'gate',
    proxy: { host: '127.0.0.1', port: gatePort },
    caPem: ca.cert,
    hosts: [
      { host: CHECKOUT, vendor: 'stripe', label: 'Stripe' },
      { host: PORTAL, vendor: 'stripe', label: 'Stripe' },
    ],
  }
  return { routes, seen, connects, gatePort, ca }
}

const vendorOf = (routes: LabVendorRoutes, href: string) => {
  const match = matchLabVendorHost(routes, new URL(href))
  assert.equal(match.kind, 'vendor', `${href} is a vendor hop`)
  return match as Extract<typeof match, { kind: 'vendor' }>
}
const signal = () => AbortSignal.timeout(5_000)

test('a lab context reaches a faked vendor host through the lab gate and accepts its lab-CA certificate', async t => {
  const lab = await labFixture(t)
  const session = new LabVendorSession()
  const outcome = await session.exchange(
    vendorOf(lab.routes, `https://${CHECKOUT}/c/pay/cs_test_1?x=1`),
    {
      method: 'GET',
      url: new URL(`https://${CHECKOUT}/c/pay/cs_test_1?x=1`),
      headers: asRawCallerHeaders({ accept: 'text/html' }),
      body: null,
    },
    [],
    signal(),
  )
  assert.equal(outcome.kind, 'answered')
  if (outcome.kind !== 'answered') return
  assert.equal(outcome.response.status, 200)
  assert.equal(outcome.response.body.toString(), `<p>fake ${CHECKOUT}/c/pay/cs_test_1?x=1</p>`)
  assert.deepEqual(
    lab.connects,
    [`${CHECKOUT}:443`],
    'one CONNECT to the gate, by vendor name: no DNS lookup of the host',
  )
  assert.equal(lab.seen[0]?.headers.host, CHECKOUT)
  assert.equal(
    lab.seen[0]?.headers['accept-encoding'],
    'identity',
    'the page body needs no decoding',
  )
})

test('the same faked host outside the lab is refused: no route for a non-lab target, and the lab CA is trusted nowhere else', async t => {
  const lab = await labFixture(t)
  // A non-lab target (or a public project) has no routes: the host is never a vendor hop there.
  assert.equal(
    matchLabVendorHost({ kind: 'none' }, new URL(`https://${CHECKOUT}/`)).kind,
    'not_vendor',
  )
  // The fake's certificate is not trusted by the public roots: TLS through the very same gate tunnel fails.
  const tunnel = await new Promise<net.Socket>((ok, fail) => {
    const s = net.connect(lab.gatePort, '127.0.0.1', () =>
      s.write(`CONNECT ${CHECKOUT}:443 HTTP/1.1\r\nhost: ${CHECKOUT}:443\r\n\r\n`),
    )
    s.once('data', () => ok(s))
    s.once('error', fail)
  })
  const publicTrust = await new Promise<string>(ok => {
    const secure = tls.connect({ socket: tunnel, servername: CHECKOUT })
    secure.once('secureConnect', () => {
      secure.destroy()
      ok('trusted')
    })
    secure.once('error', e => ok((e as NodeJS.ErrnoException).code ?? e.message))
  })
  assert.notEqual(publicTrust, 'trusted', 'the lab CA is never in the default trust store')
  // Another lab's routes (its own CA) never accept this lab's fake.
  const other = { ...lab.routes, caPem: labCa.createLabCa('app-b', NOW).cert } as LabVendorRoutes
  const refused = await new LabVendorSession().exchange(
    vendorOf(other, `https://${CHECKOUT}/`),
    {
      method: 'GET',
      url: new URL(`https://${CHECKOUT}/`),
      headers: asRawCallerHeaders({}),
      body: null,
    },
    [],
    signal(),
  )
  assert.equal(refused.kind === 'refused' && refused.code, 'tls_untrusted')
  assert.equal(lab.seen.length, 0, 'no request reached the fake without the right CA')
})

test('a non-declared host is never a vendor hop, and the gate refuses a CONNECT for it', async t => {
  const lab = await labFixture(t)
  for (const href of [
    'https://api.example.test/',
    `http://${CHECKOUT}/`,
    `https://${CHECKOUT}:8443/`,
    `https://user:pw@${CHECKOUT}/`,
    `https://sub.${CHECKOUT}/`,
  ])
    assert.equal(matchLabVendorHost(lab.routes, new URL(href)).kind, 'not_vendor', href)
  assert.equal(
    matchLabVendorHost(lab.routes, new URL(`https://${CHECKOUT.toUpperCase()}./x`)).kind,
    'vendor',
  )
  // A route list naming a host the gate does not fake fails closed at the gate (never through ordinary DNS).
  const stale = {
    ...lab.routes,
    hosts: [{ host: 'api.example.test', vendor: 'x', label: 'X' }],
  } as LabVendorRoutes
  const outcome = await new LabVendorSession().exchange(
    vendorOf(stale, 'https://api.example.test/'),
    {
      method: 'GET',
      url: new URL('https://api.example.test/'),
      headers: asRawCallerHeaders({}),
      body: null,
    },
    [],
    signal(),
  )
  assert.equal(outcome.kind === 'refused' && outcome.code, 'gate_refused')
})

test('no persona credential or cookie reaches the vendor host; only the cookies it set come back to it', async t => {
  const lab = await labFixture(t)
  const session = new LabVendorSession()
  const hop = (
    path: string,
    headers: Record<string, string>,
    body: Buffer | null = null,
    method = 'GET',
  ) =>
    session.exchange(
      vendorOf(lab.routes, `https://${CHECKOUT}${path}`),
      {
        method,
        url: new URL(`https://${CHECKOUT}${path}`),
        headers: asRawCallerHeaders(headers),
        body,
      },
      [PERSONA_PASSWORD, PERSONA_SESSION],
      signal(),
    )
  const first = await hop('/session', {
    Authorization: 'Bearer page-token',
    cookie: 'app_csrf=abc',
    'proxy-authorization': 'Basic eA==',
  })
  assert.equal(first.kind, 'answered')
  if (first.kind === 'answered')
    assert.ok(
      !first.response.headers.some(([name]) => name.toLowerCase() === 'set-cookie'),
      'the vendor cookie stays host-side',
    )
  const sent = lab.seen[0]!.headers
  for (const name of ['authorization', 'cookie', 'proxy-authorization'])
    assert.equal(sent[name], undefined, `${name} never reaches the vendor host`)
  await hop('/next', {})
  assert.equal(
    lab.seen[1]!.headers.cookie,
    '__vendor_sid=v1',
    'only the cookie the vendor set is sent back',
  )
  const before = lab.seen.length
  const leaked = await hop(
    '/pay',
    { 'content-type': 'application/x-www-form-urlencoded' },
    Buffer.from(`pw=${encodeURIComponent(PERSONA_PASSWORD)}`),
    'POST',
  )
  assert.equal(leaked.kind === 'refused' && leaked.code, 'persona_secret_in_request')
  const inUrl = await hop(`/pay?s=${encodeURIComponent(PERSONA_SESSION)}`, {})
  assert.equal(inUrl.kind === 'refused' && inUrl.code, 'persona_secret_in_request')
  assert.equal(
    lab.seen.length,
    before,
    'a hop holding a persona secret is refused before it is sent',
  )
  // Another host never gets this host's cookie.
  await session.exchange(
    vendorOf(lab.routes, `https://${PORTAL}/p/session`),
    {
      method: 'GET',
      url: new URL(`https://${PORTAL}/p/session`),
      headers: asRawCallerHeaders({}),
      body: null,
    },
    [],
    signal(),
  )
  assert.equal(lab.seen.at(-1)!.headers.cookie, undefined)
})

/** A WireTap site for a lab run whose broker must never be reached by a vendor hop. */
function labSite(routes: LabVendorRoutes) {
  const denied: string[] = []
  const records: unknown[] = []
  const grant: Grant = {
    canRead: origin => origin === APP,
    audit: () => undefined,
    tier: 1,
    allowLocalLab: true,
    labVendorRoutes: routes,
  }
  const never = (what: string) => async () => assert.fail(`a vendor hop never ${what}`)
  const site: WireTapSite = {
    // The real broker over an outer-edge resolver and transport that fail the test if a vendor hop ever reaches them.
    broker: new RequestBroker({
      resolve: never('resolves through the broker'),
      transport: never('enters the broker'),
    }),
    grant,
    tier: 1,
    allowLocalLab: true,
    assetScope: undefined,
    pageOrigin: APP,
    persona: 'admin',
    brokerScope: { runId: 'run-lab-vendor' },
    beforeWireSend: async () => undefined,
    quiesceOf: HOP_LEASE_ONLY,
    requestGuard: { kind: 'unguarded' },
    secrets: [{ value: PERSONA_SESSION, placeholder: '[redacted:session]' }],
    timeoutMs: 5_000,
    signal: AbortSignal.timeout(5_000),
    xhrBodyBudget: { chars: 0 },
    onDenied: d => denied.push(`${d.reason.kind}:${d.origin}`),
    onRecord: rec => records.push(rec),
  }
  return { site, denied, records }
}

function documentRoute(url: string) {
  const out: { fulfilled: { status?: number; body?: unknown } | null; aborted: string | null } = {
    fulfilled: null,
    aborted: null,
  }
  const route: WireTapRoute = {
    request: () => ({
      url: () => url,
      method: () => 'GET',
      headers: () => ({ accept: 'text/html', cookie: PERSONA_SESSION }),
      postData: () => null,
      resourceType: () => 'document',
      isNavigationRequest: () => true,
      frame: () => ({ parentFrame: () => null }),
    }),
    abort: async code => {
      out.aborted = code ?? 'aborted'
    },
    fulfill: async response => {
      out.fulfilled = response
    },
  }
  return { route, out }
}

const wireDeps = {
  classify: classifyBrowserHttpRequest,
  resolvePersona: resolvePersonaForBrowserRequest,
}
const noContext = { addInitScript: async () => undefined, route: async () => undefined }

test('the scan browser follows the app redirect to a faked vendor page and answers it outside the broker', async t => {
  const lab = await labFixture(t)
  const { site, denied, records } = labSite(lab.routes)
  // The app's 303 to the hosted checkout is followed (a vendor page), never dropped as an out-of-grant redirect.
  const target = documentRedirectTarget(
    site,
    {
      url: new URL(`${APP}/billing`),
      resourceType: 'document',
      navigation: { kind: 'document_load' },
    } as never,
    303,
    { location: `https://${CHECKOUT}/c/pay/cs_test_1` },
  )
  assert.equal(target?.href, `https://${CHECKOUT}/c/pay/cs_test_1`)
  const { route, out } = documentRoute(`https://${CHECKOUT}/c/pay/cs_test_1`)
  await interceptBrowserRequest(route, noContext, wireDeps, site)
  assert.equal(out.aborted, null)
  assert.equal(out.fulfilled?.status, 200)
  assert.equal(String(out.fulfilled?.body), `<p>fake ${CHECKOUT}/c/pay/cs_test_1</p>`)
  assert.deepEqual(records, [], 'a vendor page is never recorded: never evidence, never a finding')
  assert.deepEqual(denied, [])
  assert.equal(lab.seen[0]?.headers.cookie, undefined, "the persona's session cookie stays home")

  // A host that is neither the app nor a faked vendor host stays blocked from the browser.
  const other = documentRoute('https://api.example.test/')
  await interceptBrowserRequest(other.route, noContext, wireDeps, site)
  assert.equal(other.out.aborted, 'blockedbyclient')
  assert.deepEqual(lab.connects, [`${CHECKOUT}:443`], 'the refused host never reached the gate')

  // A run without lab routes (a public target) refuses the same vendor host, and drops a redirect to it.
  const plain = labSite({ kind: 'none' })
  const refused = documentRoute(`https://${CHECKOUT}/c/pay/cs_test_1`)
  await interceptBrowserRequest(refused.route, noContext, wireDeps, plain.site)
  assert.equal(refused.out.aborted, 'blockedbyclient')
  const dropped = documentRedirectTarget(
    plain.site,
    {
      url: new URL(`${APP}/billing`),
      resourceType: 'document',
      navigation: { kind: 'document_load' },
    } as never,
    303,
    { location: `https://${CHECKOUT}/c/pay/cs_test_1` },
  )
  assert.equal(dropped, null)
})

test("a live page's subresource gate leaves faked vendor subresources to the lab gate, and still refuses every other origin", async t => {
  const lab = await labFixture(t)
  /** One subresource request through the gate in front of the real WireTap handler, as `tapContextOf` assembles it. */
  const load = async (
    grantOf: (grant: Grant) => Grant,
    url: string,
    type: string,
    body?: string,
  ) => {
    const { site: open, denied, records } = labSite(lab.routes)
    const site = { ...open, grant: grantOf(open.grant) }
    const refusals: string[] = []
    const gate = new PassiveSubresourceGate({
      ...{ grant: site.grant, allowLocalLab: true, assetScope: () => undefined },
      ledger: new PassiveSubresourceLedger(),
      pins: createSubresourcePinStore().valueFor(site.grant, 'run-lab-vendor'),
      refuse: (_url, reason) => refusals.push(reason),
    })
    const { route, out } = documentRoute(url)
    const hop: WireTapRoute = {
      ...route,
      request: () => ({
        ...route.request(),
        method: () => (body === undefined ? 'GET' : 'POST'),
        postData: () => body ?? null,
        resourceType: () => type,
        isNavigationRequest: () => false,
      }),
    }
    const policy = { kind: 'document_referenced', gate } as const
    await gate.intercept(hop, r =>
      interceptBrowserRequest(r, noContext, wireDeps, gatedSiteOf(policy, site)),
    )
    return { status: out.fulfilled?.status, aborted: out.aborted, refusals, denied, records }
  }
  const same = (grant: Grant): Grant => grant
  const answered = { status: 200, aborted: null, refusals: [], denied: [], records: [] }
  for (const [type, body] of [
    ['script'],
    ['stylesheet'],
    ['image'],
    ['fetch'],
    ['xhr', '{"card":"4242"}'],
  ] as const)
    assert.deepEqual(await load(same, `https://${CHECKOUT}/${type}`, type, body), answered, type)
  assert.deepEqual(
    lab.seen.map(r => `${r.method} ${r.url} ${r.body}`),
    ['GET /script ', 'GET /stylesheet ', 'GET /image ', 'GET /fetch ', 'POST /xhr {"card":"4242"}'],
  )
  assert.ok(lab.seen.every(r => r.headers.cookie === undefined))

  // Clean twins: an unregistered host, a vendor host off its port, and a fork (which never shares the lab's vendors).
  const dial = { canonicalOrigin: APP } as Parameters<typeof forkConfinedGrant>[1]
  const forked = (grant: Grant): Grant => forkConfinedGrant(grant, dial)
  for (const [grantOf, url] of [
    [same, 'https://cdn.example.test/a.js'],
    [same, `https://${CHECKOUT}:8443/a.js`],
    [forked, `https://${CHECKOUT}/a.js`],
  ] as const) {
    const refused = await load(grantOf, url, 'script')
    assert.equal(refused.aborted, 'blockedbyclient', url)
    assert.deepEqual(refused.refusals, ['unpinned_origin'], url)
  }
  assert.equal(lab.seen.length, 5, 'no refused subresource reached the lab gate')
})

test("the sign-in browser's route guard answers faked vendor pages through the gate, credentialless", async t => {
  const lab = await labFixture(t)
  let handler: Parameters<AuthBrowserContext['route']>[1] | null = null
  // The Playwright context (outer edge): only `route` is reached by the guard.
  const context: AuthBrowserContext = {
    route: async (_url, h) => {
      handler = h
    },
    newPage: async () => assert.fail('no page'),
    cookies: async () => [],
    storageState: async () => assert.fail('no snapshot'),
    close: async () => undefined,
  }
  const policy = resolveAuthOriginPolicy({
    profile: 'form_login',
    targetUrl: new URL(`${APP}/sign-in`),
    allowlist: [APP],
    allowLocalLab: true,
    idpOrigins: [],
    assetOrigins: [],
    scopePolicy: undefined,
    custodyManifest: undefined,
    declaredRefreshUrl: undefined,
  })
  await installFormLoginRouteGuard(
    {
      timeoutMs: 5_000,
      browserHostSafety: async () => assert.fail('a vendor hop never resolves the vendor host'),
    },
    context,
    {
      policy,
      pinnedHosts: new Map(),
      observer: createAuthWireObserver({
        policy,
        exactOriginHeadersOnly: false,
        recordCustody: true,
        onNavigationOrigin: undefined,
        publicHeaders: [],
        provenHeaderNames: new Set(),
      }),
      declaredHeaders: { operator: asRawCallerHeaders({}), lab: [] },
      vendor: {
        routes: lab.routes,
        session: new LabVendorSession(),
        secrets: () => [PERSONA_PASSWORD],
      },
      onRefusedWrite: () => assert.fail('no write or redirect is refused'),
      onRefusedHop: () => assert.fail('no hop is refused'),
      hidden: () => [],
      listedOrigins: new Set(),
    },
  )
  const out: { fulfilled: { status?: number; body?: unknown } | null; aborted: string | null } = {
    fulfilled: null,
    aborted: null,
  }
  const hop = (url: string, body: string | null) =>
    ({
      request: () => ({
        url: () => url,
        method: () => (body === null ? 'GET' : 'POST'),
        resourceType: () => 'document',
        headers: () => ({ cookie: PERSONA_SESSION }),
        postDataBuffer: () => (body === null ? null : Buffer.from(body)),
      }),
      abort: async (code?: string) => {
        out.aborted = code ?? 'aborted'
      },
      continue: async () => assert.fail('a vendor hop never continues on the browser network'),
      fulfill: async (o: { status?: number; body?: unknown }) => {
        out.fulfilled = o
      },
    }) satisfies Parameters<Parameters<AuthBrowserContext['route']>[1]>[0]
  await handler!(hop(`https://${PORTAL}/p/session/bps_1`, null))
  assert.equal(out.fulfilled?.status, 200)
  assert.equal(lab.seen[0]?.headers.cookie, undefined)
  out.fulfilled = null
  await handler!(hop(`https://${PORTAL}/p/login`, `password=${PERSONA_PASSWORD}`))
  assert.equal(out.aborted, 'blockedbyclient', 'the typed password never leaves for a vendor host')
  assert.equal(lab.seen.length, 1)
})

test('only a local-lab project registers routes, the CLI request is the server contract, and scan scope never admits a vendor host', async t => {
  const dir = mkdtempSync(join(DATA, 'store-'))
  const store = new Store(dir)
  t.after(() => store.close())
  const ca = labCa.createLabCa('app-a', NOW)
  const transparent = {
    kind: 'on',
    routes: [
      { host: CHECKOUT, vendor: 'stripe', label: 'Stripe', composeService: 'emulate' },
      { host: PORTAL, vendor: 'stripe', label: 'Stripe', composeService: 'emulate' },
      { host: CHECKOUT, vendor: 'stripe', label: 'Stripe', composeService: 'emulate' },
    ],
    caPem: ca.cert,
    bundlePem: '',
    leaves: [],
  }
  const lab = store.createProject({
    requestId: randomUUID(),
    name: 'Lab · app-a',
    seeds: [APP],
    environment: 'local-lab',
  })
  const request = registerLabVendorRoutesSchema.parse(
    vendorRoutesCli.vendorRoutesRequest(lab.id, transparent, '172.30.7.254', []),
  )
  assert.equal(request.routes.kind, 'gate')
  if (request.routes.kind === 'gate') {
    assert.deepEqual(request.routes.proxy, { host: '172.30.7.254', port: 3128 })
    assert.deepEqual(
      request.routes.hosts.map(h => h.host),
      [PORTAL, CHECKOUT].sort(),
    )
  }
  assert.deepEqual(registerLabVendorRoutes(store, request).hosts, [PORTAL, CHECKOUT].sort())
  assert.equal(projectLabVendorRoutes(store, lab.id).kind, 'gate')
  // A CA private key is never accepted as the CA.
  assert.equal(
    registerLabVendorRoutesSchema.safeParse({
      ...request,
      routes: { ...request.routes, caPem: `${ca.cert}${ca.key}` },
    }).success,
    false,
  )

  const run = store.createRun({
    requestId: randomUUID(),
    projectId: lab.id,
    goal: 'lab vendor scope',
    sourceMode: 'public',
    capabilityTier: 1,
    budgetUsd: 1,
    budgetRequests: 0,
    maxRpsPerOrigin: 1,
    workerConcurrency: 1,
    workerMaxTurns: 1,
  })
  const admitted = store.runsRepo.admitDynamicOrigin({
    runId: run.id,
    origin: `https://${CHECKOUT}`,
    source: 'browser_redirect',
  })
  assert.deepEqual([admitted.admitted, admitted.reason], [false, 'lab_vendor_host'])
  assert.ok(
    !store.run(run.id).candidates.some(c => c.origin === `https://${CHECKOUT}`),
    'never even a candidate',
  )

  // A boot whose lab fakes nothing clears the routes.
  registerLabVendorRoutes(
    store,
    registerLabVendorRoutesSchema.parse(
      vendorRoutesCli.vendorRoutesRequest(lab.id, { kind: 'off' }, '172.30.7.254', []),
    ),
  )
  assert.deepEqual(projectLabVendorRoutes(store, lab.id), { kind: 'none' })

  // The lab's own issuer needs no certificate, so a lab routing nothing else has no CA; any other host needs one.
  const own = { host: 'mock-idp', vendor: 'mock-idp', label: 'OpenID Connect sign-in' }
  const plain = vendorRoutesCli.vendorRoutesRequest(lab.id, { kind: 'off' }, '172.30.7.254', [own])
  assert.equal(plain.routes.caPem, null)
  assert.deepEqual(
    registerLabVendorRoutes(store, registerLabVendorRoutesSchema.parse(plain)).hosts,
    ['mock-idp'],
  )
  const uncertified = { ...plain.routes, hosts: [own, { ...own, host: CHECKOUT }] }
  assert.equal(
    registerLabVendorRoutesSchema.safeParse({ ...plain, routes: uncertified }).success,
    false,
  )

  const pub = store.createProject({
    requestId: randomUUID(),
    name: 'Public',
    seeds: ['https://app.example.test'],
    environment: 'public',
  })
  assert.throws(
    () =>
      registerLabVendorRoutes(store, { ...request, requestId: randomUUID(), projectId: pub.id }),
    /Only a local-lab project/,
  )
  assert.deepEqual(projectLabVendorRoutes(store, pub.id), { kind: 'none' })
})

test('answerLabVendorHop aborts (never continues) a refused hop', async () => {
  const routes: LabVendorRoutes = {
    kind: 'gate',
    proxy: { host: '127.0.0.1', port: 9 },
    caPem: labCa.createLabCa('app-a', NOW).cert,
    hosts: [{ host: CHECKOUT, vendor: 'stripe', label: 'Stripe' }],
  }
  const calls: string[] = []
  const outcome = await answerLabVendorHop(
    {
      fulfill: async () => void calls.push('fulfill'),
      abort: async code => void calls.push(`abort:${code}`),
    },
    new LabVendorSession(),
    vendorOf(routes, `https://${CHECKOUT}/`),
    {
      method: 'GET',
      url: new URL(`https://${CHECKOUT}/`),
      headers: asRawCallerHeaders({}),
      body: null,
    },
    [],
    signal(),
  )
  assert.equal(outcome.kind === 'refused' && outcome.code, 'gate_unreachable')
  assert.deepEqual(calls, ['abort:blockedbyclient'])
})

test('a vendor hop is refused before connecting when a secret hides behind a form `+` or a malformed escape', async () => {
  const routes: LabVendorRoutes = {
    kind: 'gate',
    proxy: { host: '127.0.0.1', port: 9 },
    caPem: labCa.createLabCa('app-a', NOW).cert,
    hosts: [{ host: CHECKOUT, vendor: 'stripe', label: 'Stripe' }],
  }
  const spaced = 'persona pass phrase 42'
  const hop = (path: string, body: string | null, secrets: readonly string[]) =>
    new LabVendorSession().exchange(
      vendorOf(routes, `https://${CHECKOUT}${path}`),
      {
        method: body === null ? 'GET' : 'POST',
        url: new URL(`https://${CHECKOUT}${path}`),
        headers: asRawCallerHeaders({ 'content-type': 'application/x-www-form-urlencoded' }),
        body: body === null ? null : Buffer.from(body),
      },
      secrets,
      signal(),
    )
  const code = (outcome: Awaited<ReturnType<typeof hop>>) =>
    outcome.kind === 'refused' ? outcome.code : outcome.kind
  const form = new URLSearchParams({ pw: spaced }).toString()
  assert.ok(form.includes('+'), 'URLSearchParams form-encodes a space as `+`')
  assert.equal(code(await hop('/pay', form, [spaced])), 'persona_secret_in_request')
  assert.equal(code(await hop(`/pay?${form}`, null, [spaced])), 'persona_secret_in_request')
  const malformed = `note=100%zz&pw=${encodeURIComponent(PERSONA_PASSWORD).replace('-', '%2D')}`
  assert.equal(code(await hop('/pay', malformed, [PERSONA_PASSWORD])), 'request_undecodable')
  assert.equal(
    code(await hop(`/pay?${malformed}`, null, [PERSONA_PASSWORD])),
    'request_undecodable',
  )
  // A clean request (and any request when the context holds no secret) still goes to the gate.
  assert.equal(code(await hop('/pay', 'note=fine', [PERSONA_PASSWORD])), 'gate_unreachable')
  assert.equal(code(await hop('/pay', malformed, [])), 'gate_unreachable')
})

test('a file upload with a stray `%` goes through; a persona secret inside it is still refused', async t => {
  const lab = await labFixture(t)
  const upload = async (contentType: string | null, body: Buffer) => {
    const outcome = await new LabVendorSession().exchange(
      vendorOf(lab.routes, `https://${CHECKOUT}/upload`),
      {
        method: 'PUT',
        url: new URL(`https://${CHECKOUT}/upload`),
        headers: asRawCallerHeaders(contentType === null ? {} : { 'content-type': contentType }),
        body,
      },
      [PERSONA_PASSWORD],
      signal(),
    )
    return outcome.kind === 'refused' ? outcome.code : outcome.kind
  }
  const file = Buffer.concat([Buffer.from([0x89, 0x50, 0xff, 0x00]), Buffer.from('100%zz %')])
  assert.equal(await upload('image/png', file), 'answered')
  assert.equal(await upload(null, file), 'answered')
  assert.equal(lab.seen.length, 2)
  const escaped = `%zz${encodeURIComponent(PERSONA_PASSWORD).replace('-', '%2D')}`
  for (const secret of [PERSONA_PASSWORD, escaped])
    assert.equal(
      await upload('image/png', Buffer.concat([file, Buffer.from(secret)])),
      'persona_secret_in_request',
    )
  assert.equal(lab.seen.length, 2, 'refused before it is sent')
})
