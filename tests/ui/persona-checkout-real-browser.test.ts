/**
 * UI tier (real Chromium): `payPersonaCheckout` end to end against the real fake Stripe. The production sign-in browser
 * signs a persona in to a loopback app, opens the app's checkout path, follows its `303` to
 * `https://checkout.stripe.com` through the lab gate and the vendor relay, pays on the fake hosted page and comes back to
 * the app's success page. The fake is the compatibility layer's own Stripe (`helpers/stripe-lab.mjs`), so the page
 * contract the driver relies on is the one the lab serves.
 *
 * Outer edges only: a 127.0.0.1 CONNECT proxy stands in for the lab gate and a 127.0.0.1 HTTPS server (its leaf issued by
 * the CLI's real lab CA code) for the layer's HTTPS front.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import http from 'node:http'
import https from 'node:https'
import net from 'node:net'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { chromium } from 'playwright-core'
import { registerLabVendorRoutesSchema } from '../../src/domain.ts'
import {
  launchDefaultChromium,
  PersonaAuthManager,
} from '../../src/server/boundary/auth/persona-auth.ts'
import type { PlaywrightFormBrowserLike } from '../../src/server/boundary/auth/persona-auth.ts'
import { payPersonaCheckout } from '../../src/server/boundary/auth/persona-checkout.ts'
import { registerLabVendorRoutes } from '../../src/server/boundary/custody/lab-vendor-routes.ts'
import { createProjectPersona } from '../../src/server/boundary/custody/vault.ts'
import { Store } from '../../src/server/store.ts'
import { withEnv } from '../helpers/with-env.ts'

const ROOT = resolve(import.meta.dirname, '..', '..')
const { lab: stripeLab } = await import(
  pathToFileURL(join(ROOT, 'tests', 'helpers', 'stripe-lab.mjs')).href
)
const labCa = await import(pathToFileURL(join(ROOT, 'packages', 'cli', 'src', 'lab-ca.mjs')).href)
const CHECKOUT = 'checkout.stripe.com'
const EMAIL = 'ada@app-a.test'
const PASSWORD = 'real-checkout-pass-91e0'
/** Why Playwright's Chromium cannot start with the production sign-in launch options here; null when it can. */
const chromiumGap = await launchDefaultChromium(undefined, {
  launch: async options => (await chromium.launch(options)) as unknown as PlaywrightFormBrowserLike,
}).then(
  async browser => {
    await browser.close()
    return null
  },
  (error: unknown) => `no Playwright Chromium on this node: ${String(error)}`,
)

const listen = async (server: http.Server | https.Server) => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  return (server.address() as AddressInfo).port
}

/** The layer's HTTPS front for `checkout.stripe.com` over the fake Stripe, and the lab gate's CONNECT before it. */
async function vendorEdge(t: TestContext, stripeOrigin: string) {
  const ca = labCa.createLabCa('app-a', Date.now())
  const leaf = labCa.issueLeaf(ca, [CHECKOUT], Date.now())
  const front = https.createServer({ key: leaf.key, cert: leaf.cert }, (req, res) => {
    const upstream = http.request(
      new URL(req.url ?? '/', stripeOrigin),
      { method: req.method, headers: req.headers },
      answer => {
        res.writeHead(answer.statusCode ?? 502, answer.headers)
        answer.pipe(res)
      },
    )
    req.pipe(upstream)
  })
  const frontPort = await listen(front)
  const sockets = new Set<net.Socket>()
  const gate = http.createServer((_req, res) => res.writeHead(400).end())
  gate.on('connect', (req, socket: net.Socket) => {
    if (req.url !== `${CHECKOUT}:443`) return socket.end('HTTP/1.1 403 Forbidden\r\n\r\n')
    const upstream = net.connect(frontPort, '127.0.0.1', () => {
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      upstream.pipe(socket).pipe(upstream)
    })
    for (const s of [socket, upstream]) {
      sockets.add(s)
      s.on('error', () => s.destroy())
    }
  })
  const port = await listen(gate)
  t.after(async () => {
    // The gate's close waits for its tunnels, so they go first.
    sockets.forEach(s => s.destroy())
    gate.closeAllConnections()
    front.closeAllConnections()
    await Promise.all([new Promise(r => gate.close(r)), new Promise(r => front.close(r))])
  })
  return { proxy: { host: '127.0.0.1', port }, caPem: ca.cert as string }
}

/** The app: a sign-in form, a checkout path only the signed-in user can start, and the success page. */
async function startApp(t: TestContext, createSession: (origin: string) => Promise<string>) {
  const seen: string[] = []
  const server = http.createServer(async (req, res) => {
    let body = ''
    for await (const chunk of req) body += String(chunk)
    const path = new URL(req.url ?? '/', 'http://app').pathname
    seen.push(`${req.method} ${path}`)
    const signedIn = String(req.headers.cookie ?? '').includes('sid=checkout_session_0123456789')
    const html = (status: number, text: string) => {
      res.writeHead(status, { 'content-type': 'text/html; charset=utf-8' })
      res.end(`<!doctype html>${text}`)
    }
    const redirect = (location: string, headers: Record<string, string> = {}) =>
      res.writeHead(303, { location, ...headers }).end()
    if (req.method === 'POST' && path === '/login') {
      const form = new URLSearchParams(body)
      const ok = form.get('email') === EMAIL && form.get('password') === PASSWORD
      return ok
        ? redirect('/home', { 'set-cookie': 'sid=checkout_session_0123456789; Path=/' })
        : redirect('/')
    }
    if (path === '/buy' && signedIn) return redirect(await createSession(server_origin()))
    if (path === '/home' || path === '/welcome') return html(signedIn ? 200 : 401, '<p>app</p>')
    return html(
      path === '/' ? 200 : 404,
      '<form method="post" action="/login"><input name="email" type="email">' +
        '<input name="password" type="password"><button type="submit">Sign in</button></form>',
    )
  })
  const port = await listen(server)
  t.after(async () => {
    server.closeAllConnections()
    await new Promise(r => server.close(r))
  })
  const server_origin = () => `http://127.0.0.1:${port}`
  return { origin: server_origin(), seen }
}

test('the persona signs in, pays in the fake hosted Checkout and lands back in the app', async t => {
  if (chromiumGap !== null) return t.skip(chromiumGap)
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const dir = mkdtempSync(join(tmpdir(), 'kovo-checkout-ui-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const stripe = await stripeLab(t, { fronted: ['api.stripe.com', CHECKOUT] })
  const edge = await vendorEdge(t, stripe.origin)
  const app = await startApp(t, async origin => {
    const session = await stripe.ok('POST', '/v1/checkout/sessions', {
      mode: 'subscription',
      line_items: [{ price: stripe.monthly.id, quantity: 1 }],
      client_reference_id: 'user-ada',
      success_url: `${origin}/welcome?session={CHECKOUT_SESSION_ID}`,
    })
    assert.equal(new URL(session.url).host, CHECKOUT)
    return session.url
  })
  const { id: projectId } = store.createProject({
    requestId: randomUUID(),
    name: 'Checkout UI',
    seeds: [app.origin],
    environment: 'local-lab',
  })
  registerLabVendorRoutes(
    store,
    registerLabVendorRoutesSchema.parse({
      requestId: randomUUID(),
      projectId,
      routes: {
        kind: 'gate',
        ...edge,
        hosts: [{ host: CHECKOUT, vendor: 'stripe', label: 'Stripe' }],
      },
    }),
  )
  const { id: personaId } = createProjectPersona(store, {
    requestId: randomUUID(),
    projectId,
    handle: 'ada',
    roleLabel: 'ada',
    originAllowlist: [app.origin],
    authKind: 'login',
    loginConfig: { adapter: 'browser_session', email: EMAIL },
    secret: PASSWORD,
    canaryMarkers: [],
  })
  const manager = new PersonaAuthManager({ resolveHost: async () => ['127.0.0.1'] })
  const out = await payPersonaCheckout(store, manager, { projectId, personaId, path: '/buy' })
  assert.equal(out.kind, 'submitted', JSON.stringify(out))
  if (out.kind !== 'submitted') return
  assert.equal(out.landedOn, `${app.origin}/welcome`)
  assert.equal(out.httpStatus, 200)
  assert.ok(app.seen.includes('GET /welcome'), app.seen.join('\n'))
  const session = await stripe.ok('GET', `/v1/checkout/sessions/${out.checkoutSession}`)
  assert.equal(session.status, 'complete')
  assert.equal(session.client_reference_id, 'user-ada')
  const customer = await stripe.ok('GET', `/v1/customers/${session.customer}`)
  assert.equal(customer.email, EMAIL, 'a session without an email gets the persona address')
  await stripe.delivered('checkout.session.completed', 'customer.subscription.created')
})
