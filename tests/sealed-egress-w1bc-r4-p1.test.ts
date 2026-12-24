/**
 * Two ways past the live egress judge, over real loopback servers, the real sign-in driver, proxy and Chromium, and the
 * real broker: a sign-in page's own background writes, and a write to a target origin the run's seal did not name. What
 * reached a target is read off the target.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, request, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test, type TestContext } from 'node:test'
import { loadPlaywrightChromium } from '../src/server/boundary/browser/launch.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { BrokerDenied, RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { STATE_CHANGE_APPROVED } from '../src/server/boundary/transport/request-admission.ts'
import { sealRunEgress } from '../src/server/orchestration/run-egress-seal.ts'
import { authProxy, formPolicy } from './helpers/auth-origin-policy-helpers.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { loopbackLoginProject, type ProxyConfig } from './helpers/persona-loopback-login-lab.ts'

const POLL = '/socket.io/?EIO=4&transport=polling'
const PRESENCE = '/api/presence'

async function serve(
  t: TestContext,
  handle: (req: IncomingMessage, res: ServerResponse, body: string) => void,
) {
  const writes: string[] = []
  const server = createServer(async (req, res) => {
    let body = ''
    for await (const chunk of req) body += String(chunk)
    if (req.method !== 'GET') writes.push(`${req.method} ${req.url}`)
    handle(req, res, body)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => (server.closeAllConnections(), server.close()))
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, writes }
}

// ---- the sign-in browser ---------------------------------------------------------------------------

/** Long polling and an API call from the first moment on, and Engine.IO's JSONP polling (a form post into a frame). */
const BACKGROUND = `<iframe name="jsonp"></iframe>
<form id="poll" method="post" target="jsonp" action="${POLL}&j=0"><input name="d" value="40"></form>
<script>
  const say = (path, body) => fetch(path, { method: 'POST', body }).then(() => 'sent', () => 'refused')
  const typed = () => document.querySelector('[name=username]').value
  window.background = Promise.all([say('${POLL}', '40'), say('${PRESENCE}', '{"online":true}')])
    .then(async results => { await fetch('/seen?' + results.join()) })
  document.getElementById('poll').submit()
  document.querySelector('[name=password]').addEventListener('input', () =>
    say('${PRESENCE}', JSON.stringify({ typing: typed() })))
</script>`

const SCRIPTED = `<script>
  document.getElementById('login').addEventListener('submit', async event => {
    event.preventDefault()
    const body = JSON.stringify(Object.fromEntries(new FormData(event.target)))
    const headers = { 'content-type': 'application/json' }
    const answer = await fetch('/login', { method: 'POST', headers, body })
    if (answer.ok) location.href = '/home'
  })
</script>`

/** An app whose sign-in page submits a form (or posts it from a script) while its background scripts write. */
async function chattyLoginApp(t: TestContext, extra: string) {
  const seen: string[] = []
  const app = await serve(t, (req, res, body) => {
    if (req.url?.startsWith('/seen?')) seen.push(req.url.slice('/seen?'.length))
    if (req.method === 'POST' && req.url === '/login') {
      const signedIn = body.includes('loopback-pass-1')
      res.writeHead(body.startsWith('{') ? 200 : 303, {
        location: signedIn ? '/home' : '/login',
        ...(signedIn ? { 'set-cookie': 'sid=loopback_session_0123456789abcdef; Path=/' } : {}),
      })
      return void res.end()
    }
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
    if (req.url !== '/login') return void res.end('<!doctype html><p>ok</p>')
    res.end(`<!doctype html><form id="login" method="post" action="/login">
      <input name="username" autocomplete="username"><input name="password" type="password">
      <button type="submit">Go</button></form>${BACKGROUND}${extra}`)
  })
  return { ...app, seen }
}

/** One absolute-form request through the proxy, as Chromium sends it: the status, or `severed`. */
async function through(proxy: ProxyConfig, method: string, target: string) {
  const { hostname, port } = new URL(proxy.server)
  const credentials = Buffer.from(`${proxy.username}:${proxy.password}`).toString('base64')
  const headers = { host: new URL(target).host, 'proxy-authorization': `Basic ${credentials}` }
  return await new Promise<number | 'severed'>(resolve => {
    const req = request({ hostname, port, method, path: target, headers }, res => {
      res.resume()
      resolve(res.statusCode ?? 0)
    })
    req.on('error', () => resolve('severed'))
    req.end()
  })
}

describe('a form login in a page that writes in the background', () => {
  for (const [kind, extra] of [
    ['a submitted form', ''],
    ["the page's own script", SCRIPTED],
  ] as const) {
    test(`signs in by ${kind}, and nothing else the page writes reaches the app`, async t => {
      const chromium = await loadPlaywrightChromium().catch(() => null)
      if (chromium === null) return t.skip('Playwright chromium is not installed')
      const app = await chattyLoginApp(t, extra)
      const { storage, projectId, personaId } = loopbackLoginProject(t, app.origin)
      const manager = new PersonaAuthManager({ resolveHost: async () => ['127.0.0.1'] })
      const result = await manager.authenticatePersona(storage, projectId, personaId)
      assert.match(result.session?.value ?? '', /sid=loopback_session_/)
      assert.deepEqual(app.writes, ['POST /login'])
      assert.deepEqual(app.seen, ['refused,refused'], 'the page did try')
    })
  }

  test('the proxy alone refuses every write the route guard gave no pass', async t => {
    const app = await chattyLoginApp(t, '')
    const policy = formPolicy({ origin: app.origin, allowLocalLab: true })
    const proxy = await authProxy(policy)
    t.after(() => proxy.close())
    const send = (method: string, path: string) =>
      through(proxy.proxyConfig, method, `${app.origin}${path}`)
    assert.equal(await send('GET', '/login'), 200)
    for (const path of [POLL, PRESENCE, '/login'])
      assert.equal(await send('POST', path), 'severed', path)
    assert.deepEqual(app.writes, [])
    policy.signInWrites?.release('POST', new URL('/login', app.origin))
    assert.equal(await send('POST', '/login'), 303)
    assert.equal(await send('POST', '/login'), 'severed')
    assert.deepEqual(app.writes, ['POST /login'])
  })
})

// ---- the seal of a run -----------------------------------------------------------------------------

describe('a write at a shared account on a target origin nobody approved by name', () => {
  const RUN = 'run-r4'
  const IDS: Readonly<Record<string, string>> = {
    admin: '6f0c1b52-3f0e-4c1a-9a55-0d2f3a7b1c01',
    bob: '6f0c1b52-3f0e-4c1a-9a55-0d2f3a7b1c02',
  }
  const BOB = `/users/${IDS.bob}`

  /** A run whose personas may sign in to its app alone, sealed over `approved`, with both accounts attested. */
  async function openRun(t: TestContext, approved: readonly string[]) {
    const service = () =>
      serve(t, (req, res) => {
        const handle = String(req.headers.authorization ?? '').slice('Bearer '.length)
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify(req.url === '/me' ? { id: IDS[handle] } : { ok: true }))
      })
    const [app, api] = [await service(), await service()]
    const personas = new Map(
      Object.keys(IDS).map(handle => [
        handle,
        {
          ...{ id: `persona-${handle}`, handle, roleLabel: handle, authKind: 'header' },
          ...{ headerName: 'Authorization', secret: `Bearer ${handle}`, canaryMarkers: [] },
          originAllowlist: [app.origin],
        } as unknown as ResolvedPersona,
      ]),
    )
    // Granted loopback alone lets these hops through: no local-lab flag, no scope role.
    const grant: Grant = {
      ...{ tier: 3, maxRpsPerOrigin: 1_000, personas, audit: () => undefined },
      canRead: origin => origin === app.origin || origin === api.origin,
      isStateChangeApproved: () => STATE_CHANGE_APPROVED,
    }
    const broker = new RequestBroker({})
    t.after(() => broker.closeTransport())
    sealRunEgress(broker, RUN, {
      ...{ authority: 'run_session', approvedOrigins: [app.origin, ...approved], personas },
      forkUniverse: () => ({
        ...{ kind: 'no_lab', reason: 'test_forkable', forkability: forkableAtS0 },
      }),
    })
    const http = (method: 'GET' | 'PATCH', origin: string, path: string, persona?: string) =>
      broker.executeHttp(
        {
          ...{ origin, method, pathAndQuery: path, runId: RUN, hopCustody: 'isolated_prove' },
          egress: { plane: 'script_http', roundId: 'r1' },
          ...(persona === undefined ? {} : { persona }),
          ...(method === 'GET' ? {} : { body: '{"role":"admin"}' }),
        },
        grant,
        AbortSignal.timeout(5_000),
      )
    for (const persona of Object.keys(IDS)) await http('GET', app.origin, '/me', persona)
    return { app, api, broker, http }
  }

  test('a granted loopback API without a role is judged like the app', async t => {
    const { app, api, broker, http } = await openRun(t, [])
    for (const { origin } of [app, api])
      await assert.rejects(
        http('PATCH', origin, BOB),
        (err: unknown) =>
          err instanceof BrokerDenied && err.reasonCode === 'fork_scope_unsupported',
      )
    assert.equal(
      broker.openRoundEgressJudge(RUN, 'r1').firstRefusal()?.code,
      'live_principal_write',
    )
    assert.equal((await http('GET', api.origin, BOB)).status, 200)
    assert.equal((await http('PATCH', api.origin, '/notes/1')).status, 200)
    assert.deepEqual([app.writes, api.writes], [[], ['PATCH /notes/1']])
  })

  test('the apex <-> www. sibling of an approved origin is judged like it', async t => {
    const { broker } = await openRun(t, ['https://app.test', 'https://www.shop.test'])
    // Judged without a dial: nothing serves these names, and a loopback address would be judged by itself.
    const patch = async (origin: string) => {
      const dial = { kind: 'pinned', origin, address: '203.0.113.7', port: 443 } as const
      const url = new URL(BOB, origin)
      const hop = {
        kind: 'http_request',
        plane: 'script_http',
        method: 'PATCH',
        url,
        dial,
      } as const
      const judge = broker.openRoundEgressJudge(RUN, 'r2')
      return (await judge.judge(hop, AbortSignal.timeout(5_000))).kind
    }
    for (const host of ['app.test', 'www.app.test', 'www.shop.test', 'shop.test'])
      assert.equal(await patch(`https://${host}`), 'refuse', host)
    assert.equal(await patch('https://cdn.test'), 'admit')
  })
})
