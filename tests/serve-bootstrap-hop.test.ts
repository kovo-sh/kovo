import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, request as httpRequest } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { createKovoLocalServer } from '../scripts/serve.ts'

type RawResponse = {
  status: number
  headers: Record<string, string | string[] | undefined>
  body: string
}

function sendRaw(
  port: number,
  method: string,
  path: string,
  headers: Record<string, string>,
): Promise<RawResponse> {
  return new Promise((resolve, reject) => {
    const req = httpRequest({ host: '127.0.0.1', port, method, path, headers }, res => {
      const chunks: Buffer[] = []
      res.on('data', c => chunks.push(Buffer.from(c)))
      res.on('end', () =>
        resolve({
          status: res.statusCode ?? 0,
          headers: res.headers,
          body: Buffer.concat(chunks).toString('utf8'),
        }),
      )
    })
    req.on('error', reject)
    req.end()
  })
}

async function freePort(): Promise<number> {
  const probe = createServer()
  await new Promise<void>(resolve => probe.listen(0, '127.0.0.1', resolve))
  const { port } = probe.address() as AddressInfo
  probe.closeAllConnections()
  await new Promise<void>(resolve => probe.close(() => resolve()))
  return port
}

/** Loopback Kovo server on its real 127.0.0.1 origin; the app handler is a fake that names itself. */
async function startLoopback(t: test.TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-hop-'))
  const port = await freePort()
  const local = createKovoLocalServer({
    app: { fetch: () => new Response('ok-app', { status: 200 }) },
    directory: dir,
    port,
    now: () => 1_770_000_000_000,
  })
  await new Promise<void>(resolve => local.server.listen(port, '127.0.0.1', resolve))
  t.after(async () => {
    await new Promise<void>(resolve => local.server.close(() => resolve()))
    rmSync(dir, { recursive: true, force: true })
  })
  const origin = `http://127.0.0.1:${port}`
  const host = `127.0.0.1:${port}`
  const get = (path: string, headers: Record<string, string> = {}) =>
    sendRaw(port, 'GET', path, { host, ...headers })
  const post = (path: string, headers: Record<string, string> = {}) =>
    sendRaw(port, 'POST', path, { host, 'content-length': '0', ...headers })
  return { local, origin, get, post }
}

const crossSite = {
  'sec-fetch-site': 'cross-site',
  'sec-fetch-mode': 'navigate',
  'sec-fetch-dest': 'document',
}
const sameOrigin = {
  'sec-fetch-site': 'same-origin',
  'sec-fetch-mode': 'navigate',
  'sec-fetch-dest': 'document',
}

function assertHop(res: RawResponse, origin: string, target: string, secret: string) {
  assert.equal(res.status, 200)
  assert.equal(res.headers.location, undefined, 'the hop is a document, not a redirect')
  assert.equal(res.headers['content-type'], 'text/html; charset=utf-8')
  assert.equal(
    res.headers['content-security-policy'],
    "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  )
  assert.equal(res.headers['cache-control'], 'no-store')
  assert.equal(res.headers['referrer-policy'], 'no-referrer')
  const cookie = String(res.headers['set-cookie'] ?? '')
  assert.match(cookie, /^kovo_local=[a-f0-9]{64}; Path=\/; HttpOnly; SameSite=Strict$/)
  const href = `${origin}${target}`.replaceAll('&', '&amp;')
  assert.ok(res.body.includes(`<meta http-equiv="refresh" content="0;url=${href}">`), res.body)
  assert.ok(res.body.includes(`<a href="${href}">`), res.body)
  assert.equal(res.body.includes(secret), false, 'the hop never echoes the token')
  assert.equal(res.body.includes('bootstrap'), false, 'the hop target carries no bootstrap param')
  assert.equal(
    /<script|style=|<form/i.test(res.body),
    false,
    'the hop page has no script, style or form',
  )
  return cookie.split(';')[0]
}

test('cross-site bootstrap GET answers a same-origin hop page whose target is served with the session cookie', async t => {
  const srv = await startLoopback(t)
  const secret = srv.local.bootstrapSecret

  // Without a token, a cross-site navigation is still refused, and an invalid token is still 401.
  assert.equal((await srv.get('/', crossSite)).status, 403)
  const wrong = await srv.get(`/?bootstrap=${'0'.repeat(64)}`, crossSite)
  assert.equal(wrong.status, 401)
  assert.equal(wrong.headers['set-cookie'], undefined)

  const hop = await srv.get(`/?bootstrap=${secret}&view=overview&tab=a`, crossSite)
  const cookie = assertHop(hop, srv.origin, '/?view=overview&tab=a', secret)

  // The refresh navigation is initiated by the Kovo hop document: same-origin + cookie reaches the app.
  const landed = await srv.get('/?view=overview&tab=a', { ...sameOrigin, cookie })
  assert.equal(landed.status, 200)
  assert.equal(landed.body, 'ok-app')

  // The guard is unchanged for every non-token request, even with a valid cookie.
  assert.equal((await srv.get('/?view=overview', { ...crossSite, cookie })).status, 403)
  assert.equal((await srv.get('/', { 'sec-fetch-site': 'same-site', cookie })).status, 403)

  // The per-start secret is single-use: a replay is 401 with no cookie, from any site.
  for (const headers of [crossSite, sameOrigin, {}] as Record<string, string>[]) {
    const replay = await srv.get(`/?bootstrap=${secret}`, headers)
    assert.equal(replay.status, 401)
    assert.equal(replay.headers['set-cookie'], undefined)
  }
})

test('pairing links get the same hop; mutations still require same-origin; direct opens keep the 303', async t => {
  const srv = await startLoopback(t)
  const cookie = `kovo_local=${srv.local.token}`
  const mint = async () => {
    const res = await srv.post('/_kovo/auth/pairing-link', {
      origin: srv.origin,
      'sec-fetch-site': 'same-origin',
      cookie,
    })
    assert.equal(res.status, 200)
    return new URL(JSON.parse(res.body).url as string)
  }

  // Mutations: cross-site (or same-site) POSTs are refused even with the owner cookie and a matching Origin.
  for (const site of ['cross-site', 'same-site', 'none']) {
    const res = await srv.post('/_kovo/auth/pairing-link', {
      origin: srv.origin,
      'sec-fetch-site': site,
      cookie,
    })
    assert.equal(res.status, 403, site)
  }

  const link = await mint()
  assert.equal(
    link.origin,
    srv.origin,
    'pairing links name the loopback origin the CLI connected to',
  )
  const token = link.searchParams.get('bootstrap') ?? ''
  const hop = await srv.get(`${link.pathname}${link.search}`, crossSite)
  assertHop(hop, srv.origin, '/', token)
  const reused = await srv.get(`${link.pathname}${link.search}`, crossSite)
  assert.equal(reused.status, 401)
  assert.equal(reused.headers['set-cookie'], undefined)

  // A dot-segment path that normalizes to `//host` never becomes a scheme-relative target.
  const dotted = await mint()
  const escaped = await srv.get(
    `/.//evil.example/?bootstrap=${dotted.searchParams.get('bootstrap')}`,
    crossSite,
  )
  assertHop(escaped, srv.origin, '/evil.example/', 'unused')

  // Address-bar / OS-launcher opens (`none`), same-origin, and header-less clients keep the plain 303.
  for (const headers of [{ 'sec-fetch-site': 'none' }, sameOrigin, {}] as Record<
    string,
    string
  >[]) {
    const direct = await mint()
    const res = await srv.get(
      `/?view=runs&bootstrap=${direct.searchParams.get('bootstrap')}`,
      headers,
    )
    assert.equal(res.status, 303)
    assert.equal(res.headers.location, '/?view=runs')
    assert.match(
      String(res.headers['set-cookie'] ?? ''),
      /^kovo_local=[a-f0-9]{64}; Path=\/; HttpOnly; SameSite=Strict$/,
    )
  }
})
