/**
 * The single-use `CONNECT` ticket of a scripted sign-in's proxy, over real loopback sockets: the one way a plaintext
 * request may pass the proxy unread, for the one request the host itself sends. What reached the app is read off the app.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { connect } from 'node:net'
import { describe, test, type TestContext } from 'node:test'
import { createSignInHostFetch } from '../src/server/boundary/auth/sign-in-host-fetch.ts'
import type { LoopbackConnectTicket } from '../src/server/boundary/egress/gateway-types.ts'
import {
  asRawCallerHeaders,
  type LosslessHeaderList,
} from '../src/server/core/http/header-planes.ts'
import { authProxy, formPolicy } from './helpers/auth-origin-policy-helpers.ts'
import { serveWriteLedger } from './helpers/chatty-login-app.ts'

type Credentials = LoopbackConnectTicket['proxyConfig'] | null

/** One `CONNECT`, then a plaintext `POST /write` inside: the proxy's status and all bytes the tunnel gave back. */
async function tunnel(server: string, credentials: Credentials, authority: string) {
  const socket = connect(Number(new URL(server).port), '127.0.0.1')
  socket.on('error', () => undefined)
  let got = ''
  socket.on('data', chunk => (got += String(chunk)))
  const basic = Buffer.from(`${credentials?.username}:${credentials?.password}`).toString('base64')
  const proof = credentials === null ? '' : `Proxy-Authorization: Basic ${basic}\r\n`
  socket.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n${proof}\r\n`)
  const closed = once(socket, 'close')
  await Promise.race([once(socket, 'data'), closed])
  const status = Number(got.split(' ')[1])
  got = ''
  if (status === 200)
    socket.write(
      `POST /write HTTP/1.1\r\nHost: ${authority}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`,
    )
  await closed
  return { status, inside: got.split('\r\n')[0] }
}

async function signInProxy(t: TestContext, resolved?: string[]) {
  const app = await serveWriteLedger(t, (req, res) => {
    if (req.url === '/moved') return void res.writeHead(307, { location: '/write' }).end()
    res.writeHead(200, [
      ...['Content-Type', 'application/json', 'Set-Cookie', 'a=1; Path=/; Secure'],
      ...['Set-Cookie', 'b=2; Path=/; Secure', 'X-Many', 'one', 'X-Many', 'two'],
    ])
    res.end(JSON.stringify({ cookie: req.headers.cookie ?? null }))
  })
  // A name only the pins know: nothing but the proxy's resolver can reach it.
  const { port } = new URL(app.origin)
  const origin = resolved ? `http://app-a-web:${port}` : app.origin
  const asked: string[] = []
  const policy = formPolicy({ origin, allowLocalLab: true })
  const proxy = await authProxy(policy, async host => (asked.push(host), resolved ?? ['127.0.0.1']))
  t.after(() => proxy.close())
  return { app, asked, origin, policy, proxy, authority: new URL(origin).host }
}

describe("a CONNECT to the sign-in's own app", () => {
  test('passes once per ticket, and never without one', async t => {
    const { app, authority, origin, proxy } = await signInProxy(t)
    const { url } = proxy
    const ticket = proxy.mintConnectTicket(new URL(origin)).proxyConfig
    assert.equal((await tunnel(url, null, authority)).status, 407)
    assert.equal((await tunnel(url, { ...ticket, password: 'x' }, authority)).status, 407)
    assert.deepEqual(app.writes, [])
    const passed = await tunnel(url, ticket, authority)
    assert.deepEqual(passed, { status: 200, inside: 'HTTP/1.1 200 OK' })
    assert.equal((await tunnel(url, ticket, authority)).status, 407, 'spent')
    assert.deepEqual(app.writes, ['POST /write'])
  })

  test("opened with the browser's own credentials carries no plaintext write", async t => {
    const { app, authority, proxy } = await signInProxy(t)
    const { inside } = await tunnel(proxy.url, proxy.proxyConfig, authority)
    assert.equal(inside, '')
    assert.deepEqual(app.writes, [])
  })

  test('is refused for another host or port, which spends the ticket, and once it is revoked', async t => {
    const { app, authority, origin, proxy } = await signInProxy(t)
    const other = await serveWriteLedger(t, (_req, res) => void res.end())
    const ticket = proxy.mintConnectTicket(new URL(origin)).proxyConfig
    assert.equal((await tunnel(proxy.url, ticket, new URL(other.origin).host)).status, 403)
    assert.equal((await tunnel(proxy.url, ticket, authority)).status, 407)
    const revoked = proxy.mintConnectTicket(new URL(origin))
    revoked.revoke()
    assert.equal((await tunnel(proxy.url, revoked.proxyConfig, authority)).status, 407)
    assert.deepEqual([app.writes, other.writes], [[], []])
  })

  test('two at once with one ticket: one passes', async t => {
    const { app, authority, origin, proxy } = await signInProxy(t)
    const ticket = proxy.mintConnectTicket(new URL(origin)).proxyConfig
    const both = [1, 2].map(() => tunnel(proxy.url, ticket, authority))
    const statuses = (await Promise.all(both)).map(({ status }) => status)
    assert.deepEqual(statuses.sort(), [200, 407])
    assert.deepEqual(app.writes, ['POST /write'])
  })

  test("dials the proxy's own pinned address, and none its policy refuses", async t => {
    const pinned = await signInProxy(t, ['127.0.0.1'])
    const { proxyConfig } = pinned.proxy.mintConnectTicket(new URL(pinned.origin))
    assert.equal((await tunnel(pinned.proxy.url, proxyConfig, pinned.authority)).status, 200)
    assert.deepEqual([pinned.asked, pinned.app.writes], [['app-a-web'], ['POST /write']])
    const metadata = await signInProxy(t, ['169.254.169.254'])
    const refused = metadata.proxy.mintConnectTicket(new URL(metadata.origin)).proxyConfig
    assert.equal((await tunnel(metadata.proxy.url, refused, metadata.authority)).status, 403)
  })
})

describe('a request the host sends for the sign-in page', () => {
  const post = { method: 'POST', body: Buffer.from('{}') }
  const none = asRawCallerHeaders({})
  const valuesOf = (headers: LosslessHeaderList, name: string) =>
    headers.filter(([n]) => n === name).map(([, value]) => value)

  test('carries the headers it is given alone, call after call, and follows no redirect', async t => {
    const { app, origin, policy, proxy } = await signInProxy(t, ['127.0.0.1'])
    const send = createSignInHostFetch({ policy, proxy, timeoutMs: 5_000 })
    for (const cookie of ['sid=1', null]) {
      const headers = asRawCallerHeaders(cookie === null ? {} : { cookie })
      const answer = await send({ ...post, url: new URL('/write', origin), headers })
      assert.deepEqual(JSON.parse(answer.body.toString()), { cookie })
      // The lab's `Secure` cookies are kept as the proxy keeps them on plaintext answers.
      assert.deepEqual(valuesOf(answer.headers, 'set-cookie'), ['a=1; Path=/', 'b=2; Path=/'])
      assert.deepEqual(valuesOf(answer.headers, 'x-many'), ['one', 'two'])
      assert.deepEqual(valuesOf(answer.headers, 'transfer-encoding'), [])
    }
    const moved = await send({ ...post, url: new URL('/moved', origin), headers: none })
    assert.deepEqual([moved.status, valuesOf(moved.headers, 'location')], [307, ['/write']])
    assert.deepEqual(app.writes, ['POST /write', 'POST /write', 'POST /moved'])
  })

  test('leaves no ticket behind when it never reached the proxy', async t => {
    const { app, authority, origin, policy, proxy } = await signInProxy(t)
    const closed = await authProxy(policy)
    await closed.close()
    const ticket = proxy.mintConnectTicket(new URL(origin))
    const elsewhere = { ...ticket.proxyConfig, server: closed.url }
    const mintConnectTicket = () => ({ ...ticket, proxyConfig: elsewhere })
    const send = createSignInHostFetch({ policy, proxy: { mintConnectTicket }, timeoutMs: 5_000 })
    await assert.rejects(send({ ...post, url: new URL('/write', origin), headers: none }))
    assert.equal((await tunnel(proxy.url, ticket.proxyConfig, authority)).status, 407)
    assert.deepEqual(app.writes, [])
  })
})
