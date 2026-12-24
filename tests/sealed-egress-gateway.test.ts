/**
 * What a scripted sign-in's proxy forwards, over real loopback sockets: no tunnel carries a plaintext write past it, and
 * no header its `Connection` field nominates crosses it. What reached the app is read off the app.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { request } from 'node:http'
import { connect } from 'node:net'
import { describe, test, type TestContext } from 'node:test'
import { authProxy, formPolicy } from './helpers/auth-origin-policy-helpers.ts'
import { serveWriteLedger } from './helpers/chatty-login-app.ts'
import type { ProxyConfig } from './helpers/persona-loopback-login-lab.ts'

const basicOf = ({ username, password }: ProxyConfig) =>
  `Basic ${Buffer.from(`${username}:${password}`).toString('base64')}`

/** One `CONNECT`, then a plaintext `POST /write` inside: the proxy's status and all bytes the tunnel gave back. */
async function tunnel(server: string, credentials: ProxyConfig | null, authority: string) {
  const socket = connect(Number(new URL(server).port), '127.0.0.1')
  socket.on('error', () => undefined)
  let got = ''
  socket.on('data', chunk => (got += String(chunk)))
  const proof = credentials === null ? '' : `Proxy-Authorization: ${basicOf(credentials)}\r\n`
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

async function signInProxy(t: TestContext) {
  const seen: (string | undefined)[] = []
  const app = await serveWriteLedger(t, (req, res) => {
    seen.push(
      ...['x-hop', 'x-other', 'x-kept'].map(name => req.headers[name] as string | undefined),
    )
    res.writeHead(200, {
      Connection: 'X-Hop, x-other',
      'X-Hop': '1',
      'X-Other': '2',
      'X-Kept': '3',
    })
    res.end('{}')
  })
  const policy = formPolicy({ origin: app.origin, allowLocalLab: true })
  const proxy = await authProxy(policy, async () => ['127.0.0.1'])
  t.after(() => proxy.close())
  return { app, seen, proxy, authority: new URL(app.origin).host }
}

describe("the proxy of a sign-in's own app", () => {
  test('opens no tunnel without credentials, and lets no plaintext write through one', async t => {
    const { app, authority, proxy } = await signInProxy(t)
    assert.equal((await tunnel(proxy.url, null, authority)).status, 407)
    const wrong = { ...proxy.proxyConfig, password: 'x' }
    assert.equal((await tunnel(proxy.url, wrong, authority)).status, 407)
    assert.equal((await tunnel(proxy.url, proxy.proxyConfig, authority)).inside, '')
    assert.deepEqual(app.writes, [])
  })

  test('strips what the Connection field nominates, on both legs', async t => {
    const { app, seen, proxy } = await signInProxy(t)
    const headers = {
      ...{ host: new URL(app.origin).host, 'proxy-authorization': basicOf(proxy.proxyConfig) },
      ...{ connection: 'X-Hop, x-other', 'x-hop': '1', 'x-other': '2', 'x-kept': '3' },
    }
    const { port } = new URL(proxy.url)
    const req = request({ host: '127.0.0.1', port, path: `${app.origin}/any`, headers })
    req.end()
    const [res] = await once(req, 'response')
    res.resume()
    assert.deepEqual(seen, [undefined, undefined, '3'])
    const got = ['x-hop', 'x-other', 'x-kept'].map(name => res.headers[name])
    assert.deepEqual(got, [undefined, undefined, '3'])
  })
})
