/**
 * A write the target already answered with a redirect is never replayed by the session-expiry recovery: the dead
 * session shows up on the redirect's GET hop, but recovery re-executes the ORIGINAL request. Twins: a write refused on
 * its own first hop, and a redirected read, still recover once.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { test, type TestContext } from 'node:test'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'

const GEN1 = 'sid=gen1-session-token-aaaa1111'
const GEN2 = 'sid=gen2-session-token-bbbb2222'

interface Answer {
  readonly status: number
  readonly headers?: Record<string, string>
}

/** Loopback target + broker whose re-login swaps the persona from GEN1 to GEN2; `wire` logs what the target received. */
async function harness(t: TestContext, answer: (route: string, fresh: boolean) => Answer) {
  const wire: string[] = []
  const server = createServer((req, res) => {
    const fresh = (req.headers.cookie ?? '').includes(GEN2)
    const route = `${req.method} ${req.url}`
    wire.push(`${route} ${fresh ? 'gen2' : 'gen1'}`)
    const { status, headers } = answer(route, fresh)
    req.resume()
    res.writeHead(status, { 'content-type': 'application/json', ...headers })
    res.end('{"ok":true}')
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const persona: ResolvedPersona = {
    id: 'persona-member_a',
    handle: 'member_a',
    roleLabel: 'member',
    originAllowlist: [origin],
    authKind: 'login',
    headerName: null,
    secret: 'pw',
    canaryMarkers: [],
    session: { headerType: 'cookie', value: GEN1, adapterUsed: 'json' },
  }
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 50,
    canRead: o => o === origin,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    personas: new Map([[persona.handle, persona]]),
  }
  const broker = new RequestBroker({
    reauth: async () => {
      persona.session = { headerType: 'cookie', value: GEN2, adapterUsed: 'json' }
      return { kind: 'refreshed' }
    },
  })
  t.after(async () => {
    broker.closeTransport()
    server.closeAllConnections()
    server.close()
    await once(server, 'close')
  })
  const send = (method: BrokerHttpRequest['method'], pathAndQuery: string) =>
    broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin,
        method,
        pathAndQuery,
        persona: 'member_a',
        ...(method === 'GET'
          ? {}
          : { body: '{"next":"x"}', headers: { 'content-type': 'application/json' } }),
      },
      grant,
      AbortSignal.timeout(5_000),
    )
  return { wire, send }
}

const SEE_ACCOUNT = { location: '/account' }
const CLEARED = { 'set-cookie': 'sid=; Path=/; Max-Age=0' }

for (const c of [
  { name: 'clears the session, then 401', cleared: true, landing: 401 },
  { name: 'clears the session, then 200', cleared: true, landing: 200 },
  { name: 'keeps the cookie, then 401', cleared: false, landing: 401 },
]) {
  test(`redirected write is sent once: 303 ${c.name}; a later read re-logs in`, async t => {
    const { wire, send } = await harness(t, (route, fresh) => {
      if (route === 'POST /change')
        return { status: 303, headers: { ...SEE_ACCOUNT, ...(c.cleared ? CLEARED : {}) } }
      return { status: fresh ? 200 : c.landing }
    })
    const write = await send('POST', '/change')
    assert.deepEqual(wire, ['POST /change gen1', 'GET /account gen1'])
    assert.equal(write.status, c.landing, 'the recorded exchange is the one application')
    if (c.cleared) assert.equal(write.evidenceInvalid, 'stale_generation')

    const read = await send('GET', '/me')
    assert.equal(read.status, 200)
    assert.deepEqual(wire.slice(2), ['GET /me gen1', 'GET /me gen2'])
  })
}

test('twin: a write refused 401 on its own first hop re-logs in and is sent again', async t => {
  const { wire, send } = await harness(t, (route, fresh) => {
    if (route === 'POST /change')
      return fresh ? { status: 303, headers: SEE_ACCOUNT } : { status: 401 }
    return { status: 200 }
  })
  assert.equal((await send('POST', '/change')).status, 200)
  assert.deepEqual(wire, ['POST /change gen1', 'POST /change gen2', 'GET /account gen2'])
})

test('twin: a redirected read whose landing page answers 401 still re-logs in and retries', async t => {
  const { wire, send } = await harness(t, (route, fresh) => {
    if (route === 'GET /home') return { status: 302, headers: SEE_ACCOUNT }
    return { status: fresh ? 200 : 401 }
  })
  assert.equal((await send('GET', '/home')).status, 200)
  assert.deepEqual(wire, [
    'GET /home gen1',
    'GET /account gen1',
    'GET /home gen2',
    'GET /account gen2',
  ])
})
