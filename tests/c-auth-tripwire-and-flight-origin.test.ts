/**
 * Wave 2A PR C (rung-1 loopback, real `RequestBroker` + real HTTP/1.1 sockets to `127.0.0.1` apps, no mocks): dead-jar
 * evidence, per-origin isolated re-mint flights and session-end tripwire guards.
 *
 *  - A8-01: a dead jar's 302 / 403 / 404 / 5xx is tagged `stale_generation` (never a denied control); a non-mutating one
 *    heals when a re-login exists, a write is sent once, and a failed / absent re-login stays tagged.
 *  - A8-02: concurrent isolated expiries on origins A and B re-mint per origin: neither credential, nor either jar's
 *    dead / healed standing, crosses to the other origin.
 *  - A8-03: a late `401` + cookie clear of the replaced login never re-kills its healed successor.
 *  - A8-04: a tampered (`alg_none`) or caller-set credential's rejection never kills the persona's live jar.
 *  - A8-05: an expired answer clearing its cookie never records its read route as a session end; a sign-out does.
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { createServer, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test, type TestContext } from 'node:test'
import type { ReauthOutcome } from '../src/server/boundary/auth/session-liveness.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import { brokerSessionHandle } from '../src/server/broker-session-isolation.ts'
import { evaluateReadOnlyPrivilegedGuard } from '../src/server/core/scope/policy.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'
import { realRunStore } from './helpers/real-run-store.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const CLEAR = 'sid=; Path=/; Max-Age=0'
const b64u = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url')
/** A JWT-shaped session cookie value (the `alg_none` tamper probe needs one). */
const mintSid = (): string =>
  `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u({ sub: 'peer_c', jti: randomUUID() })}.` +
  randomBytes(18).toString('base64url')

interface App {
  readonly origin: string
  /** Live session ids. */
  readonly valid: Set<string>
  /** `METHOD path sid` of every request, in arrival order. */
  readonly wire: { readonly method: string; readonly path: string; readonly sid: string }[]
  /** Awaited before a request is answered (its session is judged on arrival). */
  hold: (path: string) => Promise<void>
}

/** Cookie-session app: `/api/posts/1` is `403` signed out, `/api/me` is `401` + clear, `/api/plain` a bare `401`. */
async function app(t: TestContext): Promise<App> {
  const valid = new Set<string>()
  const wire: App['wire'] = []
  const answer = (res: ServerResponse, status: number, headers: Record<string, string> = {}) => {
    res.writeHead(status, { 'content-type': 'application/json', ...headers })
    res.end(JSON.stringify({ status }))
  }
  const server = createServer((req, res) => {
    const path = req.url ?? '/'
    const sid = /(?:^|;\s*)sid=([^;]*)/.exec(req.headers.cookie ?? '')?.[1] ?? ''
    // A caller-set API key outranks the session cookie, as in most dual-carrier apps.
    const alive = valid.has(sid) && req.headers['x-api-key'] === undefined
    wire.push({ method: req.method ?? '', path, sid })
    req.resume()
    req.on('end', async () => {
      await self.hold(path)
      if (path === '/account/sign-out') {
        valid.delete(sid)
        return answer(res, 200, { 'set-cookie': CLEAR })
      }
      if (path === '/abmelden') {
        valid.delete(sid)
        return answer(res, 302, { 'set-cookie': CLEAR, location: '/welcome' })
      }
      if (alive) return answer(res, path === '/api/forbidden' ? 403 : 200)
      const dead = /^\/dead\/(\d{3})$/.exec(path)?.[1]
      if (dead) return answer(res, Number(dead), dead === '302' ? { location: '/welcome' } : {})
      if (path === '/api/posts/1') return answer(res, 403)
      return answer(res, 401, path === '/api/plain' ? {} : { 'set-cookie': CLEAR })
    })
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const self: App = { origin, valid, wire, hold: async () => {} }
  return self
}

/** What the persona's upstream re-login does (`none`: a static persona, no re-login wired). */
type Relogin = 'refreshes' | 'fails' | 'none'

function lab(t: TestContext, apps: readonly App[], relogin: Relogin) {
  const runId = `w2a-c-${randomUUID()}`
  const first = mintSid()
  for (const a of apps) a.valid.add(first)
  const persona: ResolvedPersona = {
    ...{ id: 'p-peer-c', handle: 'peer_c', roleLabel: 'member', authKind: 'login' },
    ...{ originAllowlist: apps.map(a => a.origin), headerName: null, secret: 'pw' },
    ...{
      canaryMarkers: [],
      session: { headerType: 'cookie', value: `sid=${first}`, adapterUsed: 'json' },
    },
  }
  const { store, events } = realRunStore(fn => t.after(fn), { runs: [runId], expectNoCanary: true })
  const grant: Grant = {
    canRead: o => apps.some(a => a.origin === o),
    audit: () => undefined,
    allowLocalLab: true,
    maxRpsPerOrigin: 300,
    tier: 3,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    personas: new Map([[persona.handle, persona]]),
  }
  let reauths = 0
  const reauth = async (): Promise<ReauthOutcome> => {
    reauths += 1
    if (relogin === 'fails') return { kind: 'failed', reason: 'refresh_failed' }
    const next = mintSid()
    for (const a of apps) a.valid.add(next)
    persona.session = { headerType: 'cookie', value: `sid=${next}`, adapterUsed: 'json' }
    return { kind: 'refreshed' }
  }
  const mints: { readonly origin: string; readonly sid: string }[] = []
  const gate = { mint: async (_origin: string): Promise<void> => {} }
  const broker = new SealedRunBroker({
    transportConfig: { http2: false },
    storage: store,
    ...(relogin === 'none' ? {} : { reauth }),
    // Each isolated login is per origin: its credential is valid (and may be sent) only there.
    mintIsolatedSession: async ({ origin }) => {
      assert.ok(origin !== undefined, 'an isolated login names its origin')
      await gate.mint(origin)
      const sid = mintSid()
      apps.find(a => a.origin === origin)?.valid.add(sid)
      mints.push({ origin, sid })
      return mintedLogin({ headers: { Cookie: `sid=${sid}` } })
    },
  })
  t.after(() => {
    broker.disposeRun(runId)
    broker.closeTransport()
  })
  const send = (a: App, pathAndQuery: string, extra: Partial<BrokerHttpRequest> = {}) =>
    broker.executeHttp(
      {
        ...{
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null } as const,
          origin: a.origin,
          method: 'GET',
          pathAndQuery,
        },
        ...{ persona: persona.handle, runId, followRedirects: false, ...extra },
      },
      grant,
      AbortSignal.timeout(4_000),
    )
  const endRoutes = () => broker.sessionEndRoutes(runId, grant)
  return { send, endRoutes, events, mints, gate, reauths: () => reauths }
}

const POST = {
  method: 'POST',
  body: '{}',
  headers: { 'content-type': 'application/json' },
} as const
const ROUND = { session: brokerSessionHandle('r1:1') }
const hitsOf = (a: App, path: string) => a.wire.filter(h => h.path === path)

describe('A8-01: a dead jar answer is never evidence, whatever its status', () => {
  test('without a re-login every non-2xx answer of the dead jar is tagged', async t => {
    const a = await app(t)
    const { send } = lab(t, [a], 'none')
    assert.equal((await send(a, '/account/sign-out')).evidenceInvalid, 'stale_generation')
    for (const status of [302, 403, 404, 500]) {
      const res = await send(a, `/dead/${status}`)
      assert.equal(res.status, status)
      assert.equal(res.evidenceInvalid, 'stale_generation', String(status))
    }
  })

  test('a non-mutating 403 heals the dead jar and retries once; the retried answer is evidence', async t => {
    const a = await app(t)
    const h = lab(t, [a], 'refreshes')
    await h.send(a, '/account/sign-out')
    const res = await h.send(a, '/api/posts/1')
    assert.deepEqual([res.status, res.evidenceInvalid, h.reauths()], [200, undefined, 1])
    assert.equal(hitsOf(a, '/api/posts/1').length, 2)
  })

  test('a failed re-login keeps the 403 tagged; a dead-jar write is sent once and tagged', async t => {
    const a = await app(t)
    const failing = lab(t, [a], 'fails')
    await failing.send(a, '/account/sign-out')
    const read = await failing.send(a, '/api/posts/1')
    assert.deepEqual([read.status, read.evidenceInvalid], [403, 'stale_generation'])

    const b = await app(t)
    const writer = lab(t, [b], 'refreshes')
    await writer.send(b, '/account/sign-out')
    const write = await writer.send(b, '/api/posts/1', POST)
    assert.deepEqual([write.status, write.evidenceInvalid], [403, 'stale_generation'])
    assert.deepEqual([hitsOf(b, '/api/posts/1').length, writer.reauths()], [1, 0])
  })

  test('a sign-out answering 302 to a non-login page is tagged and recorded', async t => {
    const a = await app(t)
    const { send, endRoutes } = lab(t, [a], 'refreshes')
    const res = await send(a, '/abmelden')
    assert.deepEqual([res.status, res.evidenceInvalid], [302, 'stale_generation'])
    assert.deepEqual(endRoutes(), [{ origin: a.origin, method: 'GET', path: '/abmelden' }])
  })

  test('clean twin: a live session refused with 403 stays untagged evidence', async t => {
    const a = await app(t)
    const { send, reauths } = lab(t, [a], 'refreshes')
    const res = await send(a, '/api/forbidden')
    assert.deepEqual([res.status, res.evidenceInvalid, reauths()], [403, undefined, 0])
  })
})

describe('A8-02: isolated logins are per origin', () => {
  test('concurrent expiries on A and B each re-mint their own credential', async t => {
    const [a, b] = [await app(t), await app(t)]
    const h = lab(t, [a, b], 'none')
    assert.equal((await h.send(a, '/api/me', ROUND)).status, 200)
    assert.equal((await h.send(b, '/api/me', ROUND)).status, 200)
    assert.equal(h.mints.length, 2)
    a.valid.clear()
    b.valid.clear()
    // A's re-mint is in flight until B's expired answer has reached the broker.
    let bExpired: () => void = () => {}
    const expired = new Promise<void>(r => (bExpired = r))
    let aMinting: () => void = () => {}
    const minting = new Promise<void>(r => (aMinting = r))
    h.gate.mint = async origin => {
      if (origin !== a.origin) return
      aMinting()
      await expired
      await new Promise(r => setTimeout(r, 40))
    }
    const readA = h.send(a, '/api/me', ROUND)
    await minting
    const readB = h.send(b, '/api/me', ROUND)
    while (hitsOf(b, '/api/me').length < 2) await new Promise(r => setTimeout(r, 2))
    bExpired()
    assert.deepEqual([(await readA).status, (await readB).status], [200, 200])
    const own = (x: App) => new Set(h.mints.filter(m => m.origin === x.origin).map(m => m.sid))
    for (const x of [a, b])
      for (const hit of x.wire)
        assert.ok(own(x).has(hit.sid), `${x.origin} only ever saw its own origin's credential`)
    assert.equal(h.mints.length, 4, 'one re-mint per origin')
  })

  test('a jar killed on A is neither dead on B nor healed by a re-mint on B', async t => {
    const [a, b] = [await app(t), await app(t)]
    const h = lab(t, [a, b], 'none')
    await h.send(b, '/api/me', ROUND)
    await h.send(a, '/account/sign-out', ROUND)
    const live = await h.send(b, '/api/me', ROUND)
    assert.deepEqual([live.status, live.evidenceInvalid], [200, undefined], 'B is still live')
    await h.send(b, '/account/sign-out', ROUND)
    assert.equal((await h.send(b, '/api/me', ROUND)).evidenceInvalid, undefined, 'B re-minted')
    const write = await h.send(a, '/api/posts/1', { ...ROUND, ...POST })
    assert.deepEqual([write.status, write.evidenceInvalid], [403, 'stale_generation'])
  })
})

describe('A8-03: a superseded jar never re-kills its successor', () => {
  // `/api/plain` expires without a cookie clear: its re-login heals the custody without the tripwire ever tripping.
  for (const healer of ['/api/me', '/api/plain'])
    test(`a late 401 + clear of the login ${healer} replaced retries on the healed one`, async t => {
      const a = await app(t)
      const h = lab(t, [a], 'refreshes')
      a.valid.clear()
      let release: () => void = () => {}
      const held = new Promise<void>(r => (release = r))
      a.hold = path => (path === '/api/me?late' && h.reauths() === 0 ? held : Promise.resolve())
      const late = h.send(a, '/api/me?late') // sent strictly before the heal
      while (hitsOf(a, '/api/me?late').length === 0) await new Promise(r => setTimeout(r, 2))
      await new Promise(r => setTimeout(r, 5))
      assert.equal((await h.send(a, healer)).status, 200)
      release()
      const res = await late
      assert.deepEqual([res.status, res.evidenceInvalid], [200, undefined])
      const next = await h.send(a, '/api/me')
      assert.deepEqual([next.status, next.evidenceInvalid, h.reauths()], [200, undefined, 1])
    })
})

describe('A8-04: only the vault credential can end the persona session', () => {
  for (const [name, probe] of [
    ['alg_none tamper', { authMutation: { kind: 'alg_none' } }],
    ['caller-set credential', { headers: { 'x-api-key': 'caller-set-key-0001' } }],
  ] as const satisfies readonly (readonly [string, Partial<BrokerHttpRequest>])[])
    test(`${name}: its rejection leaves the live jar live and is itself evidence`, async t => {
      const a = await app(t)
      const h = lab(t, [a], 'none')
      assert.equal((await h.send(a, '/api/me')).status, 200)
      const rejected = await h.send(a, '/api/me', probe)
      assert.deepEqual([rejected.status, rejected.evidenceInvalid], [401, undefined])
      const real = await h.send(a, '/api/me')
      assert.deepEqual([real.status, real.evidenceInvalid], [200, undefined])
      assert.deepEqual(h.endRoutes(), [])
      assert.ok(h.events('broker.persona_auth.degraded').length === 0)
    })
})

describe('A8-05: an expired answer never records its route as a session end', () => {
  test('GET /api/me stays readable on a read-only privileged page; the sign-out does not', async t => {
    const a = await app(t)
    const h = lab(t, [a], 'refreshes')
    a.valid.clear()
    const me = await h.send(a, '/api/me')
    assert.deepEqual([me.status, me.evidenceInvalid, h.reauths()], [200, undefined, 1])
    assert.deepEqual(h.endRoutes(), [])
    await h.send(a, '/account/sign-out')
    const guard = (pathAndQuery: string) =>
      evaluateReadOnlyPrivilegedGuard({
        ...{ method: 'GET', origin: a.origin, pathAndQuery, readOperation: false },
        sessionEndRoutes: h.endRoutes(),
      }).reason
    assert.equal(guard('/api/me'), null)
    assert.equal(guard('/account/sign-out'), 'privileged_side_effect_get')
  })
})
