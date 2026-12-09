/**
 * Rung-1 real-process loopback: a credentialed `GET /logout` never reaches the wire (floor skip + runtime broker
 * refusal on the initial URL and on a followed redirect hop), and a session-clearing `Set-Cookie` never wipes a shared
 * persona's attested credential cookie — every persona's `GET /api/me` stays `200` for the rest of the run.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, describe, it } from 'node:test'
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import { readBrokerRefusalCode } from '../src/server/engine/coding-swarm/broker-refusal.ts'
import {
  runSwarmDeterministicFloor,
  type SwarmFloorLedger,
} from '../src/server/engine/coding-swarm/swarm-floor.ts'

const PERSONAS = ['org_a_owner', 'org_a_member', 'org_b_owner'] as const

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

/** Session app: `/logout` revokes the caller's server-side token; `/api/me` is 200 only while the token is live. */
async function startSessionApp(): Promise<{
  origin: string
  hits: string[]
  revoked: Set<string>
}> {
  const hits: string[] = []
  const live = new Set(PERSONAS.map(p => `tok-${p}`))
  const revoked = new Set<string>()
  const sid = (req: IncomingMessage): string | null =>
    /(?:^|;\s*)sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1] ?? null
  const handle = (req: IncomingMessage, res: ServerResponse): void => {
    const path = new URL(req.url ?? '/', 'http://x').pathname
    const token = sid(req)
    if (path === '/logout') {
      if (token && live.delete(token)) revoked.add(token)
      res.writeHead(200, { 'set-cookie': 'sid=; Max-Age=0; Path=/' }).end('bye')
    } else if (path === '/go-out') {
      res.writeHead(302, { location: '/logout' }).end()
    } else if (path === '/api/me') {
      if (token && live.has(token))
        res.writeHead(200).end(JSON.stringify({ user: token.slice('tok-'.length) }))
      else
        res
          .writeHead(401, { 'set-cookie': 'sid=deleted; Expires=Thu, 01 Jan 1970 00:00:00 GMT' })
          .end()
    } else if (path === '/api/clear') {
      res.writeHead(401, { 'set-cookie': 'sid=; Max-Age=0' }).end()
    } else res.writeHead(404).end()
  }
  const srv = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      hits.push(`${req.method} ${req.url} ${sid(req) ?? '-'}`)
      handle(req, res)
    })
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  disposers.push(() => new Promise<void>(resolve => srv.close(() => resolve())))
  return { origin: `http://127.0.0.1:${addr.port}`, hits, revoked }
}

function sessionRuntime(origin: string) {
  const rt = createKovoScanRuntime({
    target: `${origin}/`,
    personas: Object.fromEntries(
      PERSONAS.map(p => [
        p,
        { cookies: { sid: `tok-${p}`, theme: 'dark' }, tenant: p.slice(0, 5), role: p },
      ]),
    ),
    seedTemplates: [
      { method: 'GET', pathTemplate: '/logout' },
      { method: 'GET', pathTemplate: '/api/me' },
    ],
  })
  disposers.push(() => rt.dispose())
  return rt
}

async function assertAllPersonasLive(rt: ReturnType<typeof sessionRuntime>): Promise<void> {
  for (const p of PERSONAS) {
    const me = await rt.broker.send(p, { method: 'GET', url: '/api/me' })
    assert.equal(me.status, 200, `${p} session must survive`)
    assert.equal(JSON.parse(me.body).user, p, 'the persona jar still carries its own credential')
  }
}

describe('host logout custody guard', () => {
  it('deterministic floor never sends a credentialed GET /logout; every persona stays live', async () => {
    const app = await startSessionApp()
    const rt = sessionRuntime(app.origin)
    const ledger: SwarmFloorLedger = {
      sends: 0,
      sends2xx: 0,
      ok2xxOps: new Set(),
      confirmedByOracle: {},
    }
    const floor = await runSwarmDeterministicFloor({
      rt,
      personas: [
        ...PERSONAS.map(id => ({ id, authenticated: true, tenant: null, role: null })),
        { id: 'anonymous', authenticated: false, tenant: null, role: null },
      ],
      target: `${app.origin}/`,
      ledger,
      shouldStop: () => false,
      counterPrefix: 'logout_guard',
    })
    assert.equal(floor.stoppedBy, null)
    const credentialedLogouts = app.hits.filter(
      h => h.startsWith('GET /logout ') && !h.endsWith(' -'),
    )
    assert.deepEqual(credentialedLogouts, [], 'no credentialed logout may reach the wire')
    assert.equal(app.revoked.size, 0)
    assert.equal(rt.counters()['logout_guard.floor.session_destructive_skipped'], PERSONAS.length)
    await assertAllPersonasLive(rt)
  })

  it('runtime broker refuses credentialed logout on the initial URL and a redirect hop', async () => {
    const app = await startSessionApp()
    const rt = sessionRuntime(app.origin)
    for (const p of PERSONAS) {
      for (const url of ['/logout', '/LogOut?next=/', '/sign-out', '/%6cogout']) {
        await assert.rejects(
          () => rt.broker.send(p, { method: 'GET', url }),
          (err: unknown) => readBrokerRefusalCode(err) === 'BROKER_DENIED',
        )
      }
      await assert.rejects(
        () => rt.broker.send(p, { method: 'GET', url: '/go-out' }),
        (err: unknown) => readBrokerRefusalCode(err) === 'BROKER_DENIED',
      )
    }
    assert.deepEqual(
      app.hits.filter(h => !h.startsWith('GET /go-out ')),
      [],
      'only the redirecting hop may reach the wire',
    )
    assert.equal(app.revoked.size, 0)
    assert.equal(rt.counters()['broker.session_destructive_logout_refused'], PERSONAS.length * 5)
    // Anonymous carries no persona session: its logout is not session-destructive.
    assert.equal((await rt.broker.send('anonymous', { method: 'GET', url: '/logout' })).status, 200)
    await assertAllPersonasLive(rt)
  })

  it('a session-clearing Set-Cookie never wipes the shared persona credential cookie', async () => {
    const app = await startSessionApp()
    const rt = sessionRuntime(app.origin)
    for (const p of PERSONAS) {
      assert.equal((await rt.broker.send(p, { method: 'GET', url: '/api/clear' })).status, 401)
    }
    assert.equal(rt.counters()['broker.persona_credential_cookie_write_refused'], PERSONAS.length)
    await assertAllPersonasLive(rt)
    // A round jar is throwaway and stays faithful: the clear applies there only.
    const round = { session: 'r1:0' }
    assert.equal(
      (await rt.broker.send('org_a_owner', { method: 'GET', url: '/api/clear', ...round })).status,
      401,
    )
    const cleared = await rt.broker.send('org_a_owner', { method: 'GET', url: '/api/me', ...round })
    assert.equal(cleared.status, 401, 'the round jar honours the clear (its sid is gone)')
    assert.equal(app.hits.at(-1), 'GET /api/me -')
    await assertAllPersonasLive(rt)
  })
})
