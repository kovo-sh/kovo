/**
 * Rung-1 real-process loopback: a session-clearing `Set-Cookie` never wipes a shared persona's attested credential
 * cookie — every persona's `GET /api/me` stays `200` for the rest of the run.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { readBrokerRefusalCode } from '../src/server/engine/coding-swarm/broker-refusal.ts'
import {
  runSwarmDeterministicFloor,
  swarmFloorPersonasOf,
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

async function sessionRuntime(origin: string) {
  const rt = await createSeamScanRuntime({
    target: `${origin}/`,
    personas: Object.fromEntries(
      PERSONAS.map(p => [
        p,
        { cookies: { sid: `tok-${p}`, theme: 'dark' }, tenant: p.slice(0, 5), role: p },
      ]),
    ),
    seedTemplates: [
      { method: 'GET', pathTemplate: '/logout', provenance: 'captured' },
      { method: 'GET', pathTemplate: '/api/me', provenance: 'captured' },
    ],
  })
  disposers.push(() => rt.dispose())
  return rt
}

async function assertAllPersonasLive(
  rt: Awaited<ReturnType<typeof sessionRuntime>>,
): Promise<void> {
  for (const p of PERSONAS) {
    const me = await rt.broker.send(p, {
      method: 'GET',
      url: '/api/me',
      round: { kind: 'no_round', reason: 'test' },
    })
    assert.equal(me.status, 200, `${p} session must survive`)
    assert.equal(JSON.parse(me.body).user, p, 'the persona jar still carries its own credential')
  }
}

describe('host logout custody guard', () => {
  it('a session-clearing Set-Cookie never wipes the shared persona credential cookie', async () => {
    const app = await startSessionApp()
    const rt = await sessionRuntime(app.origin)
    for (const p of PERSONAS) {
      assert.equal(
        (
          await rt.broker.send(p, {
            method: 'GET',
            url: '/api/clear',
            round: { kind: 'no_round', reason: 'test' },
          })
        ).status,
        401,
      )
    }
    await assertAllPersonasLive(rt)
    await assertAllPersonasLive(rt)
  })
})
