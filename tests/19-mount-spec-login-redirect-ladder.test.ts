/**
 * P1-19 (Rung 1, hermetic, `$0`): a served spec guarded by a login REDIRECT (not a `401` / `403`) is read up the
 * persona ladder. The probe asks each location single-hop: a `302 -> /login` climbs to the next persona like a refusal,
 * so the login page's `200` never settles the location for `anonymous`. Controls: a spec moved by a plain redirect is
 * still read (the first redirected persona follows it when no one answers directly), and a location that redirects
 * every persona to the login page folds nothing.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdtempSync, readFileSync, rmSync, existsSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'

import { OPENAPI_ROUTES_DOC } from '../src/server/engine/coding-swarm/seam-surface.ts'
import { mountSpecProbePortOf } from '../src/server/engine/coding-swarm/served-openapi-ops.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const SESSION = 'sid=alice-session'

const specOf = (path: string): string =>
  JSON.stringify({
    openapi: '3.0.3',
    info: { title: 'app-a', version: '1' },
    paths: { [path]: { get: {} } },
  })

/** Loopback cookie-session app: `routes` answers each pathname given whether the request carries the session cookie. */
async function harness(
  routes: (path: string, authed: boolean) => { status: number; location?: string; body?: string },
) {
  const sent: string[] = []
  const server = createServer((req, res) => {
    const path = new URL(req.url ?? '/', 'http://loopback').pathname
    const authed = (req.headers.cookie ?? '').includes(SESSION)
    sent.push(`${authed ? 'alice' : 'anonymous'} ${path}`)
    if (path === '/login')
      return void res.writeHead(200, { 'content-type': 'text/html' }).end('<form>login</form>')
    const r = routes(path, authed)
    const headers: Record<string, string> = { 'content-type': 'application/json' }
    if (r.location !== undefined) headers.location = r.location
    res.writeHead(r.status, headers).end(r.body ?? '')
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const target = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const rt = await createSeamScanRuntime({
    target,
    personas: { alice: { cookies: { sid: 'alice-session' }, tenant: 't1', role: 'member' } },
  })
  const counters = new Map<string, number>()
  const ledger = new SwarmRouteLedger({
    target,
    counter: (n, d = 1) => counters.set(n, (counters.get(n) ?? 0) + d),
    personas: [],
    onAnomaly: () => {},
  })
  const port = mountSpecProbePortOf({ ...rt, authPaths: [] }, new AbortController().signal)
  const plane = mkdtempSync(join(tmpdir(), 'p1-19-plane-'))
  const opsOf = (): string[] => {
    const doc = join(plane, OPENAPI_ROUTES_DOC)
    if (!existsSync(doc)) return []
    return readFileSync(doc, 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l) as { method: string; pathTemplate: string })
      .map(r => `${r.method} ${r.pathTemplate}`)
  }
  const dispose = async () => {
    rmSync(plane, { recursive: true, force: true })
    await rt.dispose()
    server.closeAllConnections()
    server.close()
  }
  return { ledger, port, plane, sent, counters, opsOf, dispose }
}

const LOGIN_WALL = { status: 302, location: '/login' }
const NOT_FOUND = { status: 404, body: 'not found' }

describe('mount-spec probe: a login redirect climbs the persona ladder', () => {
  it('reads a login-redirect-guarded spec as the authenticated persona', async t => {
    const h = await harness((path, authed) =>
      path !== '/openapi.json'
        ? NOT_FOUND
        : authed
          ? { status: 200, body: specOf('/items') }
          : LOGIN_WALL,
    )
    t.after(h.dispose)
    h.ledger.openRootSpecProbe([])
    await h.ledger.probeMountSpecs(h.port, h.plane)
    assert.deepEqual(h.opsOf(), ['GET /items'])
    assert.equal(h.counters.get('route_ledger.auth_spec_probe_ops'), 1)
    const spec = h.sent.filter(x => x.endsWith(' /openapi.json'))
    assert.deepEqual(
      spec,
      ['anonymous /openapi.json', 'alice /openapi.json'],
      'single-hop each, no fallback',
    )
    assert.ok(!h.sent.includes('anonymous /login'), `the login page is never fetched: ${h.sent}`)
  })

  it('control: a spec moved by a plain redirect is still read by following it', async t => {
    const h = await harness(path =>
      path === '/openapi.json'
        ? { status: 301, location: '/v2/openapi.json' }
        : path === '/v2/openapi.json'
          ? { status: 200, body: specOf('/moved') }
          : NOT_FOUND,
    )
    t.after(h.dispose)
    h.ledger.openRootSpecProbe([])
    await h.ledger.probeMountSpecs(h.port, h.plane)
    assert.deepEqual(h.opsOf(), ['GET /moved'])
    assert.equal(h.counters.get('route_ledger.auth_spec_probe_ops'), undefined, 'read as anonymous')
  })

  it('control: a location every persona is redirected to the login page from folds nothing', async t => {
    const h = await harness(path => (path === '/openapi.json' ? LOGIN_WALL : NOT_FOUND))
    t.after(h.dispose)
    h.ledger.openRootSpecProbe([])
    await h.ledger.probeMountSpecs(h.port, h.plane)
    assert.deepEqual(h.opsOf(), [])
    const before = h.sent.length
    await h.ledger.probeMountSpecs(h.port, h.plane)
    assert.equal(h.sent.length, before, 'a settled location is never resent')
  })
})
