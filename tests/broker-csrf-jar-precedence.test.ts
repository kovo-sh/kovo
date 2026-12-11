/**
 * Live session-paired CSRF token precedence over a static persona-vault CSRF header snapshot.
 *
 * Failure class: a cookie persona's vault carries an `X-CSRF-Token` captured at seed/login time. The vault overlay
 * lands on the outbound headers before CSRF binding, so the binder saw the stale header and skipped the fresh
 * `<meta name="csrf-token">` token the broker harvested from live HTML, and every JSON mutation answered `403`.
 *
 * Proven over a REAL `RequestBroker` against a loopback twin:
 *   - the live jar token overrides the stale vault snapshot on a cookie-session hop (`200`), and the header leaves
 *     vault custody in the wire provenance;
 *   - an explicit per-request caller `X-CSRF-Token` is still honored verbatim (neither the vault snapshot nor the jar
 *     token clobbers it);
 *   - `csrfBind` off still sends the vault snapshot unchanged.
 */
import assert from 'node:assert/strict'
import { createServer, type RequestListener } from 'node:http'
import type { AddressInfo } from 'node:net'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const STALE = 'stale-vault-token'
const FRESH = 'fresh-jar-token'
const PROBE = 'custom-probe-token'

type TwinScope = { after: (fn: () => void | Promise<void>) => void }

/** Session-cookie app: `GET /` renders the session's `<meta>` token; `POST /api/items` needs it in `X-CSRF-Token`. */
async function startTwin(t: TwinScope): Promise<{ origin: string; seen: (string | undefined)[] }> {
  const seen: (string | undefined)[] = []
  const handler: RequestListener = (req, res) => {
    req.resume()
    req.on('end', () => {
      const cookie = String(req.headers.cookie ?? '')
      if (!cookie.includes('appsession=c1')) {
        res.writeHead(401).end()
        return
      }
      if (req.method === 'GET') {
        res.writeHead(200, { 'content-type': 'text/html' })
        res.end(
          `<html><head><meta name="csrf-token" content="${FRESH}"></head><body>ok</body></html>`,
        )
        return
      }
      const token = req.headers['x-csrf-token']
      const value = Array.isArray(token) ? token[0] : token
      seen.push(value)
      res.writeHead(value === FRESH ? 200 : 403, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ ok: value === FRESH }))
    })
  }
  const server = createServer(handler)
  t.after(
    () =>
      new Promise<void>(resolve => {
        server.closeAllConnections()
        server.close(() => resolve())
      }),
  )
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, seen }
}

async function harness(t: TwinScope, runId: string) {
  const twin = await startTwin(t)
  const persona = {
    id: 'p_web',
    handle: 'web',
    roleLabel: 'web',
    tenantRef: 'org-a',
    privilege: 'owner',
    originAllowlist: [twin.origin],
    canaryMarkers: [],
    authKind: 'cookie',
    headerName: 'Cookie',
    secret: 'appsession=c1',
    extraHeaders: { 'X-CSRF-Token': STALE },
  } as unknown as ResolvedPersona
  const grant = makeLabGrant(twin.origin, { tier: 3, personas: new Map([['web', persona]]) })
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const signal = new AbortController().signal
  const send = (extra: Partial<BrokerHttpRequest>) =>
    broker.executeHttp(
      {
        origin: twin.origin,
        method: 'GET',
        pathAndQuery: '/',
        headers: {},
        persona: 'web',
        runId,
        assignmentId: `${runId}-a1`,
        scopeRevision: 1,
        csrfBind: true,
        ...extra,
      },
      grant,
      signal,
    )
  const page = await send({})
  assert.equal(page.status, 200, 'the HTML page seeds the live jar token')
  const post = (headers: Record<string, string>, csrfBind = true) =>
    send({
      method: 'POST',
      pathAndQuery: '/api/items',
      headers: { 'content-type': 'application/json', ...headers },
      body: JSON.stringify({ name: 'item' }),
      csrfBind,
    })
  return { twin, post }
}

test('cookie persona: live <meta> jar token overrides a stale vault X-CSRF-Token snapshot', async t => {
  const { twin, post } = await harness(t, 'run-csrf-jar-precedence')
  const res = await post({})
  assert.equal(res.status, 200, 'the JSON POST carries the live session-paired token')
  assert.deepEqual(twin.seen, [FRESH])
  const prov = res.wireCredentialProvenance
  assert.ok(prov, 'the exchange records wire credential provenance')
  assert.ok(
    !prov.vaultHeaderNames.includes('x-csrf-token'),
    'the overridden header left vault custody',
  )
  assert.ok(prov.sources.includes('csrf_bind'))
})

test('explicit caller X-CSRF-Token is honored verbatim; csrfBind off keeps the vault snapshot', async t => {
  const { twin, post } = await harness(t, 'run-csrf-jar-precedence-caller')
  const probe = await post({ 'X-CSRF-Token': PROBE })
  assert.equal(probe.status, 403, 'a deliberate tampered token reaches the wire untouched')
  const unbound = await post({}, false)
  assert.equal(unbound.status, 403)
  assert.deepEqual(twin.seen, [PROBE, STALE])
})
