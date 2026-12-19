/**
 * Host-custody CSRF placeholder rehydration (C103 recall family `(adopt_unusable_response | setup_rejected_non2xx, kernel)`
 * on `bearer_plus_csrf_cookie_419` / `double_submit_xsrf_header`).
 *
 * Failure class: on a round-jar hop the broker takes a rendered page's hidden `<input>` CSRF token into jar custody and
 * scrubs it from the response to its digest-attested placeholder BEFORE the script reads it. A script that copies that
 * page token into its own JSON write could only echo the placeholder (the binder never rewrites a script-supplied key),
 * so every owner setup answered `419`. And a page rendered beside a double-submit `XSRF-TOKEN` cookie overwrote the
 * cookie's header-custody slot, so the anti-forgery header carried the page token instead of the cookie it rides with.
 *
 * Proven over a REAL `RequestBroker` against a loopback twin (bearer persona + round session jar):
 *   - the echoed placeholder rides the wire as the live page token, the header echoes the double-submit cookie (`201`);
 *   - a placeholder naming a digest this jar never held stays verbatim (fail closed, `419`);
 *   - another persona's jar never fills persona A's placeholder (`419`);
 *   - `csrfBind` off never rehydrates (`419`).
 */
import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { createServer, type RequestListener } from 'node:http'
import type { AddressInfo } from 'node:net'
import test from 'node:test'
import { roundSessionBrokerHandle } from '../src/server/broker-session-isolation.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type TwinScope = { after: (fn: () => void | Promise<void>) => void }
type Seen = { csrf: unknown; xsrf: string | undefined }

const cookiesOf = (raw: string | undefined): Map<string, string> =>
  new Map(
    (raw ?? '')
      .split(';')
      .map(p => p.trim().split('='))
      .filter(kv => kv.length === 2)
      .map(([k, v]) => [k!, decodeURIComponent(v!)]),
  )

/**
 * `GET /records` renders a per-principal hidden `csrf` input AND sets a double-submit `XSRF-TOKEN` cookie; `POST /records`
 * demands both: JSON `csrf` == the rendered token and `X-XSRF-TOKEN` == the cookie it sends.
 */
async function startTwin(t: TwinScope): Promise<{ origin: string; seen: Seen[] }> {
  const seen: Seen[] = []
  const page = new Map<string, string>(),
    xsrf = new Map<string, string>()
  const handler: RequestListener = (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const who = String(req.headers.authorization ?? '')
      if (!who.startsWith('Bearer ')) return void res.writeHead(401).end()
      if (req.method === 'GET') {
        const token = randomBytes(12).toString('hex'),
          cookie = randomBytes(12).toString('base64')
        page.set(who, token)
        xsrf.set(who, cookie)
        res.writeHead(200, {
          'content-type': 'text/html; charset=utf-8',
          'set-cookie': `XSRF-TOKEN=${encodeURIComponent(cookie)}; Path=/; SameSite=Lax`,
        })
        return void res.end(
          `<html><body><form method="post"><input type="hidden" name="csrf" value="${token}"></form></body></html>`,
        )
      }
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}') as { csrf?: unknown }
      const header = req.headers['x-xsrf-token']
      const s = { csrf: body.csrf, xsrf: Array.isArray(header) ? header[0] : header }
      seen.push(s)
      const ok =
        s.csrf === page.get(who) &&
        s.xsrf === xsrf.get(who) &&
        cookiesOf(req.headers.cookie).get('XSRF-TOKEN') === xsrf.get(who)
      res.writeHead(ok ? 201 : 419, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ ok }))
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

const bearer = (handle: string, origin: string): ResolvedPersona =>
  ({
    id: `persona-${handle}`,
    handle,
    roleLabel: 'admin',
    tenantRef: `org-${handle}`,
    originAllowlist: [origin],
    authKind: 'bearer',
    headerName: null,
    secret: `tok-${handle}-${randomBytes(6).toString('hex')}`,
    canaryMarkers: [],
  }) as unknown as ResolvedPersona

async function harness(t: TwinScope, runId: string) {
  const twin = await startTwin(t)
  const personas = new Map([
    ['a', bearer('a', twin.origin)],
    ['b', bearer('b', twin.origin)],
  ])
  const grant = makeLabGrant(twin.origin, { tier: 3, personas })
  const broker = new RequestBroker({ rejectUnauthorized: false })
  t.after(() => broker.closeTransport())
  const signal = new AbortController().signal
  const send = (persona: string, extra: Partial<BrokerHttpRequest>) =>
    broker.executeHttp(
      {
        origin: twin.origin,
        method: 'GET',
        pathAndQuery: '/records',
        headers: {},
        persona,
        session: roundSessionBrokerHandle(`${runId}:${persona}`),
        runId,
        followRedirects: false,
        ...extra,
      },
      grant,
      signal,
    )
  /** The page's hidden token exactly as the script reads it (the broker's custody placeholder). */
  const pageToken = async (persona: string): Promise<string> => {
    const page = await send(persona, {})
    assert.equal(page.status, 200)
    const token = /name="csrf" value="([^"]*)"/.exec(String(page.body ?? ''))?.[1]
    assert.ok(
      token !== undefined && token.startsWith('[redacted:csrf:'),
      `custody placeholder, got ${token}`,
    )
    return token
  }
  const create = (persona: string, csrf: string, csrfBind = true) =>
    send(persona, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ body: 'x', csrf }),
      ...(csrfBind ? { csrfBind: true } : {}),
    })
  return { twin, pageToken, create }
}

test('an echoed custody placeholder rides the wire as the live page token beside the double-submit cookie', async t => {
  const { twin, pageToken, create } = await harness(t, 'run-csrf-rehydrate')
  const token = await pageToken('a')
  const res = await create('a', token)
  assert.equal(res.status, 201, JSON.stringify(twin.seen))
  const [wire] = twin.seen
  assert.ok(typeof wire?.csrf === 'string' && !wire.csrf.includes('redacted'))
  assert.ok(wire?.xsrf !== undefined && !wire.xsrf.includes('redacted'))
  assert.ok(res.csrfWireCarriers?.includes('json_field'), 'the rehydrated body is a host carrier')
})

test('a placeholder this jar never held, a foreign persona jar, and csrfBind off stay verbatim', async t => {
  const { twin, pageToken, create } = await harness(t, 'run-csrf-rehydrate-negative')
  const token = await pageToken('a')
  const forged = token.replace(
    /#sha256-[0-9a-f]{64}\]$/,
    `#sha256-${createHash('sha256').update('never-issued').digest('hex')}]`,
  )
  assert.equal((await create('a', forged)).status, 419)
  await pageToken('b')
  assert.equal((await create('b', token)).status, 419, "persona b's jar never fills a's token")
  assert.equal((await create('a', token, false)).status, 419)
  assert.ok(
    twin.seen.every(s => typeof s.csrf === 'string' && s.csrf.startsWith('[redacted:csrf:')),
  )
})
