/**
 * Rung-1 (<5s, `$0`, loopback) pins for a BEARER-ONLY persona's run-scoped baseline jar (an `Authorization: Bearer`
 * credential and zero pre-seeded cookies) on a session-keyed anti-forgery web surface: `GET /links` opens a server
 * session (`Set-Cookie: app_session=sid_1; HttpOnly` + a URL-encoded `XSRF-TOKEN=abc%3D%3D`), and `POST /links`
 * answers 419 unless the real request carries the bearer AND `Cookie: app_session=sid_1` AND the URL-decoded
 * `X-XSRF-TOKEN: abc==`. A sessionless persona read used to bind no jar at all (`resolveJarPolicy` -> `unbound`), so
 * the read's `Set-Cookie` was dropped and the bound write answered 419. The jar is keyed by the persona alone: another
 * persona never presents the session or token the first one was issued.
 * Real wire seams: loopback HTTP twin <- real `RequestBroker` (vault bearer injection, jar capture, CSRF binding).
 */
import assert from 'node:assert/strict'
import type { IncomingHttpHeaders, IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { listenDisposable } from './helpers/disposable.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const BEARERS: Readonly<Record<string, string>> = {
  user_a_token: 'bearer-user-a-4f19c2',
  user_b_token: 'bearer-user-b-81d7e0',
}

const FORM_TOKEN = 'form-tok-7c21a9e4b0d35f68'

interface Seen {
  readonly method: string
  readonly path: string
  readonly headers: IncomingHttpHeaders
  readonly status: number
}

/** `GET /links` issues one session per server; `POST /links` needs bearer + that session cookie + its decoded token. */
async function startSessionCsrfApp(t: Pick<TestContext, 'after'>) {
  const seen: Seen[] = []
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    let body = ''
    req.setEncoding('utf8')
    req.on('data', (chunk: string) => (body += chunk))
    req.on('end', () => {
      const path = new URL(req.url ?? '/', 'http://loopback').pathname
      const send = (status: number, extra: Record<string, string | string[]> = {}) => {
        seen.push({ method: String(req.method), path, headers: req.headers, status })
        res.writeHead(status, { 'content-type': 'application/json', ...extra })
        res.end(status === 200 ? '{"links":[]}' : '{"error":"page_expired"}')
      }
      const bearer = Object.values(BEARERS).some(
        tok => req.headers.authorization === `Bearer ${tok}`,
      )
      // A cookie-free form surface: the read renders a hidden token bound to the bearer (no `Set-Cookie`), and the
      // write answers 201 only when its urlencoded body echoes that exact token.
      if (req.method === 'GET' && path === '/notes') {
        seen.push({ method: 'GET', path, headers: req.headers, status: 200 })
        res.writeHead(200, { 'content-type': 'text/html' })
        return res.end(
          `<form method="post"><input type="hidden" name="_token" value="${FORM_TOKEN}"></form>`,
        )
      }
      if (req.method === 'POST' && path === '/notes') {
        const ok = bearer && new URLSearchParams(body).get('_token') === FORM_TOKEN
        seen.push({ method: 'POST', path, headers: req.headers, status: ok ? 201 : 419 })
        res.writeHead(ok ? 201 : 419)
        return res.end()
      }
      if (req.method === 'GET' && path === '/links')
        return send(200, {
          'set-cookie': ['app_session=sid_1; Path=/; HttpOnly', 'XSRF-TOKEN=abc%3D%3D; Path=/'],
        })
      const cookie = String(req.headers.cookie ?? '')
      const ok =
        bearer &&
        cookie.split(';').some(c => c.trim() === 'app_session=sid_1') &&
        req.headers['x-xsrf-token'] === 'abc=='
      return send(ok ? 200 : 419)
    })
  })
  return { origin: listener.origin, seen }
}

function bearerPersona(handle: string, origin: string): ResolvedPersona {
  return {
    ...{ id: `persona-${handle}`, handle, roleLabel: 'member:tenant-a', tenantRef: 'tenant-a' },
    ...{
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: null,
      secret: BEARERS[handle]!,
    },
    canaryMarkers: [],
  } as ResolvedPersona
}

async function bearerBroker(t: Pick<TestContext, 'after'>) {
  const { origin, seen } = await startSessionCsrfApp(t)
  const ids = Object.keys(BEARERS)
  const grant: Grant = {
    ...{ origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 1000, audit: () => undefined },
    canRead: o => new URL(o).origin === origin,
    personas: new Map(ids.map(id => [id, bearerPersona(id, origin)])),
    secrets: ids.map(id => ({ value: BEARERS[id]!, placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  t.after(() => broker.closeTransport())
  const send = async (persona: string, method: HttpMethod, assignmentId: string) => {
    const write = method === 'POST'
    const req: BrokerHttpRequest = {
      ...{ origin, method, pathAndQuery: '/links', persona, runId: 'run-bearer-jar', assignmentId },
      headers: write ? { 'content-type': 'application/json', Origin: origin } : {},
      ...(write ? { body: '{"url":"https://example.test/a"}', csrfBind: true } : {}),
    }
    return (await broker.executeHttp(req, grant, AbortSignal.timeout(10_000))).status
  }
  const formRead = async (persona: string) =>
    broker.executeHttp(
      {
        origin,
        method: 'GET',
        pathAndQuery: '/notes',
        persona,
        runId: 'run-bearer-jar',
        assignmentId: 'probe',
      },
      grant,
      AbortSignal.timeout(10_000),
    )
  /** A `csrf: 'omit'` write (`csrfMode: 'omit'`, no `csrfBind`): the caller's body carries the token it read. */
  const formWrite = async (persona: string, token: string) =>
    broker.executeHttp(
      {
        ...{ origin, method: 'POST', pathAndQuery: '/notes', persona, runId: 'run-bearer-jar' },
        ...{ assignmentId: 'probe', csrfMode: 'omit' },
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ body: 'n', _token: token }).toString(),
      },
      grant,
      AbortSignal.timeout(10_000),
    )
  return { send, seen, formRead, formWrite }
}

describe('bearer-only persona baseline jar: a plain read seeds the session + anti-forgery pair', () => {
  it('GET /links Set-Cookie rides POST /links as Cookie + decoded X-XSRF-TOKEN beside the bearer: 200', async t => {
    const { send, seen } = await bearerBroker(t)
    assert.equal(await send('user_a_token', 'GET', 'threat_model'), 200)
    // A later assignment of the same run presents the persona's baseline jar.
    assert.equal(await send('user_a_token', 'POST', 'investigation'), 200)
    const write = seen.at(-1)!
    assert.equal(write.headers.authorization, `Bearer ${BEARERS.user_a_token}`)
    assert.ok(
      String(write.headers.cookie).includes('app_session=sid_1'),
      String(write.headers.cookie),
    )
    assert.equal(write.headers['x-xsrf-token'], 'abc==')
  })

  it('clean control: a write with no prior read has no session to present and stays 419', async t => {
    const { send, seen } = await bearerBroker(t)
    assert.equal(await send('user_a_token', 'POST', 'investigation'), 419)
    assert.equal(seen.at(-1)!.headers.cookie, undefined)
    assert.equal(seen.at(-1)!.headers['x-xsrf-token'], undefined)
  })

  it('per-persona isolation: another persona never presents the session or token user_a was issued', async t => {
    const { send, seen } = await bearerBroker(t)
    assert.equal(await send('user_a_token', 'GET', 'threat_model'), 200)
    assert.equal(await send('user_b_token', 'POST', 'threat_model'), 419)
    const leaked = seen.at(-1)!
    assert.equal(leaked.headers.authorization, `Bearer ${BEARERS.user_b_token}`)
    assert.equal(leaked.headers.cookie, undefined, 'no cross-persona cookie')
    assert.equal(leaked.headers['x-xsrf-token'], undefined, 'no cross-persona token')
  })
})

describe('bearer-only persona: a cookie-free read keeps its hidden form token raw', () => {
  it('GET /notes (hidden token, no Set-Cookie) -> caller copies the token onto a csrf:omit POST: 201', async t => {
    const { formRead, formWrite, seen } = await bearerBroker(t)
    const page = await formRead('user_a_token')
    assert.equal(page.status, 200)
    // No cookie session to bind it to: the token is response evidence, never redacted jar custody.
    assert.ok(page.body.includes(`value="${FORM_TOKEN}"`), page.body)
    const token = /value="([^"]+)"/.exec(page.body)?.[1] ?? ''
    const write = await formWrite('user_a_token', token)
    assert.equal(write.status, 201)
    assert.equal(seen.at(-1)!.headers.cookie, undefined)
  })

  it('clean control: a write echoing a wrong token stays 419', async t => {
    const { formRead, formWrite } = await bearerBroker(t)
    assert.equal((await formRead('user_a_token')).status, 200)
    assert.equal((await formWrite('user_a_token', 'not-the-token')).status, 419)
  })
})
