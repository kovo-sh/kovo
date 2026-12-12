/**
 * Double-submit CSRF cookie mirroring on cookie-rotating frameworks.
 *
 * Live class: a Django-shaped app checks `X-CSRFToken` against the `csrftoken` cookie the request carries. The jar
 * stored a `csrftoken` captured from an earlier `Set-Cookie`; once the outgoing cookie moved on (a persona vault
 * re-login superseding the jar copy), the binder injected the STALE stored token beside the live cookie and every
 * mutation answered `403 CSRF Failed`.
 *
 * Drives a REAL `RequestBroker` (via the production egress shaper `toBrokerRequest`) against loopback twins and pins:
 *   - (a) a host-bound header mirrors the live outgoing CSRF cookie, so the rotated cookie's mutation succeeds;
 *   - (b) clean twin: an explicit caller-supplied tampered header, and an omitted header (`csrfMode: 'omit'`), ride
 *     verbatim and stay rejected — the mirror never repairs a deliberate `csrf_bypass` probe;
 *   - non-cookie carriers are never rewritten: a `<meta>` token beside a secret-holding `_csrf` cookie still binds the
 *     meta token, not the cookie secret.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type RequestListener } from 'node:http'
import type { AddressInfo } from 'node:net'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { mirrorOutgoingCsrfCookie } from '../src/server/boundary/transport/broker-jar-csrf.ts'
import { toBrokerRequest, type V9EgressCtx } from '../src/server/engine/live-egress.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type TwinScope = { after: (fn: () => void | Promise<void>) => void }

interface Seen {
  method: string
  path: string
  cookie: string
  header: (name: string) => string | undefined
}

const cookieValue = (raw: string, name: string): string | undefined =>
  raw
    .split(';')
    .map(p => p.trim())
    .find(p => p.startsWith(`${name}=`))
    ?.slice(name.length + 1)

async function listenTwin(
  t: TwinScope,
  route: (
    req: IncomingMessage,
    seen: Seen,
  ) => { status: number; headers?: Record<string, string | string[]>; body: string },
): Promise<{ origin: string; seen: Seen[] }> {
  const seen: Seen[] = []
  const handler: RequestListener = (req, res) => {
    req.resume()
    req.on('end', () => {
      const header = (name: string): string | undefined => {
        const v = req.headers[name]
        return Array.isArray(v) ? v[0] : v
      }
      const entry: Seen = {
        method: (req.method ?? 'GET').toUpperCase(),
        path: new URL(req.url ?? '/', 'http://twin.local').pathname,
        cookie: String(req.headers.cookie ?? ''),
        header,
      }
      seen.push(entry)
      const out = route(req, entry)
      res.writeHead(out.status, out.headers ?? { 'content-type': 'application/json' })
      res.end(out.body)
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

/** Django-shaped twin: `/prime` rotates `csrftoken`; an unsafe call must echo the CURRENT cookie as `X-CSRFToken`. */
function djangoTwin(t: TwinScope) {
  return listenTwin(t, (_req, s) => {
    if (s.method === 'GET')
      return {
        status: 200,
        headers: { 'content-type': 'application/json', 'set-cookie': 'csrftoken=jarrot1; Path=/' },
        body: '{}',
      }
    if (!cookieValue(s.cookie, 'sessionid')) return { status: 401, body: '{}' }
    const live = cookieValue(s.cookie, 'csrftoken')
    if (!live || s.header('x-csrftoken') !== live)
      return { status: 403, body: '{"detail":"CSRF Failed: CSRF token incorrect."}' }
    return { status: 201, body: '{"ok":true}' }
  })
}

function persona(origin: string, handle: string, secret: string): ResolvedPersona {
  return {
    id: `p_${handle}`,
    handle,
    roleLabel: handle,
    tenantRef: 'org-a',
    privilege: 'owner',
    originAllowlist: [origin],
    canaryMarkers: [],
    authKind: 'cookie',
    headerName: 'Cookie',
    secret,
  } as unknown as ResolvedPersona
}

function rig(origin: string, p: ResolvedPersona, runId: string) {
  const grant = makeLabGrant(origin, { tier: 3, personas: new Map([[p.handle, p]]) })
  const e = {
    run: { id: runId, scopeRevision: 1 },
    assignmentId: `${runId}-a1`,
    grant,
    secrets: [],
  } as unknown as Pick<V9EgressCtx, 'run' | 'assignmentId' | 'grant' | 'secrets'>
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const signal = new AbortController().signal
  /** Same-persona GET that opens the run-scoped jar (records the app's `Set-Cookie` / page CSRF tokens). */
  const prime = async (path: string) =>
    (
      await broker.executeHttp(
        {
          ...{ origin, method: 'GET', pathAndQuery: path, headers: {}, persona: p.handle },
          ...{ runId, assignmentId: `${runId}-a0`, scopeRevision: 1, csrfBind: true },
        },
        grant,
        signal,
      )
    ).status
  const send = async (
    method: 'GET' | 'POST',
    path: string,
    extra: { headers?: Record<string, string>; csrfMode?: 'omit' } = {},
  ) => {
    const { brokerReq } = toBrokerRequest(
      e,
      {
        origin,
        method,
        path,
        headers: { 'content-type': 'application/json', ...extra.headers },
        principalId: p.handle,
        ...(method === 'POST' ? { body: '{"title":"kovo"}' } : {}),
        ...(extra.csrfMode ? { csrfMode: extra.csrfMode } : {}),
      },
      () => {},
    )
    return (await broker.executeHttp(brokerReq, grant, signal)).status
  }
  return { prime, send }
}

test('(a) rotated CSRF cookie: the bound header mirrors the live outgoing cookie, never the stale jar token', async t => {
  const twin = await djangoTwin(t)
  const p = persona(twin.origin, 'web_user', 'sessionid=s1; csrftoken=vault1')
  const { prime, send } = rig(twin.origin, p, 'run-csrf-cookie-rotation')

  assert.equal(await prime('/prime/'), 200)
  assert.equal(await send('POST', '/api/parts/'), 201, 'jar-rotated cookie + its token')
  let post = twin.seen.at(-1)!
  assert.equal(cookieValue(post.cookie, 'csrftoken'), 'jarrot1')
  assert.equal(post.header('x-csrftoken'), 'jarrot1')

  // Persona vault re-login: the vault's fresh csrftoken now supersedes the jar copy on the wire.
  ;(p as { secret: string }).secret = 'sessionid=s2; csrftoken=vault2'
  assert.equal(
    await send('POST', '/api/parts/'),
    201,
    'stale jar token beside the rotated cookie = 403',
  )
  post = twin.seen.at(-1)!
  assert.equal(cookieValue(post.cookie, 'csrftoken'), 'vault2')
  assert.equal(post.header('x-csrftoken'), 'vault2')
})

test('(b) clean twin: caller-tampered and omitted CSRF headers ride verbatim and stay rejected (0 FP)', async t => {
  const twin = await djangoTwin(t)
  const p = persona(twin.origin, 'web_user', 'sessionid=s1; csrftoken=vault1')
  const { prime, send } = rig(twin.origin, p, 'run-csrf-cookie-rotation-twin')

  assert.equal(await prime('/prime/'), 200)
  ;(p as { secret: string }).secret = 'sessionid=s2; csrftoken=vault2'

  const tampered = await send('POST', '/api/parts/', { headers: { 'X-CSRFToken': 'tampered' } })
  assert.equal(tampered, 403)
  assert.equal(twin.seen.at(-1)!.header('x-csrftoken'), 'tampered')

  const stale = await send('POST', '/api/parts/', { headers: { 'X-CSRFToken': 'jarrot1' } })
  assert.equal(stale, 403, 'a deliberately mismatched caller token is never repaired by the mirror')
  assert.equal(twin.seen.at(-1)!.header('x-csrftoken'), 'jarrot1')

  assert.equal(await send('POST', '/api/parts/', { csrfMode: 'omit' }), 403)
  assert.equal(twin.seen.at(-1)!.header('x-csrftoken'), undefined)
})

test('non-cookie carrier: a <meta> token beside a secret-holding `_csrf` cookie is bound unmirrored', async t => {
  const twin = await listenTwin(t, (_req, s) => {
    if (s.method === 'GET')
      return {
        status: 200,
        headers: { 'content-type': 'text/html', 'set-cookie': '_csrf=cookie-secret; Path=/' },
        body: '<html><head><meta name="csrf-token" content="meta-token"></head></html>',
      }
    return s.header('x-csrf-token') === 'meta-token'
      ? { status: 201, body: '{}' }
      : { status: 403, body: '{"error":"invalid csrf token"}' }
  })
  const p = persona(twin.origin, 'web_user', 'appsession=c1')
  const { prime, send } = rig(twin.origin, p, 'run-csrf-meta-secret-cookie')

  assert.equal(await prime('/form'), 200)
  assert.equal(await send('POST', '/items'), 201)
  const post = twin.seen.at(-1)!
  assert.equal(cookieValue(post.cookie, '_csrf'), 'cookie-secret')
  assert.equal(post.header('x-csrf-token'), 'meta-token')
})

test('mirrorOutgoingCsrfCookie: only cookie-carried tokens follow the outgoing cookie of the same name', () => {
  const decode = (raw: string): string => decodeURIComponent(raw)
  const out = new Map([
    ['csrftoken', 'live%2Bv'],
    ['_csrf', 'secret'],
  ])
  const cookieTok = {
    value: 'old',
    sourceKind: 'cookie' as const,
    detectedName: 'csrftoken',
    updatedAt: 1,
  }
  assert.equal(mirrorOutgoingCsrfCookie(cookieTok, out, decode).value, 'live+v')
  const vaultTok = { ...cookieTok, sourceKind: 'vault_cookie' as const }
  assert.equal(mirrorOutgoingCsrfCookie(vaultTok, out, decode).value, 'live+v')
  const metaTok = { value: 'm', sourceKind: 'meta' as const, detectedName: '_csrf', updatedAt: 1 }
  assert.equal(mirrorOutgoingCsrfCookie(metaTok, out, decode), metaTok)
  const absent = { ...cookieTok, detectedName: 'XSRF-TOKEN' }
  assert.equal(
    mirrorOutgoingCsrfCookie(absent, out, decode),
    absent,
    'no outgoing cookie: stored token kept',
  )
  const same = { ...cookieTok, value: 'live+v' }
  assert.equal(mirrorOutgoingCsrfCookie(same, out, decode), same)
})
