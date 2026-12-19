/**
 * Anonymous round-jar CSRF + Origin custody.
 *
 * Failure class: the egress shaper bound `csrfBind` and a same-origin `Origin` only on persona mutations, so every
 * anonymous POST on a CSRF-protected framework (public form, signup, password reset) answered `403` even after the
 * anonymous round's own `GET` harvested the token.
 *
 * Driven through the production egress shaper (`toBrokerRequest`) over a REAL `RequestBroker` against a loopback twin:
 *   - an anonymous round's `POST` binds the token its own `GET` harvested plus the same-origin `Origin` and succeeds,
 *     while carrying zero persona vault credentials (never the persona's own CSRF token or session cookie);
 *   - an explicit CSRF omission sends neither token nor `Origin` and is refused (`403`);
 *   - a caller-declared cross-origin `Origin` is never overwritten, so the cross-origin probe is refused (`403`);
 *   - an anonymous mutation with no round session opens no jar (no `csrfBind`).
 */
import assert from 'node:assert/strict'
import { createServer, type RequestListener } from 'node:http'
import type { AddressInfo } from 'node:net'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import {
  toBrokerRequest,
  type V9CsrfMode,
  type V9EgressCtx,
} from '../src/server/engine/live-egress.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ANON_TOKEN = 'anon123'
const PERSONA_TOKEN = 'persona999'
const PERSONA_SESSION = 'appsession=c1'

interface Seen {
  method: string
  cookie: string
  origin: string | undefined
  csrfHeader: string | undefined
}

const cookieValue = (raw: string, name: string): string | undefined =>
  raw
    .split(';')
    .map(p => p.trim())
    .find(p => p.startsWith(`${name}=`))
    ?.slice(name.length + 1)

/** Django-shaped public form: `GET` mints `csrftoken` + `<meta>`; `POST` needs the echoed token AND a same Origin. */
async function startTwin(t: { after: (fn: () => Promise<void>) => void }) {
  const seen: Seen[] = []
  let origin = ''
  const handler: RequestListener = (req, res) => {
    req.resume()
    req.on('end', () => {
      const cookie = String(req.headers.cookie ?? '')
      const header = (name: string): string | undefined => {
        const v = req.headers[name]
        return Array.isArray(v) ? v[0] : v
      }
      const csrfHeader = header('x-csrftoken') ?? header('x-csrf-token')
      seen.push({ method: req.method ?? '', cookie, origin: header('origin'), csrfHeader })
      if (req.method === 'GET') {
        const token = cookie.includes(PERSONA_SESSION) ? PERSONA_TOKEN : ANON_TOKEN
        res.writeHead(200, {
          'content-type': 'text/html',
          'set-cookie': `csrftoken=${token}; Path=/`,
        })
        res.end(
          `<html><head><meta name="csrf-token" content="${token}"></head><body>form</body></html>`,
        )
        return
      }
      const cookieToken = cookieValue(cookie, 'csrftoken')
      const ok =
        header('origin') === origin && cookieToken !== undefined && csrfHeader === cookieToken
      res.writeHead(ok ? 200 : 403, { 'content-type': 'application/json' })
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
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  return { origin, seen }
}

async function harness(t: { after: (fn: () => Promise<void>) => void }, runId: string) {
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
    secret: PERSONA_SESSION,
  } as unknown as ResolvedPersona
  const grant = makeLabGrant(twin.origin, { tier: 3, personas: new Map([['web', persona]]) })
  const e = {
    run: { id: runId, scopeRevision: 1 },
    assignmentId: `${runId}-a1`,
    grant,
    secrets: [],
  } as unknown as Pick<V9EgressCtx, 'run' | 'assignmentId' | 'grant' | 'secrets' | 'wireCatalog'>
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const signal = new AbortController().signal
  const shape = (req: {
    method: 'GET' | 'POST'
    session?: string
    principalId?: string
    headers?: Record<string, string>
    csrfMode?: V9CsrfMode
  }) =>
    toBrokerRequest(
      e,
      {
        origin: twin.origin,
        path: '/public-form',
        ...req,
        headers: {
          ...(req.method === 'POST' ? { 'content-type': 'application/json' } : {}),
          ...req.headers,
        },
        ...(req.method === 'POST' ? { body: JSON.stringify({ email: 'a@example.test' }) } : {}),
      },
      () => {},
    ).brokerReq
  const send = (req: Parameters<typeof shape>[0]) => broker.executeHttp(shape(req), grant, signal)
  // The persona's own baseline jar learns ITS token first: the anonymous round must never replay it.
  const personaSeed = await send({ method: 'GET', principalId: 'web', session: 'r1:web' })
  assert.equal(personaSeed.status, 200)
  return { twin, shape, send }
}

test('anonymous round POST binds its own harvested CSRF token + same-origin Origin, zero persona credentials', async t => {
  const { twin, shape, send } = await harness(t, 'run-anon-post-csrf')
  const session = 'r1:anon'
  const page = await send({ method: 'GET', session })
  assert.equal(page.status, 200)

  const brokerReq = shape({ method: 'POST', session })
  assert.equal(brokerReq.csrfBind, true, 'an anonymous round mutation binds CSRF')
  assert.equal(brokerReq.headers?.Origin, twin.origin, 'same-origin Origin bound')
  assert.equal(brokerReq.persona, undefined, 'no persona rides the anonymous hop')

  const post = await send({ method: 'POST', session })
  assert.equal(post.status, 200, 'the anonymous public form submit succeeds')
  const wire = twin.seen.at(-1)!
  assert.equal(wire.csrfHeader, ANON_TOKEN, "the round's own token rides, never the persona's")
  assert.equal(wire.origin, twin.origin)
  assert.equal(cookieValue(wire.cookie, 'csrftoken'), ANON_TOKEN)
  assert.ok(!wire.cookie.includes(PERSONA_SESSION), 'the persona session cookie never rides')

  const prov = post.wireCredentialProvenance
  assert.ok(prov, 'the exchange records wire credential provenance')
  assert.equal(prov.personaHandle, null)
  assert.deepEqual(prov.vaultCookieNames, [])
  assert.deepEqual(prov.vaultHeaderNames, [])
  assert.deepEqual(prov.callerAuthHeaderNames, [])
  assert.ok(
    !prov.sources.includes('persona_vault'),
    'no persona vault custody on the anonymous hop',
  )
})

test('explicit CSRF omission and a cross-origin probe stay refused (403)', async t => {
  const { twin, shape, send } = await harness(t, 'run-anon-post-csrf-omit')
  const session = 'r2:anon'
  assert.equal((await send({ method: 'GET', session })).status, 200)

  const omitReq = shape({ method: 'POST', session, csrfMode: 'omit' })
  assert.equal(omitReq.csrfBind, undefined)
  assert.equal(omitReq.headers?.Origin, undefined)
  const omitted = await send({ method: 'POST', session, csrfMode: 'omit' })
  assert.equal(omitted.status, 403)
  assert.equal(twin.seen.at(-1)!.csrfHeader, undefined, 'CSRF omission sends no token')
  assert.equal(twin.seen.at(-1)!.origin, undefined)

  const foreign = 'https://cross-origin.example'
  const crossReq = shape({ method: 'POST', session, headers: { Origin: foreign } })
  assert.equal(crossReq.headers?.Origin, foreign, 'a caller-declared Origin is never overwritten')
  const cross = await send({ method: 'POST', session, headers: { Origin: foreign } })
  assert.equal(cross.status, 403)
  assert.equal(twin.seen.at(-1)!.origin, foreign)
})

test('an anonymous mutation without a round session opens no CSRF jar', async t => {
  const { shape } = await harness(t, 'run-anon-post-csrf-sessionless')
  const req = shape({ method: 'POST' })
  assert.equal(req.csrfBind, undefined)
  assert.equal(req.headers?.Origin, undefined)
})
