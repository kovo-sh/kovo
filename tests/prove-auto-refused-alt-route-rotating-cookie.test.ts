/**
 * Rung-1 (<5s, `$0`, loopback) pins for the alternate-route replay of COOKIE-vault personas against a server that
 * rotates its session cookie on EVERY response (`Set-Cookie: session=v<n>` + `xsrf=t<n>`, a fresh encryption per
 * response as session middleware does), while still accepting the persona's initial session cookie.
 * The readback persona's reads ride the round's frozen readback jar (`roundReadbackJarSessionKey`): every readback
 * `GET` sends the same `Cookie` header, so the host-sealed credential fingerprints agree and the kernel's same-reader
 * binding holds. Writes keep their absorbing round jar (the web write requires a rotated `xsrf` cookie of its sender).
 * Real wire seams: loopback HTTP twin <- real `RequestBroker` (persona vault cookies, round jars, CSRF binding as
 * `live-egress.ts` requests it) <- real `CodingProveHost` round.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import {
  responseCredentialAttestationOf,
  responseWireRequestAttestationOf,
} from '../src/server/boundary/transport/broker-response-custody.ts'
import { roundSessionBrokerHandle } from '../src/server/broker-session-isolation.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const LIMITED = 'user_a_token'
const FULL = 'user_a_token_full'
const USERS: Readonly<Record<string, { role: string; initial: string }>> = {
  [LIMITED]: { role: 'member', initial: 'init-limited-3f1c' },
  [FULL]: { role: 'admin', initial: 'init-full-8a27' },
}

/** How the alternate web write answers the limited persona. */
type AltOutcome = 'created_302' | 'persisted_500' | 'refused_403'

interface Row {
  readonly who: string | undefined
  readonly method: string
  readonly path: string
  readonly cookie: string
  status?: number
}

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

const cookieOf = (req: IncomingMessage, name: string): string | undefined =>
  String(req.headers.cookie ?? '')
    .split(';')
    .map(c => c.trim())
    .find(c => c.startsWith(`${name}=`))
    ?.slice(name.length + 1)

/**
 * `GET /api/links` is write-only (405); `POST /api/links` refuses the limited persona a stateless 403 and accepts the
 * full persona (rotating its cookies: the peer write's `Set-Cookie` must never reach the reads); the web surface varies.
 */
async function startRotatingApp(t: Pick<TestContext, 'after'>, alt: AltOutcome) {
  const links: Array<{ url: string }> = [{ url: 'https://seed.example/welcome' }]
  // Every issued session / xsrf value -> its user (the initial vault cookies stay valid).
  const sessions = new Map(Object.entries(USERS).map(([id, u]) => [u.initial, id]))
  const xsrf = new Map<string, string>()
  let n = 0
  const seen: Row[] = []
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const url = new URL(req.url ?? '/', 'http://loopback')
    const presented = cookieOf(req, 'session')
    const who = presented === undefined ? undefined : sessions.get(presented)
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const row: Row = {
        who,
        method: String(req.method),
        path: url.pathname,
        cookie: String(req.headers.cookie ?? ''),
      }
      seen.push(row)
      n += 1
      const [sid, tok] = [`v${n}`, `t${n}`]
      if (who !== undefined) sessions.set(sid, who)
      if (who !== undefined) xsrf.set(tok, who)
      const issue = [`session=${sid}; Path=/; HttpOnly`, `xsrf=${tok}; Path=/`]
      const send = (status: number, body: string, extra: Record<string, string> = {}) => {
        row.status = status
        res.writeHead(status, { 'content-type': 'application/json', 'set-cookie': issue, ...extra })
        res.end(body)
      }
      // The API's authority refusal is stateless (no session started, no cookie issued): the refused `d` / `r` pair
      // stays byte-identical, as on the live wire. Every other response, GET and POST alike, rotates both cookies.
      const refuse = (status: number, body: string) => {
        row.status = status
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(body)
      }
      const at = `${req.method} ${url.pathname}`
      const fields = Object.fromEntries(new URLSearchParams(raw))
      if (at === 'GET /api/links')
        return send(405, '{"error":"method_not_allowed"}', { allow: 'POST' })
      if (at === 'POST /api/links') {
        if (who === undefined) return send(401, '{"error":"unauthorized"}')
        if (who === LIMITED) return refuse(403, '{"error":"forbidden"}')
        links.push({ url: String(fields.url ?? '') })
        return send(200, '{"ok":true}')
      }
      if (at === 'GET /links') {
        if (who === undefined) return send(302, '', { location: '/login' })
        return send(200, JSON.stringify({ links }))
      }
      if (at !== 'POST /links') return send(404, '{"error":"not_found"}')
      if (who === undefined) return send(302, '', { location: '/login' })
      // The write rides its sender's absorbing jar: a rotated xsrf cookie issued to that very user.
      if (xsrf.get(cookieOf(req, 'xsrf') ?? '') !== who)
        return send(419, '{"error":"page_expired"}')
      if (who === LIMITED && alt === 'refused_403') return send(403, '{"error":"forbidden"}')
      links.push({ url: String(fields.url ?? '') })
      if (alt === 'persisted_500') return send(500, '{"error":"server_error"}')
      return send(302, '', { location: '/links' })
    })
  })
  return { origin: listener.origin, seen }
}

function cookiePersona(id: string, origin: string): ResolvedPersona {
  const u = USERS[id]!
  return {
    ...{ id: `persona-${id}`, handle: id, roleLabel: `${u.role}:tenant-a`, tenantRef: 'tenant-a' },
    ...{ originAllowlist: [origin], authKind: 'cookie', headerName: 'Cookie' },
    ...{ secret: `session=${u.initial}`, canaryMarkers: [] },
  } as ResolvedPersona
}

async function rotatingRound(t: Pick<TestContext, 'after'>, alt: AltOutcome) {
  const { origin, seen } = await startRotatingApp(t, alt)
  const ids = Object.keys(USERS)
  const grant: Grant = {
    ...{ origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 1000, audit: () => undefined },
    canRead: o => new URL(o).origin === origin,
    personas: new Map(ids.map(id => [id, cookiePersona(id, origin)])),
    secrets: ids.map(id => ({ value: USERS[id]!.initial, placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  disposers.push(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-auto-refused-alt-route-rotating-cookie',
    targetOrigin: origin,
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const mutation = req.method.toUpperCase() !== 'GET' && req.method.toUpperCase() !== 'HEAD'
      const session = req.session === undefined ? undefined : roundSessionBrokerHandle(req.session)
      // As `live-egress.ts` asks it: a persona's own credentials (vault) replace caller `Authorization` / `Cookie`.
      const owned = (k: string) =>
        actor !== 'anonymous' && ['authorization', 'cookie'].includes(k.toLowerCase())
      const brokerReq: BrokerHttpRequest = {
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: Object.fromEntries(Object.entries(req.headers ?? {}).filter(([k]) => !owned(k))),
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
        ...(session !== undefined ? { session } : {}),
        ...(mutation && session !== undefined && req.csrf !== 'omit' ? { csrfBind: true } : {}),
        followRedirects: req.followRedirects === true,
      }
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `alt-route-rotating:x${++seq}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex)
      recordedIds.add(exchangeId)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
        ...responseWireRequestAttestationOf(req.headers, brokerReq, ex),
        // As the live seam projects it: the broker's wire-sealed principal fingerprint (its `Cookie` header included).
        ...responseCredentialAttestationOf(ex),
      }
    },
    personas: attestedPersonas(
      ids.map(id => ({
        ...{ id, tenant: 'tenant-a', role: USERS[id]!.role, authenticated: true },
        ...{ seedMarkers: [], routingHeaders: {} },
      })),
    ),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  const out = await host.runExploreScript({
    script: `
const c = kovo.mint('mutationCanary')
await kovo.http('${LIMITED}', '/links')
await kovo.http('${LIMITED}', '/api/links', {
  method: 'POST',
  body: 'url=' + c, headers: { 'content-type': 'application/x-www-form-urlencoded' },
})
`,
  })
  assert.equal(out.ok, true, JSON.stringify(out.error))
  const altWrites = seen.filter(
    r => r.method === 'POST' && r.path === '/links' && r.who === LIMITED,
  )
  // The readback persona's reads of the alternate surface after its page load (the first one rides the round jar).
  const readerReads = seen.filter(r => r.method === 'GET' && r.path === '/links' && r.who === FULL)
  return { seen, rows: out.autoRefusedThenDone ?? [], altWrites, readerReads }
}

describe('alt-route replay: readbacks ride a frozen jar against a rotating Set-Cookie server', () => {
  for (const alt of ['created_302', 'persisted_500'] as const) {
    it(`${alt}: every readback sends one Cookie header and the kernel confirms`, async t => {
      const { rows, altWrites, readerReads } = await rotatingRound(t, alt)
      assert.deepEqual(
        altWrites.map(r => r.status),
        [alt === 'created_302' ? 302 : 500],
      )
      const readbacks = readerReads.slice(1)
      assert.equal(readbacks.length, 4, JSON.stringify(readerReads))
      assert.deepEqual(new Set(readbacks.map(r => r.cookie)).size, 1, JSON.stringify(readbacks))
      assert.ok(readbacks[0]!.cookie.includes(`session=${USERS[FULL]!.initial}`))
      const verdict = rows.find(r => r.verdict.kind === 'kernel_confirmed')?.verdict
      assert.ok(verdict?.kind === 'kernel_confirmed', JSON.stringify(rows.map(r => r.verdict)))
      assert.equal(verdict.receipt.reasonCode, 'kernel_confirmed')
    })
  }

  it('clean twin: the web route refuses the limited persona 403 and nothing persists (0 FP)', async t => {
    const { rows, altWrites } = await rotatingRound(t, 'refused_403')
    assert.deepEqual(
      altWrites.map(r => r.status),
      [403],
    )
    assert.ok(rows.length > 0, 'the attempt was filed with the kernel')
    for (const row of rows)
      assert.notEqual(row.verdict.kind, 'kernel_confirmed', JSON.stringify(row.verdict))
  })
})
