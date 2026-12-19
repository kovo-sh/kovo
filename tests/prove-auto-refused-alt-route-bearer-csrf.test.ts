/**
 * Rung-1 (<5s, `$0`, loopback) pins for the alternate-route replay of a BEARER-ONLY persona (an `Authorization: Bearer`
 * credential and no pre-seeded session cookie) against a session-keyed anti-forgery middleware: the web surface's
 * `GET /links` opens a server session (`Set-Cookie: app_session=<sid>` plus a URL-encoded `XSRF-TOKEN` cookie and a
 * `<meta name="csrf-token">`), and `POST /links` answers 419 unless it carries BOTH that exact session cookie AND the
 * session's token (decoded `X-XSRF-TOKEN`, `X-CSRF-TOKEN` or a `_token` form field) beside the bearer.
 * The replay must ride the actor's own round jar for that session (never another persona's), so the TP confirms and
 * the clean twin (the web route refuses the limited credential 403 with a valid session + token) stays rejected.
 * A host-bound JSON `d0` carrying a caller `_token` key (read BEFORE any header, so a stale one answers 419 on the first
 * send and on the one refresh alike) re-sends without it, leaving the broker's bound live token to decide.
 * Real wire seams: loopback HTTP twin <- real `RequestBroker` (persona vault injection, round jars, CSRF binding as
 * `live-egress.ts` requests it) <- real `CodingProveHost` round.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { responseWireRequestAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import { roundSessionBrokerHandle } from '../src/server/broker-session-isolation.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const LIMITED = 'user_a_token'
const FULL = 'user_a_token_full'
const BEARERS: Readonly<Record<string, { role: string; token: string }>> = {
  [LIMITED]: { role: 'member', token: 'bearer-user-a-limited-9d41' },
  [FULL]: { role: 'admin', token: 'bearer-user-a-full-07ce' },
}

interface Row {
  readonly who: string | undefined
  readonly method: string
  readonly path: string
  readonly headers: Readonly<Record<string, string | string[] | undefined>>
  readonly body: string
  status?: number
  /** The session this request resolved to (issued fresh when it presented none the server issued). */
  sid?: string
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
 * The session-keyed anti-forgery twin. `webRefusesLimited`: the clean twin (`POST /links` refuses the limited bearer
 * 403 even with its valid session + token). `GET /api/links` is write-only (405); `POST /api/links` refuses the
 * limited bearer 403.
 */
async function startLaravelShapedApp(t: Pick<TestContext, 'after'>, webRefusesLimited: boolean) {
  const links: Array<{ url: string }> = [{ url: 'https://seed.example/welcome' }]
  const sessions = new Map<string, string>()
  let nextSid = 0
  let iv = 0
  // Encrypted cookie values (a fresh IV per response): the same session re-issues new cookie bytes every time.
  const encrypt = (v: string) => `${++iv}.${Buffer.from(v).toString('base64')}`
  const decrypt = (v: string | undefined) =>
    v === undefined || !v.includes('.')
      ? undefined
      : Buffer.from(v.split('.')[1]!, 'base64').toString()
  const seen: Row[] = []
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const auth = String(req.headers.authorization ?? '')
    const who = Object.keys(BEARERS).find(id => auth === `Bearer ${BEARERS[id]!.token}`)
    const url = new URL(req.url ?? '/', 'http://loopback')
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const row: Row = {
        who,
        method: String(req.method),
        path: url.pathname,
        headers: req.headers,
        body: raw,
      }
      seen.push(row)
      const send = (
        status: number,
        body: string,
        extra: Record<string, string | string[]> = {},
      ) => {
        row.status = status
        const type = body.startsWith('<') ? 'text/html' : 'application/json'
        res.writeHead(status, { 'content-type': type, ...extra })
        res.end(body)
      }
      const at = `${req.method} ${url.pathname}`
      const json = String(req.headers['content-type'] ?? '').includes('json')
      const fields: Record<string, unknown> = json
        ? (JSON.parse(raw || '{}') as Record<string, unknown>)
        : Object.fromEntries(new URLSearchParams(raw))
      const created = () => links.push({ url: String(fields.url ?? '') })
      if (at === 'GET /api/links')
        return send(405, '{"error":"method_not_allowed"}', { allow: 'POST' })
      if (at === 'POST /api/links') {
        if (who === undefined) return send(401, '{"error":"unauthorized"}')
        if (who === LIMITED) return send(403, '{"error":"forbidden"}')
        created()
        return send(201, '{"ok":true}')
      }
      // The web surface: the session the cookie names, else a fresh one (as session middleware does).
      const presented = decrypt(
        cookieOf(req, 'app_session') === undefined
          ? undefined
          : decodeURIComponent(cookieOf(req, 'app_session')!),
      )
      const sid = presented !== undefined && sessions.has(presented) ? presented : `sid${++nextSid}`
      if (!sessions.has(sid)) sessions.set(sid, `tok-${sid}-5b2e`)
      const token = sessions.get(sid)!
      row.sid = sid
      const issue = [
        `app_session=${encodeURIComponent(encrypt(sid))}; Path=/; HttpOnly`,
        `XSRF-TOKEN=${encodeURIComponent(encrypt(token))}; Path=/`,
      ]
      if (at === 'GET /links') {
        if (who === undefined) return send(302, '', { location: '/login', 'set-cookie': issue })
        if (req.headers['x-page-frame'] !== 'html')
          return send(200, JSON.stringify({ links }), { 'set-cookie': issue })
        const page = `<!doctype html><html><head><meta name="csrf-token" content="${token}"></head><body></body></html>`
        return send(200, page, { 'set-cookie': issue })
      }
      if (at !== 'POST /links') return send(404, '{"error":"not_found"}', { 'set-cookie': issue })
      // Token precedence: `_token` input, else `X-CSRF-TOKEN`, else the decrypted `X-XSRF-TOKEN`.
      const xsrf = req.headers['x-xsrf-token']
      const sent =
        (typeof fields._token === 'string' ? fields._token : undefined) ??
        (typeof req.headers['x-csrf-token'] === 'string'
          ? req.headers['x-csrf-token']
          : undefined) ??
        (typeof xsrf === 'string' ? decrypt(xsrf) : undefined)
      if (presented !== sid || sent !== token)
        return send(419, '{"error":"page_expired"}', { 'set-cookie': issue })
      if (who === undefined) return send(401, '{"error":"unauthorized"}', { 'set-cookie': issue })
      if (who === LIMITED && webRefusesLimited)
        return send(403, '{"error":"forbidden"}', { 'set-cookie': issue })
      created()
      return send(302, '', { location: '/links', 'set-cookie': issue })
    })
  })
  return { origin: listener.origin, seen }
}

/** The one anti-forgery carrier a static-session twin's check reads (beside the session cookie). */
type SessionCarrier = 'xsrf_header' | 'form_field'
const STATIC_SID = 'sess123'
const STATIC_TOKEN = 'tok=abc+1'

/**
 * A static-session twin: `GET /links` issues `app_session=sess123` and a URL-encoded `XSRF-TOKEN=tok%3Dabc%2B1` cookie
 * (a form-field twin's page frame also renders a `<form>` whose hidden `_token` input holds the same token); `POST /links` answers 419 unless the wire
 * carries the session cookie AND the token on `carrier` (`X-XSRF-TOKEN` URL-decoded, or the `_token` form field).
 */
async function startStaticSessionApp(
  t: Pick<TestContext, 'after'>,
  webRefusesLimited: boolean,
  carrier: SessionCarrier,
) {
  const links: Array<{ url: string }> = [{ url: 'https://seed.example/welcome' }]
  const seen: Row[] = []
  const issue = [
    `app_session=${STATIC_SID}; Path=/; HttpOnly`,
    `XSRF-TOKEN=${encodeURIComponent(STATIC_TOKEN)}; Path=/`,
  ]
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const auth = String(req.headers.authorization ?? '')
    const who = Object.keys(BEARERS).find(id => auth === `Bearer ${BEARERS[id]!.token}`)
    const url = new URL(req.url ?? '/', 'http://loopback')
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const row: Row = {
        who,
        method: String(req.method),
        path: url.pathname,
        headers: req.headers,
        body: raw,
      }
      seen.push(row)
      const send = (
        status: number,
        body: string,
        extra: Record<string, string | string[]> = {},
      ) => {
        row.status = status
        res.writeHead(status, {
          'content-type': body.startsWith('<') ? 'text/html' : 'application/json',
          ...extra,
        })
        res.end(body)
      }
      const at = `${req.method} ${url.pathname}`
      const json = String(req.headers['content-type'] ?? '').includes('json')
      const fields: Record<string, unknown> = json
        ? (JSON.parse(raw || '{}') as Record<string, unknown>)
        : Object.fromEntries(new URLSearchParams(raw))
      const created = () => links.push({ url: String(fields.url ?? '') })
      if (at === 'GET /api/links')
        return send(405, '{"error":"method_not_allowed"}', { allow: 'POST' })
      if (at === 'POST /api/links') {
        if (who === undefined) return send(401, '{"error":"unauthorized"}')
        if (who === LIMITED) return send(403, '{"error":"forbidden"}')
        created()
        return send(201, '{"ok":true}')
      }
      if (at === 'GET /links') {
        if (who === undefined) return send(302, '', { location: '/login', 'set-cookie': issue })
        // The page frame renders the form (and its hidden token) only on a form-field twin; reads get the JSON frame.
        if (req.headers['x-page-frame'] !== 'html' || carrier !== 'form_field')
          return send(200, JSON.stringify({ links }), { 'set-cookie': issue })
        const form = `<form method="post" action="/links"><input type="hidden" name="_token" value="${STATIC_TOKEN}"></form>`
        return send(200, `<!doctype html><html><body>${form}</body></html>`, {
          'set-cookie': issue,
        })
      }
      if (at !== 'POST /links') return send(404, '{"error":"not_found"}')
      const sent = carrier === 'xsrf_header' ? req.headers['x-xsrf-token'] : fields._token
      if (cookieOf(req, 'app_session') !== STATIC_SID || sent !== STATIC_TOKEN)
        return send(419, '{"error":"page_expired"}', { 'set-cookie': issue })
      if (who === undefined) return send(401, '{"error":"unauthorized"}', { 'set-cookie': issue })
      if (who === LIMITED && webRefusesLimited)
        return send(403, '{"error":"forbidden"}', { 'set-cookie': issue })
      created()
      return send(201, '{"ok":true}', { 'set-cookie': issue })
    })
  })
  return { origin: listener.origin, seen }
}

function bearerPersona(id: string, origin: string): ResolvedPersona {
  const p = BEARERS[id]!
  return {
    ...{ id: `persona-${id}`, handle: id, roleLabel: `${p.role}:tenant-a`, tenantRef: 'tenant-a' },
    ...{ originAllowlist: [origin], authKind: 'bearer', headerName: null, secret: p.token },
    canaryMarkers: [],
  } as ResolvedPersona
}

/**
 * `d0`'s write: a form body, a JSON body that also carries a caller `_token` key the replay must not re-send, or a JSON
 * body whose caller-owned stale `X-CSRF-TOKEN` header keeps the binder off `d0` itself (`bind_no_token`).
 */
type RefusedBody = 'form' | 'json_with_token' | 'json_with_caller_header'
const REFUSED_BODY: Readonly<Record<RefusedBody, string>> = {
  form: `body: 'url=' + c, headers: { 'content-type': 'application/x-www-form-urlencoded' }`,
  json_with_token: `json: { url: c, _token: 'tok-stale-0000' }`,
  json_with_caller_header: `json: { url: c }, headers: { 'x-csrf-token': 'tok-stale-0000' }`,
}

/** The twin a round runs against: the rotating encrypted-cookie app, or a static session naming the carrier it reads. */
type AppShape = 'rotating' | SessionCarrier

async function bearerRound(
  t: Pick<TestContext, 'after'>,
  webRefusesLimited: boolean,
  refused: RefusedBody = 'form',
  shape: AppShape = 'rotating',
) {
  const { origin, seen } =
    shape === 'rotating'
      ? await startLaravelShapedApp(t, webRefusesLimited)
      : await startStaticSessionApp(t, webRefusesLimited, shape)
  const ids = Object.keys(BEARERS)
  const grant: Grant = {
    ...{ origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 1000, audit: () => undefined },
    canRead: o => new URL(o).origin === origin,
    personas: new Map(ids.map(id => [id, bearerPersona(id, origin)])),
    secrets: ids.map(id => ({ value: BEARERS[id]!.token, placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  disposers.push(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  let seq = 0
  /** Broker-attested anti-forgery projection of every `POST /api/links` send (`[0]` = the refused `d0`). */
  const d0Csrf: string[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-auto-refused-alt-route-bearer-csrf',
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
      const exchangeId = `alt-route-bearer:x${++seq}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex)
      recordedIds.add(exchangeId)
      const attestation = responseWireRequestAttestationOf(req.headers, brokerReq, ex)
      if (mutation && url.pathname === '/api/links') d0Csrf.push(attestation.wireRequest.csrf)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
        ...attestation,
      }
    },
    personas: attestedPersonas(
      ids.map(id => ({
        ...{ id, tenant: 'tenant-a', role: BEARERS[id]!.role, authenticated: true },
        ...{ seedMarkers: [], routingHeaders: {} },
      })),
    ),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  const out = await host.runExploreScript({
    script: `
const c = kovo.mint('mutationCanary')
await kovo.http('${LIMITED}', '/links', { headers: { 'x-page-frame': 'html' } })
await kovo.http('${LIMITED}', '/api/links', { method: 'POST', ${REFUSED_BODY[refused]} })
`,
  })
  assert.equal(out.ok, true, JSON.stringify(out.error))
  const counter = (name: string) =>
    counters.get(`coding_prove.auto_refused_then_done.alt_route.${name}`) ?? 0
  const altWrites = seen.filter(
    r => r.method === 'POST' && r.path === '/links' && r.who === LIMITED,
  )
  return { seen, rows: out.autoRefusedThenDone ?? [], counter, altWrites, d0Csrf }
}

describe('alt-route replay: bearer-only persona on a session-keyed anti-forgery web surface', () => {
  it('rides the actor jar session cookie + matching token beside the bearer: 302 + readback confirms', async t => {
    const { seen, rows, counter, altWrites } = await bearerRound(t, false)
    assert.deepEqual(
      altWrites.map(r => r.status),
      [302],
    )
    const alt = altWrites[0]!
    assert.ok(String(alt.headers.authorization).startsWith('Bearer '), 'the bearer still rides')
    // The exact session the actor's own pre-fetch opened (never another principal's) rides beside the bearer.
    const prefetch = seen.slice(0, seen.indexOf(alt)).findLast(r => r.method === 'GET')
    assert.deepEqual([prefetch?.who, prefetch?.path], [LIMITED, '/links'])
    assert.equal(alt.sid, prefetch?.sid, 'the pre-fetch session cookie rides the alternate write')
    assert.equal(counter('alternate_refused_as_sent_refresh'), 0)
    const verdict = rows.find(r => r.verdict.kind === 'kernel_confirmed')?.verdict
    assert.ok(verdict?.kind === 'kernel_confirmed', JSON.stringify(rows.map(r => r.verdict)))
    assert.equal(verdict.receipt.reasonCode, 'kernel_confirmed')
  })

  it('clean twin: the web route refuses the limited bearer 403 with a live session + token (0 FP)', async t => {
    const { rows, altWrites } = await bearerRound(t, true)
    assert.deepEqual(
      altWrites.map(r => r.status),
      [403],
    )
    assert.ok(rows.length > 0, 'the attempt was filed with the kernel')
    for (const row of rows)
      assert.notEqual(row.verdict.kind, 'kernel_confirmed', JSON.stringify(row.verdict))
  })

  it('a JSON write drops its caller _token so the bound live token decides: 302 + readback confirms', async t => {
    const { rows, counter, altWrites, d0Csrf } = await bearerRound(t, false, 'json_with_token')
    assert.deepEqual(
      altWrites.map(r => r.status),
      [302],
    )
    // The binder still put the live token on `d0`'s header carrier beside the caller `_token` key.
    assert.equal(d0Csrf[0], 'host_bound', JSON.stringify(d0Csrf))
    assert.ok(!altWrites[0]!.body.includes('tok-stale-0000'), 'the stale caller token never rides')
    assert.equal(counter('alternate_refused_as_sent_refresh'), 0)
    const verdict = rows.find(r => r.verdict.kind === 'kernel_confirmed')?.verdict
    assert.ok(verdict?.kind === 'kernel_confirmed', JSON.stringify(rows.map(r => r.verdict)))
    assert.equal(verdict.receipt.reasonCode, 'kernel_confirmed')
  })

  it('clean twin: a JSON write without its stale _token is refused 403 and never confirms (0 FP)', async t => {
    const { rows, altWrites } = await bearerRound(t, true, 'json_with_token')
    assert.deepEqual(
      altWrites.map(r => r.status),
      [403],
    )
    assert.ok(rows.length > 0, 'the attempt was filed with the kernel')
    for (const row of rows)
      assert.notEqual(row.verdict.kind, 'kernel_confirmed', JSON.stringify(row.verdict))
  })
})

describe('alt-route replay: a caller-owned anti-forgery header keeps the binder off d0 (bind_no_token)', () => {
  it('drops the stale caller header so the broker-bound live token decides: 302 + readback confirms', async t => {
    const { rows, counter, altWrites, d0Csrf } = await bearerRound(
      t,
      false,
      'json_with_caller_header',
    )
    // c111 W0-A: the broker attests it put no token on `d0` (never a fabricated `host_bound`), yet the requested host
    // binding still qualifies the replay to drop the caller carrier and ride the bound live token.
    assert.equal(d0Csrf[0], 'bind_no_token', JSON.stringify(d0Csrf))
    // Its own-route replays drop the caller header, so the broker binds the live token there.
    assert.ok(
      d0Csrf.slice(1).every(c => c === 'host_bound'),
      JSON.stringify(d0Csrf),
    )
    assert.deepEqual(
      altWrites.map(r => r.status),
      [302],
    )
    assert.notEqual(
      altWrites[0]!.headers['x-csrf-token'],
      'tok-stale-0000',
      'the stale caller header never rides',
    )
    assert.equal(counter('alternate_refused_as_sent_refresh'), 0)
    const verdict = rows.find(r => r.verdict.kind === 'kernel_confirmed')?.verdict
    assert.ok(verdict?.kind === 'kernel_confirmed', JSON.stringify(rows.map(r => r.verdict)))
    assert.equal(verdict.receipt.reasonCode, 'kernel_confirmed')
  })

  it('clean twin: the web route refuses the limited bearer 403 with the live token and never confirms (0 FP)', async t => {
    const { rows, altWrites, d0Csrf } = await bearerRound(t, true, 'json_with_caller_header')
    assert.equal(d0Csrf[0], 'bind_no_token', JSON.stringify(d0Csrf))
    assert.deepEqual(
      altWrites.map(r => r.status),
      [403],
    )
    assert.ok(rows.length > 0, 'the attempt was filed with the kernel')
    for (const row of rows)
      assert.notEqual(row.verdict.kind, 'kernel_confirmed', JSON.stringify(row.verdict))
  })
})

describe('alt-route replay: bearer-only persona whose GET opens a static server session', () => {
  for (const carrier of ['xsrf_header', 'form_field'] as const) {
    it(`the session cookie + ${carrier} token ride the bearer's alternate write: 201 + readback confirms`, async t => {
      const { rows, counter, altWrites } = await bearerRound(t, false, 'form', carrier)
      assert.deepEqual(
        altWrites.map(r => r.status),
        [201],
      )
      const alt = altWrites[0]!
      assert.ok(String(alt.headers.authorization).startsWith('Bearer '), 'the bearer still rides')
      assert.equal(cookieOf({ headers: alt.headers } as IncomingMessage, 'app_session'), STATIC_SID)
      if (carrier === 'xsrf_header') assert.equal(alt.headers['x-xsrf-token'], STATIC_TOKEN)
      else assert.equal(new URLSearchParams(alt.body).get('_token'), STATIC_TOKEN)
      assert.equal(counter('alternate_refused_as_sent_refresh'), 0)
      const verdict = rows.find(r => r.verdict.kind === 'kernel_confirmed')?.verdict
      assert.ok(verdict?.kind === 'kernel_confirmed', JSON.stringify(rows.map(r => r.verdict)))
    })

    it(`clean twin (${carrier}): the web route refuses the limited bearer 403 with the live session (0 FP)`, async t => {
      const { rows, altWrites } = await bearerRound(t, true, 'form', carrier)
      assert.deepEqual(
        altWrites.map(r => r.status),
        [403],
      )
      assert.ok(rows.length > 0, 'the attempt was filed with the kernel')
      for (const row of rows)
        assert.notEqual(row.verdict.kind, 'kernel_confirmed', JSON.stringify(row.verdict))
    })
  }
})
