/**
 * Django/DRF passive-session CSRF on header-credential personas.
 *
 * Live class (DRF + `SessionMiddleware`): a token-header persona (`Authorization: Token <key>`) receives
 * `Set-Cookie: sessionid=...; csrftoken=...` on earlier requests. The run-scoped persona jar replays both cookies on
 * later mutations, the framework then CSRF-checks the request, and every replayed create answers `403 CSRF Failed`.
 *
 * These tests drive the production egress shaper (`toBrokerRequest`) over a REAL `RequestBroker` against a loopback
 * Django-shaped twin and prove:
 *   - a header persona's authenticated mutations bind the jar CSRF token and succeed (`201`) once the passive session
 *     cookies ride the request; the pre-fix shape (no `csrfBind`) is the failure class (`403`);
 *   - the header persona's request body is never rewritten by CSRF binding;
 *   - a jar `csrftoken` cookie maps to Django's `X-CSRFToken` header, `XSRF-TOKEN` still maps to `X-XSRF-TOKEN`;
 *   - a non-2xx `ownerExchangeId` setup create never binds the victim seed mint (`findVictimSeedExchange`);
 *   - generic HTML form-token custody across a login: a hidden per-render single-use form token and a session id
 *     rotated at login both ride the run jar, so each submit binds the NEWEST token under the ROTATED session;
 *   - per-round jars (`explore:<n>`, `r1:<n>`, `r2:<n>`) start as a read-only clone of THAT persona's run-scoped
 *     baseline jar: base cookies / tokens seed every round, a round's rotations never reach a sibling round (nor a base
 *     that already holds a token), and another persona's round never sees them;
 *   - a round that learns a CSRF token the persona base jar lacks gap-fills the base with its session+CSRF PAIR, so a
 *     later round clone writes paired instead of token-less (`422`), never across personas;
 *   - a session cookie rotated by a sibling worker re-pairs lookups and round clones onto the token harvested under
 *     the CURRENT session, never a stale token beside the rotated cookie;
 *   - `<meta>` header tokens and hidden `<input>` form fields keep separate custody, so a submit's header carries the
 *     meta token while its urlencoded body echoes the input's own name and value.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type RequestListener } from 'node:http'
import type { AddressInfo } from 'node:net'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import { toBrokerRequest, type V9EgressCtx } from '../src/server/engine/live-egress.ts'
import { brokerSessionHandle } from '../src/server/engine/live-wire-body.ts'
import { extractCsrfFromBody } from '../src/server/core/http/csrf-extract.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { HostCanaryMintRecord, TenancyCanaryInput } from '../src/server/kernel/index.ts'
import { buildRecordedExchangesFromFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import {
  evaluateLiveTenancyOrRbac,
  mintTenancyCanaryIntoLedger,
} from '../src/server/verify/inline/live-tenancy-verifier.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const API_TOKEN = 'Token kovo-drf-key-0001'
const SESSION_ID = 's1'
const CSRF_COOKIE = 'tok123'
const XSRF_COOKIE = 'xtok456'

interface Seen {
  method: string
  path: string
  cookie: string
  xCsrfToken: string | undefined
  xCsrfTokenHyphen: string | undefined
  xXsrfToken: string | undefined
  body: string
}

const cookieValue = (raw: string, name: string): string | undefined =>
  raw
    .split(';')
    .map(p => p.trim())
    .find(p => p.startsWith(`${name}=`))
    ?.slice(name.length + 1)

/** Django/DRF-shaped twin: `SessionMiddleware` mints `sessionid` + `csrftoken`; a session-bearing unsafe call needs `X-CSRFToken`. */
type TwinScope = { after: (fn: () => void | Promise<void>) => void }

/** One loopback listener for every twin; teardown drops kept-alive sockets before closing. */
async function listenTwin(t: TwinScope, handler: RequestListener): Promise<string> {
  const server = createServer(handler)
  t.after(
    () =>
      new Promise<void>(resolve => {
        server.closeAllConnections()
        server.close(() => resolve())
      }),
  )
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

async function startDjangoTwin(t: TwinScope): Promise<{ origin: string; seen: Seen[] }> {
  const seen: Seen[] = []
  const handler: RequestListener = (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(Buffer.from(c as Buffer)))
    req.on('end', () => {
      const method = (req.method ?? 'GET').toUpperCase()
      const url = new URL(req.url ?? '/', 'http://twin.local')
      const cookie = String(req.headers.cookie ?? '')
      const header = (name: string): string | undefined => {
        const v = req.headers[name]
        return Array.isArray(v) ? v[0] : v
      }
      seen.push({
        method,
        path: url.pathname,
        cookie,
        xCsrfToken: header('x-csrftoken'),
        xCsrfTokenHyphen: header('x-csrf-token'),
        xXsrfToken: header('x-xsrf-token'),
        body: Buffer.concat(chunks).toString('utf8'),
      })
      const setCookies: string[] = []
      if (url.pathname === '/xsrf/') setCookies.push(`XSRF-TOKEN=${XSRF_COOKIE}; Path=/`)
      else if (!cookieValue(cookie, 'sessionid'))
        setCookies.push(
          `sessionid=${SESSION_ID}; Path=/; HttpOnly`,
          `csrftoken=${CSRF_COOKIE}; Path=/`,
        )
      const reply = (status: number, payload: unknown): void => {
        res.writeHead(status, {
          'content-type': 'application/json',
          ...(setCookies.length > 0 ? { 'set-cookie': setCookies } : {}),
        })
        res.end(JSON.stringify(payload))
      }
      if (method === 'GET') return reply(200, { ok: true })
      if (url.pathname === '/echo/') return reply(200, { ok: true })
      const tokenAuth = header('authorization') === API_TOKEN
      const sessionAuth = cookieValue(cookie, 'sessionid') === SESSION_ID
      if (!tokenAuth && !sessionAuth)
        return reply(401, { detail: 'Authentication credentials were not provided.' })
      // DRF `SessionAuthentication.enforce_csrf`: a session-bearing request must echo the csrftoken cookie.
      if (sessionAuth && header('x-csrftoken') !== cookieValue(cookie, 'csrftoken'))
        return reply(403, { id: randomUUID(), detail: 'CSRF Failed: CSRF token missing.' })
      return reply(201, { id: randomUUID() })
    })
  }
  return { origin: await listenTwin(t, handler), seen }
}

function persona(origin: string, handle: string, extra: Partial<ResolvedPersona>): ResolvedPersona {
  return {
    id: `p_${handle}`,
    handle,
    roleLabel: handle,
    tenantRef: 'org-a',
    privilege: 'owner',
    originAllowlist: [origin],
    canaryMarkers: [],
    ...extra,
  } as unknown as ResolvedPersona
}

function egressFor(origin: string, personas: Map<string, ResolvedPersona>, runId: string) {
  const grant = makeLabGrant(origin, { tier: 3, personas })
  const e = {
    run: { id: runId, scopeRevision: 1 },
    assignmentId: `${runId}-a1`,
    grant,
    secrets: [],
  } as unknown as Pick<V9EgressCtx, 'run' | 'assignmentId' | 'grant' | 'secrets'>
  return { grant, e }
}

test('header persona: passive Django session cookies get the jar csrftoken bound as X-CSRFToken on every mutation', async t => {
  const twin = await startDjangoTwin(t)
  const personas = new Map([
    [
      'drf_token',
      persona(twin.origin, 'drf_token', {
        authKind: 'header',
        headerName: 'Authorization',
        secret: API_TOKEN,
      }),
    ],
  ])
  const runId = 'run-django-header-csrf'
  const { grant, e } = egressFor(twin.origin, personas, runId)
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const signal = new AbortController().signal

  // Any earlier CSRF-bound persona request opens the run-scoped baseline jar, which records Django's passive session.
  const seed = await broker.executeHttp(
    {
      origin: twin.origin,
      method: 'GET',
      pathAndQuery: '/',
      headers: {},
      persona: 'drf_token',
      runId,
      assignmentId: `${runId}-a0`,
      scopeRevision: 1,
      csrfBind: true,
    },
    grant,
    signal,
  )
  assert.equal(seed.status, 200)

  const shape = (path: string, body: string, contentType: string) =>
    toBrokerRequest(
      e,
      {
        origin: twin.origin,
        method: 'POST',
        path,
        headers: { 'content-type': contentType },
        principalId: 'drf_token',
        body,
      },
      () => {},
    ).brokerReq
  const jsonBody = JSON.stringify({ title: 'kovo task' })
  const tasks = shape('/api/tasks/', jsonBody, 'application/json')
  assert.equal(
    tasks.csrfBind,
    true,
    'every authenticated mutation binds CSRF, header personas included',
  )

  // Failure class: the pre-fix shape (no csrfBind) replays the passive session without the token -> 403.
  const { csrfBind: _dropped, ...preFix } = tasks
  const denied = await broker.executeHttp(preFix as BrokerHttpRequest, grant, signal)
  assert.equal(denied.status, 403)

  for (const req of [tasks, shape('/api/projects/', jsonBody, 'application/json')]) {
    const res = await broker.executeHttp(req, grant, signal)
    assert.equal(res.status, 201, `header persona mutation ${req.pathAndQuery} must succeed`)
  }
  const formBody = 'title=kovo+form'
  const form = await broker.executeHttp(
    shape('/api/tasks/', formBody, 'application/x-www-form-urlencoded'),
    grant,
    signal,
  )
  assert.equal(form.status, 201)

  const posts = twin.seen.filter(s => s.method === 'POST')
  const bound = posts.filter(s => s.xCsrfToken !== undefined)
  assert.equal(bound.length, 3)
  for (const s of bound) {
    assert.equal(s.xCsrfToken, CSRF_COOKIE)
    assert.equal(s.xCsrfTokenHyphen, undefined, 'Django reads X-CSRFToken, never X-CSRF-Token')
    assert.ok(cookieValue(s.cookie, 'sessionid'), 'the passive session cookie rides the mutation')
  }
  assert.deepEqual(
    posts.filter(s => s.xCsrfToken !== undefined).map(s => s.body),
    [jsonBody, jsonBody, formBody],
    'CSRF binding never rewrites a header persona request body',
  )
})

test('cookie persona: jar csrftoken -> X-CSRFToken, XSRF-TOKEN -> X-XSRF-TOKEN', async t => {
  const twin = await startDjangoTwin(t)
  const personas = new Map([
    [
      'web_user',
      persona(twin.origin, 'web_user', {
        authKind: 'cookie',
        headerName: 'Cookie',
        secret: 'appsession=c1',
      }),
    ],
  ])
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const signal = new AbortController().signal
  const send = async (runId: string, method: 'GET' | 'POST', path: string) => {
    const grant = makeLabGrant(twin.origin, { tier: 3, personas })
    const res = await broker.executeHttp(
      {
        origin: twin.origin,
        method,
        pathAndQuery: path,
        headers: {},
        persona: 'web_user',
        runId,
        assignmentId: `${runId}-a1`,
        csrfBind: true,
        ...(method === 'POST' ? { body: '{}' } : {}),
      } as BrokerHttpRequest,
      grant,
      signal,
    )
    return res.status
  }

  assert.equal(await send('run-cookie-django', 'GET', '/'), 200)
  assert.equal(await send('run-cookie-django', 'POST', '/echo/'), 200)
  const django = twin.seen.at(-1)!
  assert.equal(django.xCsrfToken, CSRF_COOKIE)
  assert.equal(django.xCsrfTokenHyphen, undefined)
  assert.equal(django.xXsrfToken, undefined)

  assert.equal(await send('run-cookie-xsrf', 'GET', '/xsrf/'), 200)
  assert.equal(await send('run-cookie-xsrf', 'POST', '/echo/'), 200)
  const angular = twin.seen.at(-1)!
  assert.equal(angular.xXsrfToken, XSRF_COOKIE)
  assert.equal(angular.xCsrfToken, undefined)
  assert.equal(angular.xCsrfTokenHyphen, undefined)
})

interface FormSeen {
  method: string
  path: string
  sid: string | undefined
  formToken: string | null
}

/**
 * Framework-neutral server-rendered login twin: every session gets a fresh single-use hidden `form_token` per render,
 * login rotates the session id (fixation defense) and drops the pre-login session, and each unsafe submit must carry
 * the session's current token in the urlencoded body (else `403`) under an authenticated session (else `401`).
 */
async function startFormLoginTwin(t: TwinScope): Promise<{ origin: string; seen: FormSeen[] }> {
  const sessions = new Map<string, { user: string | null; formToken: string | null }>()
  const seen: FormSeen[] = []
  let issued = 0
  const handler: RequestListener = (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(Buffer.from(c as Buffer)))
    req.on('end', () => {
      const method = (req.method ?? 'GET').toUpperCase()
      const path = new URL(req.url ?? '/', 'http://twin.local').pathname
      const form = new URLSearchParams(Buffer.concat(chunks).toString('utf8'))
      const presented = cookieValue(String(req.headers.cookie ?? ''), 'sid')
      seen.push({ method, path, sid: presented, formToken: form.get('form_token') })
      const setCookies: string[] = []
      const openSession = (user: string | null): string => {
        const sid = `sid-${++issued}-${randomUUID().slice(0, 8)}`
        sessions.set(sid, { user, formToken: null })
        setCookies.push(`sid=${sid}; Path=/; HttpOnly`)
        return sid
      }
      let sid = presented !== undefined && sessions.has(presented) ? presented : openSession(null)
      const reply = (status: number, html: string): void => {
        res.writeHead(status, {
          'content-type': 'text/html; charset=utf-8',
          ...(setCookies.length > 0 ? { 'set-cookie': setCookies } : {}),
        })
        res.end(html)
      }
      const renderForm = (action: string): void => {
        const token = randomUUID()
        sessions.get(sid)!.formToken = token
        reply(
          200,
          `<html><body><form method="post" action="${action}">` +
            `<input type="hidden" name="form_token" value="${token}"><button>go</button></form></body></html>`,
        )
      }
      // Single-use: any submit consumes the session's current token, matching or not.
      const consumeToken = (): boolean => {
        const session = sessions.get(sid)!
        const ok = session.formToken !== null && form.get('form_token') === session.formToken
        session.formToken = null
        return ok
      }
      if (method === 'GET' && path === '/login') return renderForm('/login')
      if (method === 'POST' && path === '/login') {
        if (!consumeToken()) return reply(403, '<p>form token rejected</p>')
        if (form.get('username') !== 'ada' || form.get('password') !== 'pw-ada')
          return reply(401, '<p>bad credentials</p>')
        sessions.delete(sid)
        sid = openSession('ada')
        return renderForm('/items')
      }
      if (!sessions.get(sid)!.user) return reply(401, '<p>login required</p>')
      if (method === 'GET' && path === '/items/new') return renderForm('/items')
      if (method === 'POST' && path === '/items')
        return consumeToken()
          ? reply(201, '<p>created</p>')
          : reply(403, '<p>form token rejected</p>')
      return reply(404, '<p>not found</p>')
    })
  }
  return { origin: await listenTwin(t, handler), seen }
}

test('form-token + session rotation: the jar binds the newest hidden token under the rotated login session', async t => {
  const twin = await startFormLoginTwin(t)
  const runId = 'run-form-token-rotation'
  const grant = makeLabGrant(twin.origin, { tier: 3, personas: new Map() })
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const signal = new AbortController().signal
  const send = async (method: 'GET' | 'POST', path: string, body?: string) =>
    (
      await broker.executeHttp(
        {
          origin: twin.origin,
          method,
          pathAndQuery: path,
          headers:
            body === undefined ? {} : { 'content-type': 'application/x-www-form-urlencoded' },
          runId,
          assignmentId: `${runId}-a1`,
          scopeRevision: 1,
          csrfBind: true,
          ...(body === undefined ? {} : { body }),
        } as BrokerHttpRequest,
        grant,
        signal,
      )
    ).status
  const lastSeen = (method: string, path: string): FormSeen => {
    const hit = twin.seen.findLast(s => s.method === method && s.path === path)
    assert.ok(hit, `twin saw ${method} ${path}`)
    return hit
  }

  assert.equal(await send('GET', '/login'), 200)
  assert.equal(lastSeen('GET', '/login').sid, undefined, 'the first render carries no session yet')
  assert.equal(
    await send('POST', '/login', 'username=ada&password=pw-ada'),
    200,
    'login form token bound',
  )
  const login = lastSeen('POST', '/login')
  assert.ok(login.sid, 'the pre-login session cookie rides the login submit')
  assert.ok(login.formToken, 'the hidden login form token is bound into the urlencoded body')

  assert.equal(
    await send('POST', '/items', 'title=first'),
    201,
    'post-login form token under the rotated session',
  )
  const first = lastSeen('POST', '/items')
  assert.ok(first.sid)
  assert.notEqual(
    first.sid,
    login.sid,
    'the jar replays the rotated session id, never the pre-login one',
  )
  assert.notEqual(
    first.formToken,
    login.formToken,
    'the newest rendered token wins over the pre-login one',
  )

  // Failure class: a consumed single-use token is not re-minted by the host; the next submit is rejected ...
  assert.equal(await send('POST', '/items', 'title=stale'), 403)
  assert.equal(lastSeen('POST', '/items').formToken, first.formToken)
  // ... until a fresh render rotates it, which the jar harvests and binds on the following submit.
  assert.equal(await send('GET', '/items/new'), 200)
  assert.equal(await send('POST', '/items', 'title=second'), 201)
  const second = lastSeen('POST', '/items')
  assert.equal(second.sid, first.sid, 'the rotated session stays stable after login')
  assert.notEqual(second.formToken, first.formToken)
})

test('findVictimSeedExchange: a non-2xx ownerExchangeId setup create never binds the victim seed mint', () => {
  const tenancyPersonas = new Map<string, ResolvedPersona>([
    ['org_a_owner', persona('https://app.test', 'org_a_owner', { tenantRef: 'org-a' })],
    ['org_b_owner', persona('https://app.test', 'org_b_owner', { tenantRef: 'org-b' })],
  ])
  const ledger: HostCanaryMintRecord[] = []
  const victim = mintTenancyCanaryIntoLedger(
    { purpose: 'victim_seed', persona: 'org_a_owner' },
    tenancyPersonas,
    ledger,
  )
  assert.ok(victim)
  const boundMintFor = (setupStatus: number) => {
    const log = new HostFactLog()
    const base = {
      origin: 'https://app.test',
      requestHeaders: { 'content-type': 'application/json' },
      responseHeaders: {},
    }
    log.recordExchange({
      ...base,
      exchangeId: 'ex_setup',
      method: 'POST',
      pathAndQuery: '/api/tasks/',
      status: setupStatus,
      rawRequestBody: JSON.stringify({ title: victim.token }),
      rawResponseBody: JSON.stringify(
        setupStatus < 300 ? { id: 'task_a_1', title: victim.token } : { detail: 'CSRF Failed' },
      ),
      actor: 'org_a_owner',
      arm: 'setup',
    })
    log.recordExchange({
      ...base,
      exchangeId: 'ex_list',
      method: 'GET',
      pathAndQuery: '/api/tasks/?page=1',
      status: 200,
      rawRequestBody: null,
      rawResponseBody: JSON.stringify({ results: [{ id: 'task_a_0', title: victim.token }] }),
      actor: 'org_a_owner',
      arm: 'setup',
    })
    log.recordExchange({
      ...base,
      exchangeId: 'ex_probe',
      method: 'GET',
      pathAndQuery: '/api/tasks/task_a_1/',
      status: 200,
      rawRequestBody: null,
      rawResponseBody: JSON.stringify({ id: 'task_a_1', title: victim.token }),
      actor: 'org_b_owner',
      arm: 'probe',
    })
    let kernelInput: TenancyCanaryInput | undefined
    evaluateLiveTenancyOrRbac({
      oracle: 'tenancy_canary',
      mode: 'read',
      recordedExchanges: buildRecordedExchangesFromFactLog(log),
      personas: tenancyPersonas,
      hostMintLedger: ledger,
      ownerExchangeId: 'ex_setup',
      terminalExchangeId: 'ex_probe',
      onTenancyCanaryEvaluated: input => {
        kernelInput = input
      },
    })
    assert.ok(kernelInput, 'the tenancy kernel was evaluated')
    return kernelInput.hostMintLedger?.find(m => m.canary === victim.token)?.mintedInExchangeId
  }

  assert.equal(boundMintFor(201), 'ex_setup', 'a 2xx owner create binds the victim seed')
  assert.equal(
    boundMintFor(403),
    'ex_list',
    'a non-2xx owner create never binds; a prior 2xx victim read does',
  )
})

interface RoundSeen {
  method: string
  path: string
  rot: string | undefined
  appsession: string | undefined
  csrfHeader: string | undefined
  form: URLSearchParams
}

/**
 * Framework-neutral server-rendered twin: `GET /page?v=<x>` rotates a `rot=<x>` session cookie and renders BOTH a
 * `<meta name="csrf-token">` header token and a differently named/valued hidden `<input>` form field; `POST /submit`
 * records what the broker bound.
 */
async function startRoundTwin(t: TwinScope): Promise<{ origin: string; seen: RoundSeen[] }> {
  const seen: RoundSeen[] = []
  const handler: RequestListener = (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(Buffer.from(c as Buffer)))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://twin.local')
      const cookie = String(req.headers.cookie ?? '')
      const csrf = req.headers['x-csrf-token']
      seen.push({
        method: (req.method ?? 'GET').toUpperCase(),
        path: url.pathname,
        rot: cookieValue(cookie, 'rot'),
        appsession: cookieValue(cookie, 'appsession'),
        csrfHeader: Array.isArray(csrf) ? csrf[0] : csrf,
        form: new URLSearchParams(Buffer.concat(chunks).toString('utf8')),
      })
      if (url.pathname === '/page') {
        const v = url.searchParams.get('v') ?? 'none'
        res.writeHead(200, {
          'content-type': 'text/html; charset=utf-8',
          'set-cookie': [`rot=${v}; Path=/; HttpOnly`],
        })
        res.end(
          `<html><head><meta name="csrf-token" content="meta-${v}"></head><body>` +
            `<form method="post" action="/submit"><input type="hidden" name="authenticity_token" value="field-${v}">` +
            `</form></body></html>`,
        )
        return
      }
      res.writeHead(200, { 'content-type': 'text/html' })
      res.end('<p>ok</p>')
    })
  }
  return { origin: await listenTwin(t, handler), seen }
}

test('per-round persona jars: read-only clone of the persona base jar + separate meta / hidden-input custody', async t => {
  const twin = await startRoundTwin(t)
  const personas = new Map(
    ['web_user', 'other_user'].map(handle => [
      handle,
      persona(twin.origin, handle, {
        authKind: 'cookie',
        headerName: 'Cookie',
        secret: `appsession=${handle}`,
      }),
    ]),
  )
  const runId = 'run-round-jar-clone'
  const grant = makeLabGrant(twin.origin, { tier: 3, personas })
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const signal = new AbortController().signal
  const send = async (
    who: string,
    round: string | undefined,
    method: 'GET' | 'POST',
    path: string,
  ): Promise<RoundSeen> => {
    const res = await broker.executeHttp(
      {
        origin: twin.origin,
        method,
        pathAndQuery: path,
        headers: method === 'POST' ? { 'content-type': 'application/x-www-form-urlencoded' } : {},
        persona: who,
        runId,
        assignmentId: `${runId}-a1`,
        scopeRevision: 1,
        csrfBind: true,
        ...(round !== undefined ? { session: brokerSessionHandle(round) } : {}),
        ...(method === 'POST' ? { body: 'title=x' } : {}),
      } as BrokerHttpRequest,
      grant,
      signal,
    )
    assert.equal(res.status, 200)
    return twin.seen.at(-1)!
  }
  const assertBound = (s: RoundSeen, v: string, why: string): void => {
    assert.equal(s.rot, v, `${why}: session cookie`)
    assert.equal(s.csrfHeader, `meta-${v}`, `${why}: <meta> token rides the header`)
    assert.equal(
      s.form.get('authenticity_token'),
      `field-${v}`,
      `${why}: <input> keeps its own name/value`,
    )
    assert.equal(
      s.form.get('csrf-token'),
      null,
      `${why}: a <meta> name never shadows the form field`,
    )
    assert.equal(s.form.get('title'), 'x')
  }

  // The persona's run-scoped baseline jar harvests the base render.
  await send('web_user', undefined, 'GET', '/page?v=base')
  // Round 1 is seeded from the base jar, then rotates its own cookie + tokens.
  assertBound(await send('web_user', 'r1:1', 'POST', '/submit'), 'base', 'round 1 seeded from base')
  await send('web_user', 'r1:1', 'GET', '/page?v=r1')
  assertBound(
    await send('web_user', 'r1:1', 'POST', '/submit'),
    'r1',
    'round 1 binds its own rotation',
  )
  // Round 2 and the base jar never observe round 1's rotations.
  assertBound(
    await send('web_user', 'r2:1', 'POST', '/submit'),
    'base',
    'round 2 seeded from untouched base',
  )
  assertBound(
    await send('web_user', 'explore:2', 'POST', '/submit'),
    'base',
    'explore round seeded from base',
  )
  assertBound(
    await send('web_user', undefined, 'POST', '/submit'),
    'base',
    'base jar is never written by a round',
  )
  // Another persona's round under the same label never sees web_user's base or round jars.
  const other = await send('other_user', 'r1:1', 'POST', '/submit')
  assert.equal(other.appsession, 'other_user')
  assert.equal(other.rot, undefined)
  assert.equal(other.csrfHeader, undefined)
  assert.equal(other.form.get('authenticity_token'), null)

  // Round-end disposal drops the round jars of every persona; the base jar still seeds a later round.
  assert.equal(broker.releaseRoundSessionJar(runId, brokerSessionHandle('r1:1')), 2)
  assertBound(
    await send('web_user', 'r1:1', 'POST', '/submit'),
    'base',
    'a re-minted round re-seeds from base',
  )

  // Extractor: the hidden input rides beside the meta token, never folded into it.
  const page = '<meta name="csrf-token" content="m"><input type="hidden" name="_token" value="f">'
  const attr = (tag: string, name: string): string | null =>
    new RegExp(`${name}="([^"]*)"`).exec(tag)?.[1] ?? null
  assert.deepEqual(extractCsrfFromBody('text/html', page, attr), {
    value: 'm',
    sourceKind: 'meta',
    detectedName: 'csrf-token',
    formField: { value: 'f', detectedName: '_token' },
  })
})

interface PairSeen {
  method: string
  path: string
  sid: string | undefined
  csrfHeader: string | undefined
}

/**
 * Framework-neutral session-bound synchronizer twin: a render (`GET /app/form`) of a session that holds no CSRF secret
 * yet rotates the session cookie onto a fresh session carrying one, `GET /rotate` always rotates (session fixation
 * defense / re-login), every render echoes the CURRENT session's token in `<meta name="csrf-token">`, and an unsafe
 * submit must present the token of the session it rides (else `422`).
 */
async function startSessionPairTwin(t: TwinScope): Promise<{ origin: string; seen: PairSeen[] }> {
  const tokens = new Map<string, string>()
  const seen: PairSeen[] = []
  let issued = 0
  const handler: RequestListener = (req, res) => {
    req.resume()
    req.on('end', () => {
      const method = (req.method ?? 'GET').toUpperCase()
      const path = new URL(req.url ?? '/', 'http://twin.local').pathname
      const sid = cookieValue(String(req.headers.cookie ?? ''), 'appsession')
      const csrf = req.headers['x-csrf-token']
      const csrfHeader = Array.isArray(csrf) ? csrf[0] : csrf
      seen.push({ method, path, sid, csrfHeader })
      if (sid === undefined) {
        res.writeHead(401, { 'content-type': 'text/plain' })
        return res.end('login required')
      }
      if (method === 'GET') {
        let current = sid
        const headers: Record<string, string | string[]> = { 'content-type': 'text/html' }
        if (path === '/rotate' || !tokens.has(sid)) {
          current = `${sid.split('~')[0]}~s${++issued}`
          tokens.set(current, `tok-${issued}`)
          headers['set-cookie'] = [`appsession=${current}; Path=/; HttpOnly`]
        }
        res.writeHead(200, headers)
        return res.end(
          `<html><head><meta name="csrf-token" content="${tokens.get(current)}"></head></html>`,
        )
      }
      const ok = csrfHeader !== undefined && tokens.get(sid) === csrfHeader
      res.writeHead(ok ? 201 : 422, { 'content-type': 'text/plain' })
      res.end(ok ? 'created' : 'invalid authenticity token')
    })
  }
  return { origin: await listenTwin(t, handler), seen }
}

function sessionPairHarness(origin: string, runId: string, handles: readonly string[]) {
  const personas = new Map(
    handles.map(handle => [
      handle,
      persona(origin, handle, {
        authKind: 'cookie',
        headerName: 'Cookie',
        secret: `appsession=vault-${handle}`,
      }),
    ]),
  )
  const grant = makeLabGrant(origin, { tier: 3, personas })
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const signal = new AbortController().signal
  const send = async (
    who: string,
    at: { round?: string; worker?: string },
    method: 'GET' | 'POST',
    path: string,
  ): Promise<number> =>
    (
      await broker.executeHttp(
        {
          origin,
          method,
          pathAndQuery: path,
          headers: method === 'POST' ? { 'content-type': 'application/json' } : {},
          persona: who,
          runId,
          assignmentId: `${runId}-${at.worker ?? 'a1'}`,
          scopeRevision: 1,
          ...(method === 'POST' ? { csrfBind: true, body: '{}' } : {}),
          ...(at.round !== undefined ? { session: brokerSessionHandle(at.round) } : {}),
          ...(at.round === undefined ? { jarIsolation: 'run_scoped' } : {}),
        } as BrokerHttpRequest,
        grant,
        signal,
      )
    ).status
  return { broker, send }
}

test('round-learned CSRF pair gap-fills the persona base jar: a later round clone is never token-less', async t => {
  const twin = await startSessionPairTwin(t)
  const runId = 'run-round-csrf-base-sync'
  const { broker, send } = sessionPairHarness(twin.origin, runId, ['web_user', 'other_user'])

  // Round 1 renders a form: the twin rotates the session onto one carrying a CSRF secret + renders its token.
  assert.equal(await send('web_user', { round: 'r1:1' }, 'GET', '/app/form'), 200)
  const learned = twin.seen.at(-1)!
  assert.equal(learned.sid, 'vault-web_user', 'round 1 rides the Persona Vault session')
  // Round-end disposal of round 1 happens before round 2 opens (no live sibling round to borrow from).
  assert.equal(broker.releaseRoundSessionJar(runId, brokerSessionHandle('r1:1')), 1)

  // Round 2 writes without rendering first: its clone of the persona base jar carries round 1's PAIRED session+token.
  assert.equal(await send('web_user', { round: 'r2:1' }, 'POST', '/app/items'), 201)
  const write = twin.seen.at(-1)!
  assert.equal(
    write.sid,
    'vault-web_user~s1',
    'the rotated session supersedes the stale Vault session',
  )
  assert.equal(write.csrfHeader, 'tok-1', 'the token paired with that rotated session')

  // Persona isolation: another persona's round never sees web_user's session or token.
  assert.equal(await send('other_user', { round: 'r2:1' }, 'POST', '/app/items'), 422)
  const other = twin.seen.at(-1)!
  assert.equal(other.sid, 'vault-other_user')
  assert.equal(other.csrfHeader, undefined)

  // A base that already holds a token is never overwritten by a later round's harvest (gap-fill only).
  assert.equal(await send('web_user', { round: 'r3:1' }, 'GET', '/rotate'), 200)
  assert.equal(await send('web_user', { round: 'r4:1' }, 'POST', '/app/items'), 201)
  assert.deepEqual(
    [twin.seen.at(-1)!.sid, twin.seen.at(-1)!.csrfHeader],
    ['vault-web_user~s1', 'tok-1'],
    'round 4 clones the base pair, never round 3 rotation',
  )
})

test('session rotation by a sibling worker re-pairs the CSRF token across worker handles and round clones', async t => {
  const twin = await startSessionPairTwin(t)
  const runId = 'run-csrf-pair-desync'
  const { send } = sessionPairHarness(twin.origin, runId, ['web_user'])

  // Worker 1 harvests token tok-1 at `/app` under session ~s1 on the shared run-scoped persona jar.
  assert.equal(await send('web_user', { worker: 'w1' }, 'GET', '/app/form'), 200)
  assert.equal(await send('web_user', { worker: 'w1' }, 'POST', '/app/items'), 201)
  // Worker 2 rotates the shared session cookie to ~s2 and harvests its token tok-2 at `/`.
  assert.equal(await send('web_user', { worker: 'w2' }, 'GET', '/rotate'), 200)

  // Worker 1's own `/app` token is paired with the superseded session: the paired sibling token rides instead.
  assert.equal(await send('web_user', { worker: 'w1' }, 'POST', '/app/items'), 201)
  assert.deepEqual(
    [twin.seen.at(-1)!.sid, twin.seen.at(-1)!.csrfHeader],
    ['vault-web_user~s2', 'tok-2'],
  )

  // A round cloned from the shared jar carries the rotated session with ITS token, never the stale `/app` one.
  assert.equal(await send('web_user', { round: 'r1:1' }, 'POST', '/app/items'), 201)
  assert.deepEqual(
    [twin.seen.at(-1)!.sid, twin.seen.at(-1)!.csrfHeader],
    ['vault-web_user~s2', 'tok-2'],
  )
})
