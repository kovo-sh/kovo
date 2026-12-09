/**
 * VS-FIX-3 Rung-1 (<5s): auth escrow recovery, prove-round jar seeding and anonymous jars.
 *
 * 1. Persona auth custody: (a) a persona dead on its first request (no liveness template yet) re-mints on 401;
 *    (b) a degraded persona retries its re-mint (paced) instead of staying dead for the run; (c) a GET template that
 *    answered 2xx and now answers 401 is promoted over a public first-GET liveness template.
 * 2. Broker jar: an anonymous `csrfBind` request (no persona, no session label) gets an assignment-scoped jar, so the
 *    loopback app's `XSRF-TOKEN` cookie is replayed as `X-XSRF-TOKEN`, and the token stays registered for redaction.
 * 3. Hosted `--prove` round jars snapshot the persona's LIVE shared cookie + CSRF jars (not the configured wire cookies).
 * 4. The hosted browser mirror returns the anonymous jar's non-credential cookies for an anonymous page.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import test from 'node:test'
import { RuntimeSendBroker } from '../src/server/app/kovo-scan-runtime-browser.ts'
import { hostedPersonaJars } from '../src/server/app/kovo-scan-runtime-broker-hop.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import {
  type CustodyExchange,
  type CustodyHost,
  type PersonaReauth,
  PersonaAuthCustody,
} from '../src/server/boundary/transport/persona-auth-custody.ts'
import { PERSONA_SESSION_KEEPER_LIMITS } from '../src/server/core/budgets/run-safety-budgets-auth.ts'
import { ANONYMOUS_PERSONA } from '../src/server/verify/coding-prove/persona-aliases.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:1'

function bearerPersona(secret: string): ResolvedPersona {
  return {
    id: 'p_member',
    handle: 'member',
    authKind: 'bearer',
    secret,
  } as unknown as ResolvedPersona
}

function fakeHost(probeVerdicts: Array<'alive' | 'dead' | 'inconclusive'> = []) {
  let clock = 1_000_000
  const events: string[] = []
  const probes: string[] = []
  const host: CustodyHost = {
    probe: async liveness => {
      probes.push(liveness.template)
      return probeVerdicts.shift() ?? 'inconclusive'
    },
    registerSecret: () => {},
    event: kind => void events.push(kind),
    reauthSignal: () => new AbortController().signal,
    now: () => clock,
  }
  return { host, events, probes, advance: (ms: number) => void (clock += ms) }
}

function exchange(
  persona: ResolvedPersona,
  template: string,
  status: number,
  method = 'GET',
): CustodyExchange {
  return {
    runKey: 'run-vs3',
    personaKey: 'run-vs3\0member',
    handle: 'member',
    persona,
    origin: ORIGIN,
    pathAndQuery: template,
    template,
    method,
    mutating: method !== 'GET',
    status,
    startedAt: Date.now(),
  }
}

const NO_RESPONSE = { headers: {}, body: '', mediaType: 'application/json' }
const HEADERS = { Authorization: 'Bearer stale' }

test('custody (a): a persona dead on its first request re-mints with no liveness template', async () => {
  const custody = new PersonaAuthCustody()
  const persona = bearerPersona('Bearer stale')
  const { host, probes } = fakeHost()
  let mints = 0
  const reauth: PersonaReauth = {
    kind: 'remint',
    mint: async () => ({ secret: `fresh-${++mints}` }),
  }
  const out = await custody.recover(exchange(persona, '/api/me', 401), HEADERS, reauth, false, host)
  assert.equal(out.ok, true)
  assert.equal(out.rebuilt?.Authorization, 'Bearer fresh-1')
  assert.equal(persona.secret, 'Bearer fresh-1')
  assert.deepEqual(probes, [], 'no template: no liveness probe')
  // An inconclusive status (403) without a template never re-mints.
  const forbidden = await custody.recover(
    exchange(persona, '/api/x', 403),
    HEADERS,
    reauth,
    false,
    host,
  )
  assert.equal(forbidden.ok, false)
  assert.equal(mints, 1)
})

test('custody (b): a degraded persona retries its re-mint paced by the soft-refresh interval', async () => {
  const custody = new PersonaAuthCustody()
  const persona = bearerPersona('Bearer stale')
  const { host, events, advance } = fakeHost()
  custody.observe(exchange(persona, '/api/me', 200), NO_RESPONSE, host)
  let fail = true
  const reauth: PersonaReauth = {
    kind: 'remint',
    mint: async () => {
      if (fail) throw new Error('transient timeout')
      return { secret: 'healed' }
    },
  }
  const dead = await custody.recover(
    exchange(persona, '/api/me', 401),
    HEADERS,
    reauth,
    false,
    host,
  )
  assert.equal(dead.ok, false)
  assert.ok(events.includes('broker.persona_auth.degraded'))
  fail = false
  const paced = await custody.recover(
    exchange(persona, '/api/me', 401),
    HEADERS,
    reauth,
    false,
    host,
  )
  assert.equal(paced.ok, false, 'retry inside the pacing window is refused')
  advance(PERSONA_SESSION_KEEPER_LIMITS.minSoftRefreshIntervalMs)
  const healed = await custody.recover(
    exchange(persona, '/api/me', 401),
    HEADERS,
    reauth,
    false,
    host,
  )
  assert.equal(healed.ok, true)
  assert.equal(persona.secret, 'Bearer healed')
  assert.ok(events.includes('broker.persona_auth.healed'))
})

test('custody (c): a previously-2xx GET answering 401 is promoted over a public liveness template', async () => {
  const custody = new PersonaAuthCustody()
  const persona = bearerPersona('Bearer stale')
  // The public `/` would probe alive forever; the promotion must not consult it.
  const { host, events, probes } = fakeHost(['alive', 'alive'])
  custody.observe(exchange(persona, '/', 200), NO_RESPONSE, host)
  custody.observe(exchange(persona, '/api/projects', 200), NO_RESPONSE, host)
  const reauth: PersonaReauth = { kind: 'remint', mint: async () => ({ secret: 'reminted' }) }
  // Clean twin: a never-2xx restricted route probes the template, finds it alive, never re-mints.
  const restricted = await custody.recover(
    exchange(persona, '/api/admin', 401),
    HEADERS,
    reauth,
    false,
    host,
  )
  assert.equal(restricted.ok, false)
  assert.deepEqual(probes, ['/'])
  const out = await custody.recover(
    exchange(persona, '/api/projects', 401),
    HEADERS,
    reauth,
    false,
    host,
  )
  assert.equal(out.ok, true)
  assert.equal(persona.secret, 'Bearer reminted')
  assert.ok(events.includes('broker.persona_liveness_template_promoted'))
  assert.deepEqual(probes, ['/'], 'the promoted template answered dead itself: no public probe')
})

test('broker jar: an anonymous csrfBind request keeps Set-Cookie / CSRF in an assignment-scoped jar', async t => {
  const XSRF = 'anon-xsrf-7f3a9c2e41b8d605'
  const seen: Array<{ method: string; cookie: string; xsrf: string | undefined }> = []
  const server = createServer((req, res) => {
    seen.push({
      method: req.method ?? 'GET',
      cookie: String(req.headers.cookie ?? ''),
      xsrf: req.headers['x-xsrf-token'] as string | undefined,
    })
    res.writeHead(200, {
      'content-type': 'application/json',
      ...(req.method === 'GET' ? { 'set-cookie': `XSRF-TOKEN=${XSRF}; Path=/` } : {}),
    })
    res.end('{"ok":true}')
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const grant = makeLabGrant(origin, { tier: 3, personas: new Map() })
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const signal = new AbortController().signal
  const base = {
    origin,
    headers: {},
    runId: 'run-vs3-anon',
    assignmentId: 'a1',
    scopeRevision: 1,
    csrfBind: true,
  }
  assert.equal(
    (await broker.executeHttp({ ...base, method: 'GET', pathAndQuery: '/' }, grant, signal)).status,
    200,
  )
  const post = { ...base, method: 'POST' as const, pathAndQuery: '/api/echo', body: '{}' }
  assert.equal((await broker.executeHttp(post, grant, signal)).status, 200)
  const last = seen.at(-1)!
  assert.equal(last.method, 'POST')
  assert.match(last.cookie, new RegExp(`XSRF-TOKEN=${XSRF}`))
  assert.equal(last.xsrf, XSRF)
  const secrets = broker.getRegisteredSecrets('run-vs3-anon').map(s => s.value)
  assert.ok(secrets.includes(XSRF), 'anonymous jar CSRF token stays registered for redaction')
})

test('prove round jars snapshot the live shared persona cookie + CSRF jars', () => {
  const stores = {
    cookies: new Map<string, Map<string, string>>(),
    csrf: new Map<string, Map<string, string>>(),
  }
  const wire = { cookies: { sid: 'configured-stale' } }
  const shared = hostedPersonaJars(stores, 'member', undefined, wire)
  assert.equal(shared.cookies.get('sid'), 'configured-stale', 'run jar seeds from the wire cookies')
  shared.cookies.set('sid', 'rotated-live')
  shared.csrf.set('x-xsrf-token', 'live-token')
  const round = hostedPersonaJars(stores, 'member', 'round-1', wire)
  assert.equal(round.cookies.get('sid'), 'rotated-live')
  assert.equal(round.csrf.get('x-xsrf-token'), 'live-token')
  round.cookies.set('sid', 'round-only')
  assert.equal(
    shared.cookies.get('sid'),
    'rotated-live',
    'round writes never leak into the shared jar',
  )
  assert.equal(
    hostedPersonaJars(stores, 'member', 'round-1', wire).cookies.get('sid'),
    'round-only',
  )
})

test('browser mirror: an anonymous page sees its anonymous jar cookies', () => {
  const jar = new Map([['XSRF-TOKEN', 'anon-xsrf']])
  const asked: string[] = []
  const broker = new RuntimeSendBroker(
    {
      allowedOrigins: [ORIGIN],
      personas: {},
      send: async () => {
        throw new Error('not dialed')
      },
      personaJar: persona => {
        asked.push(persona)
        return persona === ANONYMOUS_PERSONA ? jar : new Map()
      },
      bump: () => {},
      now: () => 0,
    },
    [],
  )
  const cookies = broker.sessionCookiesForBrowser({}, ORIGIN)
  assert.deepEqual(asked, [ANONYMOUS_PERSONA])
  assert.deepEqual(
    cookies.map(c => [c.name, c.value]),
    [['XSRF-TOKEN', 'anon-xsrf']],
  )
})
