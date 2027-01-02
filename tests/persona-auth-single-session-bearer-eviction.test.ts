/**
 * Single-session bearer eviction on an isolated session mint (C-ISO-MINT-EVICT), against a real loopback
 * rotating-bearer server: every login mints a fresh token and (single-session mode) revokes the previous one. The
 * shared session is classified from "known-live before the mint" (a vault-carried `2xx`, no confirmed death since) —
 * no wall-clock cliff since the last shared `2xx` — and a single-session bearer persona adopts the sibling's minted
 * token (header escrow) instead of re-logging in, so the eviction never loops and never quarantines a mutation.
 */
import assert from 'node:assert/strict'
import test, { type TestContext } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  type CustodyExchange,
  type CustodyHost,
  livenessProbeOutcome,
  PersonaAuthCustody,
  type PersonaReauth,
} from '../src/server/boundary/transport/persona-auth-custody.ts'
import {
  adoptableCarrier,
  personaCredentialCarrier,
  withCarrierCredential,
} from '../src/server/boundary/transport/persona-credential-carrier.ts'
import { siblingMintedCredential } from '../src/server/boundary/transport/persona-sibling-escrow.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { UNATTRIBUTED_GENERATION } from '../src/server/boundary/auth/persona-auth-types.ts'

/** A bearer persona has no vault cookie a session jar could supersede. */
const noJarClear = (): void => assert.fail('no jar rotation to drop')

const RUN = 'run-iso-evict'
const SHARED = `${RUN}\0m\0shared`
const NO_RESPONSE = { headers: {}, body: '', mediaType: 'application/json' }

/** Loopback bearer app: `POST /login` mints a token; `single` mode revokes every earlier token (one live session). */
async function rotatingBearerApp(t: TestContext, mode: 'single' | 'concurrent') {
  const live = new Set<string>()
  let logins = 0
  const listener = await listenDisposable(
    t,
    (req, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      if (req.method === 'POST' && url.pathname === '/login') {
        logins += 1
        if (mode === 'single') live.clear()
        const token = `tok-${logins}`
        live.add(token)
        return void res
          .writeHead(200, { 'content-type': 'application/json' })
          .end(`{"token":"${token}"}`)
      }
      const bearer = /^Bearer (\S+)$/.exec(req.headers.authorization ?? '')?.[1]
      if (!bearer || !live.has(bearer)) return void res.writeHead(401).end()
      res
        .writeHead(req.method === 'POST' ? 201 : 200, { 'content-type': 'application/json' })
        .end('{}')
    },
    { host: '127.0.0.1' },
  )
  const login = async (): Promise<string> => {
    const res = await fetch(`${listener.origin}/login`, { method: 'POST' })
    return ((await res.json()) as { token: string }).token
  }
  return { origin: listener.origin, login, logins: () => logins }
}

function loginBearerPersona(token: string): ResolvedPersona {
  return {
    id: 'p_m',
    handle: 'm',
    authKind: 'login',
    session: { headerType: 'bearer', value: token },
  } as unknown as ResolvedPersona
}

function currentHeaders(p: ResolvedPersona): Record<string, string> {
  const carrier = adoptableCarrier(personaCredentialCarrier(p))
  assert.ok(carrier, 'bearer login persona has an adoptable carrier')
  return withCarrierCredential({}, carrier, carrier.current)
}

/** Custody host whose liveness probe is ONE real first-hop GET of the loopback app on a virtual clock. */
function wireHost(origin: string, p: ResolvedPersona) {
  let clock = 10_000
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  let probes = 0
  const get = async (path: string, headers: Record<string, string>) =>
    (await fetch(`${origin}${path}`, { headers, redirect: 'manual' })).status
  const host: CustodyHost = {
    probe: async (liveness, headers) => {
      probes += 1
      return livenessProbeOutcome(
        await get(liveness.pathAndQuery, headers ?? currentHeaders(p)),
        true,
        null,
      )
    },
    probeAnonymous: async liveness => ({
      status: await get(liveness.pathAndQuery, {}),
      redirect: null,
      expiry: null,
    }),
    registerSecret: () => {},
    event: (kind, _message, detail) => void events.push({ kind, detail }),
    reauthSignal: () => new AbortController().signal,
    callerAborted: () => false,
    now: () => clock,
  }
  const kinds = () => events.map(e => e.kind)
  const detail = (kind: string) => events.find(e => e.kind === kind)?.detail
  return { host, kinds, detail, probes: () => probes, set: (ms: number) => void (clock = ms) }
}

function exchange(
  p: ResolvedPersona,
  origin: string,
  opts: { template: string; status: number; startedAt: number; method?: string },
): CustodyExchange {
  const method = opts.method ?? 'GET'
  return {
    runKey: RUN,
    personaKey: SHARED,
    handle: 'm',
    persona: p,
    origin,
    pathAndQuery: opts.template,
    template: opts.template,
    method,
    mutating: method !== 'GET',
    status: opts.status,
    startedAt: opts.startedAt,
    servedGeneration: UNATTRIBUTED_GENERATION,
    wireCookies: { sent: new Map(), jarAdopts: false },
    callerAuthHeaders: [],
    withheldAuthHeaders: [],
    declared: false,
  }
}

/** Shared session: a real `2xx` GET and an accepted POST sent at t=10s (the POST accepted at t=10.5s) (the would-be quarantine suspect). */
async function warmShared(
  app: Awaited<ReturnType<typeof rotatingBearerApp>>,
  custody: PersonaAuthCustody,
  p: ResolvedPersona,
  w: ReturnType<typeof wireHost>,
) {
  const me = await fetch(`${app.origin}/api/me`, { headers: currentHeaders(p) })
  custody.observe(
    exchange(p, app.origin, { template: '/api/me', status: me.status, startedAt: 10_000 }),
    NO_RESPONSE,
    w.host,
  )
  w.set(10_500)
  const note = await fetch(`${app.origin}/api/note`, { method: 'POST', headers: currentHeaders(p) })
  const posted = { template: '/api/note', status: note.status, startedAt: 10_000, method: 'POST' }
  custody.observe(exchange(p, app.origin, posted), NO_RESPONSE, w.host)
  assert.deepEqual([me.status, note.status], [200, 201])
}

test('isolated bearer mint 6s after the last shared 2xx: single_session, header escrow, no loop, zero quarantine', async t => {
  const app = await rotatingBearerApp(t, 'single')
  const p = loginBearerPersona(await app.login())
  const custody = new PersonaAuthCustody()
  const w = wireHost(app.origin, p)
  await warmShared(app, custody, p, w)

  // Isolated sibling login 6s after the last shared 2xx: the server revokes the shared bearer.
  w.set(16_000)
  const sharedBefore = currentHeaders(p)
  const minted = await app.login()
  const sibling = {
    mintedHeaders: { Authorization: `Bearer ${minted}` },
    sharedHeaders: sharedBefore,
  }
  await custody.probeSessionConcurrency(
    { runKey: RUN, handle: 'm', persona: p },
    16_000,
    w.host,
    sibling,
  )

  const classified = w.detail('broker.persona_session_concurrency_classified')
  assert.equal(classified?.mode, 'single_session', 'no 5s shared-2xx cliff')
  assert.equal(classified?.lastOkAgeMs, 6_000)
  assert.equal(w.detail('broker.persona_auth.cookie_escrow_adopted')?.carrier, 'header')
  assert.deepEqual(
    currentHeaders(p),
    { Authorization: `Bearer ${minted}` },
    'bearer escrow adopted',
  )
  const live = await fetch(`${app.origin}/api/me`, { headers: currentHeaders(p) })
  assert.equal(live.status, 200, 'the shared persona rides the sibling session (not evicted)')

  // A shared 401 sent before the escrow heal retries with the adopted token: no re-login, no death, no quarantine.
  let relogins = 0
  const reauth: PersonaReauth = {
    kind: 'remint',
    mint: async () => ((relogins += 1), { secret: await app.login() }),
  }
  w.set(16_200)
  const raced = exchange(p, app.origin, { template: '/api/feed', status: 401, startedAt: 15_900 })
  const recovered = await custody.recover(
    ...([raced, 'http_401', sharedBefore, reauth, false, noJarClear, w.host] as const),
  )
  assert.deepEqual(recovered, {
    ...{ kind: 'recovered', rebuilt: { Authorization: `Bearer ${minted}` }, credential: 'current' },
  })
  assert.equal(relogins, 0, 'no shared re-login (no ping-pong eviction / 429 storm)')
  assert.equal(app.logins(), 2, 'exactly the shared + the one isolated login')
  assert.ok(!w.kinds().includes('broker.session_self_brick_quarantined'), 'zero quarantine')
  assert.equal(custody.selfBrickDenial(SHARED, 'POST', '/api/note'), null)
  assert.ok(!w.kinds().includes('broker.persona_auth.degraded'))
  custody.disposeRun(RUN)
})

test('a later sibling mint of a classified single-session persona escrows again (no re-probe, no shared re-login)', async t => {
  const app = await rotatingBearerApp(t, 'single')
  const p = loginBearerPersona(await app.login())
  const custody = new PersonaAuthCustody()
  const w = wireHost(app.origin, p)
  await warmShared(app, custody, p, w)
  const x = { runKey: RUN, handle: 'm', persona: p }
  for (const at of [16_000, 40_000]) {
    w.set(at)
    const sharedHeaders = currentHeaders(p)
    const minted = await app.login()
    const sibling = { mintedHeaders: { authorization: `Bearer ${minted}` }, sharedHeaders }
    await custody.probeSessionConcurrency(x, at, w.host, sibling)
    assert.deepEqual(currentHeaders(p), { Authorization: `Bearer ${minted}` })
  }
  const classified = w.kinds().filter(k => k === 'broker.persona_session_concurrency_classified')
  assert.equal(classified.length, 1, 'classified once per persona')
  assert.equal(w.kinds().filter(k => k === 'broker.persona_auth.cookie_escrow_adopted').length, 2)
  assert.equal(
    app.logins(),
    3,
    'shared login + two isolated logins; the shared persona never re-logs in',
  )
  custody.disposeRun(RUN)
})

test('a sibling login that yields no credential to escrow: the eviction is classified and the death never quarantines', async t => {
  const app = await rotatingBearerApp(t, 'single')
  const p = loginBearerPersona(await app.login())
  const custody = new PersonaAuthCustody()
  const w = wireHost(app.origin, p)
  await warmShared(app, custody, p, w)
  w.set(16_000)
  await app.login()
  await custody.probeSessionConcurrency(
    { runKey: RUN, handle: 'm', persona: p },
    16_000,
    w.host,
    { mintedHeaders: null, sharedHeaders: currentHeaders(p) },
  )
  assert.equal(w.detail('broker.persona_session_concurrency_classified')?.mode, 'single_session')
  w.set(16_300)
  const dead = exchange(p, app.origin, { template: '/api/me', status: 401, startedAt: 16_250 })
  const reauth: PersonaReauth = {
    kind: 'remint',
    mint: async () => ({ secret: await app.login() }),
  }
  const recovered = await custody.recover(
    dead,
    'http_401',
    currentHeaders(p),
    reauth,
    false,
    noJarClear,
    w.host,
  )
  assert.equal(recovered.kind === 'recovered', true)
  assert.ok(w.kinds().includes('broker.persona_session_evicted_by_sibling_mint'))
  assert.ok(!w.kinds().includes('broker.session_self_brick_quarantined'), 'zero quarantine')
  assert.equal(custody.selfBrickDenial(SHARED, 'POST', '/api/note'), null)
  custody.disposeRun(RUN)
})

test('a concurrent-session bearer app 6s later is classified concurrent and keeps its own shared token', async t => {
  const app = await rotatingBearerApp(t, 'concurrent')
  const first = await app.login()
  const p = loginBearerPersona(first)
  const custody = new PersonaAuthCustody()
  const w = wireHost(app.origin, p)
  await warmShared(app, custody, p, w)
  w.set(16_000)
  const minted = await app.login()
  const sibling = {
    mintedHeaders: { Authorization: `Bearer ${minted}` },
    sharedHeaders: currentHeaders(p),
  }
  await custody.probeSessionConcurrency(
    { runKey: RUN, handle: 'm', persona: p },
    16_000,
    w.host,
    sibling,
  )
  assert.equal(w.detail('broker.persona_session_concurrency_classified')?.mode, 'concurrent')
  assert.ok(!w.kinds().includes('broker.persona_auth.cookie_escrow_adopted'))
  assert.deepEqual(currentHeaders(p), { Authorization: `Bearer ${first}` })
  custody.disposeRun(RUN)
})

test('a shared session never known-live before the mint is not classified (no probe)', async t => {
  const app = await rotatingBearerApp(t, 'single')
  const p = loginBearerPersona(await app.login())
  const custody = new PersonaAuthCustody()
  const w = wireHost(app.origin, p)
  await app.login()
  const sibling = {
    mintedHeaders: { Authorization: 'Bearer tok-2' },
    sharedHeaders: currentHeaders(p),
  }
  await custody.probeSessionConcurrency(
    { runKey: RUN, handle: 'm', persona: p },
    16_000,
    w.host,
    sibling,
  )
  assert.equal(w.probes(), 0)
  assert.ok(!w.kinds().includes('broker.persona_session_concurrency_classified'))
  custody.disposeRun(RUN)
})

test('siblingMintedCredential: carrier header match, bearer unwrapping, cookie passthrough', () => {
  const header = (h: string, bearer: boolean) =>
    ({ kind: 'header', header: h, bearer, current: 'old', adopt: () => {} }) as const
  assert.equal(
    siblingMintedCredential(header('Authorization', true), { authorization: 'Bearer t2' }),
    't2',
  )
  assert.equal(
    siblingMintedCredential(header('Authorization', true), { Authorization: 'Basic eA==' }),
    null,
  )
  assert.equal(
    siblingMintedCredential(header('X-Auth-Token', false), { 'x-auth-token': ' k2 ' }),
    'k2',
  )
  assert.equal(
    siblingMintedCredential(header('X-Auth-Token', false), { Authorization: 'Bearer t2' }),
    null,
  )
  const cookie = {
    kind: 'cookie',
    header: 'Cookie',
    bearer: false,
    current: 'a=1',
    adopt: () => {},
  } as const
  assert.equal(siblingMintedCredential(cookie, { cookie: 'a=2; b=3' }), 'a=2; b=3')
})
