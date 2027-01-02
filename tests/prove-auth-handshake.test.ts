/**
 * C92 M6 auth-handshake leaf (behind `user.loginAs`): `persona_login` generations (`<persona>#g<n>`, run-HMAC credential fingerprint,
 * live counter; no login starts or mints once the caller's signal aborts or the session is disposed) across cookie / Bearer / custom-header sessions; `external_flow` across cookie,
 * Bearer and custom-header handshakes with origin-scoped jars, IdP-signed `sub` attribution only for unverified email
 * on a multi-tenant run, and fail-closed alias / unsigned / scope rejections; `kovo.secret` header/body-only,
 * login-origin-only substitution with response masking. Hermetic in-memory wire, `$0`, <1s.
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { describe, it } from 'node:test'
import type { HeaderBag } from '../src/server/core/http/header-read.ts'
import type {
  RoundlessHttpRequest,
  RuntimeHttpResponse,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { WireBindingHmac } from '../src/server/boundary/transport/wire-auth-atoms.ts'
import {
  AUTH_HANDSHAKE_MINTED_GENERATION_COUNTER,
  type AuthHandshakePort,
  type AuthHandshakeResult,
  kovoSecretPlaceholder,
  openAuthHandshakeSession,
  runProveAuthHandshake as runUnderSignal,
} from '../src/server/verify/coding-prove/prove-auth-handshake.ts'
import { brokerSessionJarWire } from './helpers/broker-session-jar-wire.ts'

/** A live (never-aborting) round caller signal: the abort tests pass their own to `runUnderSignal`. */
const runProveAuthHandshake = (
  session: ReturnType<typeof openAuthHandshakeSession>,
  raw: unknown,
): Promise<AuthHandshakeResult> => runUnderSignal(session, raw, new AbortController().signal)

const TARGET = 'http://127.0.0.1:41001'
// Another host, not another port: cookies are port-blind (RFC 6265 §8.5), so a same-host IdP's cookie reaches the target.
const IDP = 'http://localhost:41002'
const SAME_HOST_IDP = 'http://127.0.0.1:41002'
const ROGUE = 'http://127.0.0.1:41999'
const PASSWORD = 'vault-pw-0f3a9c1e7b'

type Route = (req: RoundlessHttpRequest, url: URL) => RuntimeHttpResponse

const res = (
  status: number,
  headers: Record<string, string> = {},
  body = '',
): RuntimeHttpResponse => ({
  status,
  headers,
  body,
})

const b64 = (v: object | string): string =>
  Buffer.from(typeof v === 'string' ? v : JSON.stringify(v)).toString('base64url')

function idToken(claims: object, alg = 'RS256'): string {
  return `${b64({ alg, kid: 'k1' })}.${b64(claims)}.${alg === 'none' ? '' : b64('sig-bytes-xyz')}`
}

interface Harness {
  readonly port: AuthHandshakePort
  readonly counters: Map<string, number>
  readonly sent: { jarKey: string; req: RoundlessHttpRequest }[]
  readonly loginCalls: Map<string, number>
  /** The run-scoped generation ordinal allocator's state (`RunLedger.nextHandshakeGenerationOrdinal`). */
  readonly ordinals: Map<string, number>
  /** Every jar key a login was installed into, in call order. */
  readonly jarKeys: string[]
}

/** The one canonical port factory: routes keyed by `METHOD origin+path`, persona logins scripted per persona. */
function harness(opts: {
  routes?: Record<string, Route>
  logins?: Record<string, (n: number) => HeaderBag | null>
  tenants?: readonly (string | null)[]
  /** The run's one allowed IdP origin (default `IDP`, on another host than the target). */
  idp?: string
  /** Runs inside the n-th upstream login of `persona` (before it settles) with the signal the handshake passed. */
  onLogin?: (persona: string, n: number, signal: AbortSignal) => void
  /** Shared run-scoped allocator state (two rounds' harnesses on one run share it). */
  ordinals?: Map<string, number>
  /** Port namespace (the round's `state.session`). */
  jarNamespace?: string
}): Harness {
  const counters = new Map<string, number>()
  const sent: { jarKey: string; req: RoundlessHttpRequest }[] = []
  const loginCalls = new Map<string, number>()
  const jarKeys: string[] = []
  const ordinals = opts.ordinals ?? new Map<string, number>()
  const key = Buffer.from('run-key')
  const wire = brokerSessionJarWire()
  const port: AuthHandshakePort = {
    targetOrigin: TARGET,
    allowedOrigins: new Set([opts.idp ?? IDP]),
    jarNamespace: opts.jarNamespace ?? 'r1:7',
    declaredPersonas: () => (opts.tenants ?? ['t-a', 't-b']).map(tenant => ({ tenant })),
    send: async (jarKey, req) => {
      sent.push({ jarKey, req })
      const url = new URL(req.url)
      const route = opts.routes?.[`${req.method} ${url.origin}${url.pathname}`]
      // The broker's session jar of `jarKey` carries every cookie (the flow never sets one itself).
      const response = route ? route(wire.attach(jarKey, req), url) : res(404)
      wire.record(jarKey, req.url, response)
      return response
    },
    loginPersona: async (persona, jarKey, signal) => {
      const n = loginCalls.get(persona) ?? 0
      loginCalls.set(persona, n + 1)
      opts.onLogin?.(persona, n, signal)
      jarKeys.push(jarKey)
      await Promise.resolve() // settle asynchronously: concurrent logins interleave around the await
      const headers = opts.logins?.[persona]?.(n) ?? null
      const livenessExchange = {
        anonControl: { exchangeId: `anon-${n}`, status: 401 },
        minted: { exchangeId: `own-${n}`, status: headers === null ? 401 : 200 },
      }
      return headers === null
        ? { kind: 'wire_auth_denied', status: 401, exchange: livenessExchange }
        : { kind: 'minted', headers, livenessExchange }
    },
    stepUpFactorCode: () => null,
    personaLoginOrigins: persona => new Set(persona === 'alice' ? [IDP] : []),
    vaultSecret: (persona, slot) => (persona === 'alice' && slot === 'password' ? PASSWORD : null),
    bindWireValue: v => createHmac('sha256', key).update(v).digest('hex') as WireBindingHmac,
    onCounter: (name, n = 1) => counters.set(name, (counters.get(name) ?? 0) + n),
    now: () => 1_700_000_000_000,
    nextGenerationOrdinal: persona => {
      const ordinal = ordinals.get(persona) ?? 0
      ordinals.set(persona, ordinal + 1)
      return ordinal
    },
  }
  return { port, counters, sent, loginCalls, ordinals, jarKeys }
}

function okExternal(r: AuthHandshakeResult) {
  assert.equal(r.ok, true, JSON.stringify(r))
  assert.ok(r.ok && r.mode === 'external_flow')
  return r
}

describe('persona_login', () => {
  for (const [carrier, mint] of [
    ['cookie', (n: number) => ({ cookie: `sid=session-cookie-value-${n}` })],
    ['bearer', (n: number) => ({ authorization: `Bearer bearer-token-value-${n}` })],
    ['custom header', (n: number) => ({ 'x-api-session': `custom-session-${n}` })],
  ] as const) {
    it(`loginRepeat mints distinct g0/g1 generations over a ${carrier} session`, async () => {
      const h = harness({ logins: { alice: mint } })
      const session = openAuthHandshakeSession(h.port)
      const r = await runProveAuthHandshake(session, {
        mode: 'persona_login',
        persona: 'alice',
        repeat: 2,
      })
      assert.ok(r.ok && r.mode === 'persona_login')
      assert.deepEqual(
        r.generations.map(g => g.generation),
        ['alice#g0', 'alice#g1'],
      )
      assert.notEqual(
        r.generations[0]!.mintedCredentialFingerprint,
        r.generations[1]!.mintedCredentialFingerprint,
      )
      assert.equal(h.counters.get(AUTH_HANDSHAKE_MINTED_GENERATION_COUNTER), 2)
      assert.ok(!JSON.stringify(r).includes('value-0') && !JSON.stringify(r).includes('session-0'))
      const again = await runProveAuthHandshake(session, {
        mode: 'persona_login',
        persona: 'alice',
      })
      assert.ok(again.ok && again.mode === 'persona_login')
      assert.equal(again.generations[0]!.generation, 'alice#g2')
      session.dispose()
      // The ordinal allocator is run-scoped: a released round session never rewinds it.
      assert.equal(h.ordinals.get('alice'), 3)
    })
  }

  it('fails closed on a rejected login or a login that minted no credential', async () => {
    const h = harness({ logins: { bob: n => (n === 0 ? { 'content-type': 'text/html' } : null) } })
    const session = openAuthHandshakeSession(h.port)
    const empty = await runProveAuthHandshake(session, { mode: 'persona_login', persona: 'bob' })
    assert.deepEqual([empty.ok, !empty.ok && empty.reason], [false, 'no_session_established'])
    const rejected = await runProveAuthHandshake(session, { mode: 'persona_login', persona: 'bob' })
    assert.deepEqual([rejected.ok, !rejected.ok && rejected.reason], [false, 'login_rejected'])
    assert.equal(h.counters.get(AUTH_HANDSHAKE_MINTED_GENERATION_COUNTER), undefined)
  })

  const loopMint = { alice: (n: number) => ({ cookie: `sid=loop-session-cookie-value-${n}` }) }

  it('a round abort mid-loop stops further upstream logins and mints no generation', async () => {
    const round = new AbortController()
    const h = harness({
      logins: loopMint,
      onLogin: (_persona, n) => {
        if (n === 1) round.abort(new Error('round deadline'))
      },
    })
    const session = openAuthHandshakeSession(h.port)
    await assert.rejects(
      runUnderSignal(
        session,
        { mode: 'persona_login', persona: 'alice', repeat: 50 },
        round.signal,
      ),
      /round deadline/,
    )
    // The login in flight at abort settles, but neither it nor any later login mints a generation.
    assert.equal(h.loginCalls.get('alice'), 2)
    assert.equal(h.counters.get(AUTH_HANDSHAKE_MINTED_GENERATION_COUNTER), 1)
    // Both started logins consumed an ordinal (allocated before the await); the aborted one minted nothing.
    assert.equal(h.ordinals.get('alice'), 2)
    // An already-aborted caller never reaches the upstream login at all.
    await assert.rejects(
      runUnderSignal(session, { mode: 'persona_login', persona: 'alice' }, round.signal),
    )
    assert.equal(h.loginCalls.get('alice'), 2)
  })

  it('a session disposed mid-loop (round teardown) aborts the login loop', async () => {
    let session: ReturnType<typeof openAuthHandshakeSession> | undefined
    let seen: AbortSignal | undefined
    const h = harness({
      logins: loopMint,
      onLogin: (_persona, n, signal) => {
        seen = signal
        if (n === 0) session?.dispose()
      },
    })
    session = openAuthHandshakeSession(h.port)
    await assert.rejects(
      runProveAuthHandshake(session, { mode: 'persona_login', persona: 'alice', repeat: 5 }),
      /session disposed/,
    )
    assert.equal(h.loginCalls.get('alice'), 1)
    assert.equal(seen?.aborted, true, 'the port login sees the teardown as an abort')
    assert.equal(h.counters.get(AUTH_HANDSHAKE_MINTED_GENERATION_COUNTER), undefined)
  })

  it('concurrent logins in one round get disjoint generation ids and jars', async () => {
    const h = harness({ logins: { alice: n => ({ cookie: `sid=concurrent-cookie-value-${n}` }) } })
    const session = openAuthHandshakeSession(h.port)
    const [a, b] = await Promise.all([
      runProveAuthHandshake(session, { mode: 'persona_login', persona: 'alice' }),
      runProveAuthHandshake(session, { mode: 'persona_login', persona: 'alice' }),
    ])
    assert.ok(a.ok && a.mode === 'persona_login' && b.ok && b.mode === 'persona_login')
    const ids = [a.generations[0]!.generation, b.generations[0]!.generation]
    assert.deepEqual([...ids].sort(), ['alice#g0', 'alice#g1'])
    assert.equal(new Set(h.jarKeys).size, 2)
    assert.equal(session.jars.size, 2)
  })

  it('two rounds on one run allocate from the run-scoped counter (no shared <p>#g0)', async () => {
    const run = new Map<string, number>()
    const mint = { alice: (n: number) => ({ cookie: `sid=two-round-cookie-value-${n}` }) }
    const r1 = harness({ logins: mint, ordinals: run, jarNamespace: 'r1:1' })
    const r2 = harness({ logins: mint, ordinals: run, jarNamespace: 'r2:1' })
    const [a, b] = await Promise.all([
      runProveAuthHandshake(openAuthHandshakeSession(r1.port), {
        mode: 'persona_login',
        persona: 'alice',
      }),
      runProveAuthHandshake(openAuthHandshakeSession(r2.port), {
        mode: 'persona_login',
        persona: 'alice',
      }),
    ])
    assert.ok(a.ok && a.mode === 'persona_login' && b.ok && b.mode === 'persona_login')
    assert.deepEqual(
      [a.generations[0]!.generation, b.generations[0]!.generation],
      ['alice#g0', 'alice#g1'],
    )
  })
})

describe('external_flow', () => {
  it('cookie SSO redirect chain: target cookie stays on the target origin and is masked', async () => {
    const h = harness({
      routes: {
        [`GET ${TARGET}/login`]: () => res(302, { location: `${IDP}/authorize?state=s1` }),
        [`GET ${IDP}/authorize`]: req => {
          assert.equal(req.headers?.['cookie'], undefined, 'no target cookie leaks to the IdP')
          return res(302, { location: `${TARGET}/callback?code=c1` })
        },
        [`GET ${TARGET}/callback`]: () =>
          res(302, { location: '/home', 'set-cookie': 'sid=target-sid-77aa; Path=/; HttpOnly' }),
        [`GET ${TARGET}/home`]: req => res(200, {}, `welcome ${req.headers?.['cookie'] ?? ''}`),
      },
    })
    const session = openAuthHandshakeSession(h.port)
    const r = okExternal(
      await runProveAuthHandshake(session, {
        mode: 'external_flow',
        label: 'sso',
        steps: [{ request: { method: 'GET', url: '/login' }, capture: { kind: 'set_cookie' } }],
      }),
    )
    assert.equal(r.principal, null)
    assert.equal(r.hops.at(-1)!.status, 200)
    assert.ok(!JSON.stringify(r).includes('target-sid-77aa'))
  })

  const tokenFlow = (claims: object, alg?: string) =>
    harness({
      routes: {
        [`POST ${IDP}/token`]: req =>
          res(
            200,
            { 'content-type': 'application/json' },
            JSON.stringify({
              access_token: 'opaque-access-token-123',
              id_token: idToken(claims, alg),
              echo: req.body,
            }),
          ),
        [`GET ${TARGET}/me`]: req =>
          req.headers?.['authorization'] === 'Bearer opaque-access-token-123' ||
          req.headers?.['x-session'] === 'opaque-access-token-123'
            ? res(200, {}, 'ok')
            : res(401),
      },
    })

  const tokenSpec = (session: ReturnType<typeof openAuthHandshakeSession>, carrier: object) => ({
    mode: 'external_flow',
    label: 'oidc',
    steps: [
      {
        request: {
          method: 'POST',
          url: `${IDP}/token`,
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ password: kovoSecretPlaceholder(session, 'alice', 'password') }),
        },
        capture: [
          { kind: 'json_leaf', path: ['access_token'], carrier },
          { kind: 'id_token', path: ['id_token'] },
        ],
      },
      { request: { method: 'GET', url: '/me' } },
    ],
  })

  for (const [name, carrier] of [
    ['bearer', { kind: 'bearer' }],
    ['custom header', { kind: 'header', name: 'X-Session' }],
  ] as const) {
    it(`${name} token flow attributes an unverified-email IdP sub on a multi-tenant run`, async () => {
      const h = tokenFlow({ sub: 'ext-9', email: 'a@t-a.test', email_verified: false })
      const session = openAuthHandshakeSession(h.port)
      const r = okExternal(await runProveAuthHandshake(session, tokenSpec(session, carrier)))
      assert.equal(r.principal, `external:${IDP}#ext-9`)
      assert.equal(r.hops.at(-1)!.status, 200, 'captured credential rides the target hop')
      const visible = JSON.stringify(r)
      assert.ok(!visible.includes(PASSWORD), 'vault secret echo masked')
      assert.ok(!visible.includes('opaque-access-token-123'), 'captured token masked')
      const idpSend = h.sent.find(s => s.req.url.startsWith(IDP))!
      assert.equal(idpSend.req.headers?.['authorization'], undefined)
      assert.equal(idpSend.req.headers?.['x-session'], undefined)
    })
  }

  it('verified email or a single-tenant run stays tenant-unattributed', async () => {
    const verified = tokenFlow({ sub: 'ext-9', email_verified: true })
    const s1 = openAuthHandshakeSession(verified.port)
    assert.equal(
      okExternal(await runProveAuthHandshake(s1, tokenSpec(s1, { kind: 'bearer' }))).principal,
      null,
    )
    const single = tokenFlow({ sub: 'ext-9', email_verified: false })
    const solo = harness({ routes: {}, tenants: ['t-a'] })
    const s2 = openAuthHandshakeSession({
      ...single.port,
      declaredPersonas: solo.port.declaredPersonas,
    })
    assert.equal(
      okExternal(await runProveAuthHandshake(s2, tokenSpec(s2, { kind: 'bearer' }))).principal,
      null,
    )
  })

  it('rejects unverified-email sub aliasing a declared tenant and never trusts the email claim', async () => {
    const alias = tokenFlow({ sub: 't-a', email: 'owner@t-b.test', email_verified: false })
    const s1 = openAuthHandshakeSession(alias.port)
    const r = await runProveAuthHandshake(s1, tokenSpec(s1, { kind: 'bearer' }))
    assert.deepEqual([r.ok, !r.ok && r.reason], [false, 'principal_alias_rejected'])
    const byEmail = tokenFlow({ sub: 'ext-1', email: 't-b', email_verified: false })
    const s2 = openAuthHandshakeSession(byEmail.port)
    const p = okExternal(
      await runProveAuthHandshake(s2, tokenSpec(s2, { kind: 'bearer' })),
    ).principal
    assert.equal(p, `external:${IDP}#ext-1`)
  })

  /** Redirect SSO: target /login -> IdP /authorize (IdP session cookie) -> target /callback; IdP /session -> id_token. */
  const ssoRoutes: Record<string, Route> = {
    [`GET ${TARGET}/login`]: (_req, url) => {
      const to = new URL(`${IDP}/authorize`)
      to.searchParams.set('subject', url.searchParams.get('subject') ?? '')
      to.searchParams.set('redirect_uri', `${TARGET}/callback`)
      return res(302, { location: to.href })
    },
    [`GET ${IDP}/authorize`]: (_req, url) => {
      const subject = url.searchParams.get('subject') ?? ''
      const to = new URL(url.searchParams.get('redirect_uri') ?? '')
      to.searchParams.set('code', `code-${subject}`)
      return res(302, { location: to.href, 'set-cookie': `idp_sid=idp-${subject}; Path=/` })
    },
    [`GET ${TARGET}/callback`]: (_req, url) =>
      res(302, { location: '/home', 'set-cookie': `sid=sid-${url.searchParams.get('code')}` }),
    [`GET ${TARGET}/home`]: () => res(200, {}, 'home'),
    [`POST ${TARGET}/login`]: () => res(200, { 'set-cookie': 'sid=password-session-41' }),
    [`GET ${IDP}/shadow`]: () =>
      res(200, { 'set-cookie': 'idp_sid=idp-unverified; Path=/session' }),
    [`GET ${IDP}/device`]: () => res(200, { 'set-cookie': 'device=idp-device-61; Path=/' }),
    [`GET ${IDP}/session`]: req => {
      const subject = /idp_sid=idp-(\w+)/.exec(req.headers?.['cookie'] ?? '')?.[1] ?? ''
      const claims = {
        verified: { sub: 'ext-v', email_verified: true },
        unverified: { sub: 'ext-u', email_verified: false },
      }[subject]
      return claims ? res(200, {}, JSON.stringify({ id_token: idToken(claims) })) : res(401)
    },
  }
  const signIn = (subject: string) => ({
    request: { method: 'GET', url: `/login?subject=${subject}` },
    capture: { kind: 'set_cookie' },
  })
  const sessionRead = (url = `${IDP}/session`, headers?: Record<string, string>) => ({
    request: { method: 'GET', url, ...(headers === undefined ? {} : { headers }) },
    capture: { kind: 'id_token', path: ['id_token'] },
  })
  const ssoPrincipal = async (steps: readonly object[]) => {
    const session = openAuthHandshakeSession(harness({ routes: ssoRoutes }).port)
    const spec = { mode: 'external_flow', label: 'sso', steps }
    return okExternal(await runProveAuthHandshake(session, spec)).principal
  }

  it('redirect sign-in attributes the id_token of the IdP session that drove the callback', async () => {
    assert.equal(await ssoPrincipal([signIn('unverified'), sessionRead()]), `external:${IDP}#ext-u`)
  })

  it('an earlier IdP device cookie riding the session read keeps the sign-in attributed', async () => {
    const device = {
      request: { method: 'GET', url: `${IDP}/device` },
      capture: { kind: 'set_cookie' },
    }
    const steps = [device, signIn('unverified'), sessionRead()]
    assert.equal(await ssoPrincipal(steps), `external:${IDP}#ext-u`)
  })

  for (const [name, steps] of [
    [
      'an earlier Path-scoped IdP cookie shadowing the session read',
      [
        { request: { method: 'GET', url: `${IDP}/shadow` }, capture: { kind: 'set_cookie' } },
        signIn('verified'),
        sessionRead(),
      ],
    ],
    // pmr-26ee467740ab: verified sign-in, then a separate unverified subject's IdP session read.
    [
      'an id_token from a second IdP authorization',
      [
        signIn('verified'),
        sessionRead(
          `${IDP}/authorize?subject=unverified&redirect_uri=${encodeURIComponent(`${IDP}/session`)}`,
        ),
      ],
    ],
    [
      'a target credential minted outside the sign-in chain',
      [
        signIn('unverified'),
        sessionRead(),
        { request: { method: 'POST', url: '/login' }, capture: { kind: 'set_cookie' } },
      ],
    ],
    [
      'script bytes on the session read',
      [signIn('unverified'), sessionRead(`${IDP}/session`, { 'x-probe': '1' })],
    ],
    ['a second id_token', [signIn('unverified'), sessionRead(), sessionRead()]],
    ['a second IdP -> target sign-in', [signIn('verified'), signIn('unverified'), sessionRead()]],
  ] as const) {
    it(`leaves the flow tenant-unattributed on ${name}`, async () => {
      assert.equal(await ssoPrincipal(steps), null)
    })
  }

  describe('same-host IdP (another port): its cookies reach the target', () => {
    const idp = SAME_HOST_IDP
    const cookieOf = (req: RoundlessHttpRequest, name: string): string | undefined =>
      (req.headers?.['cookie'] ?? '')
        .split('; ')
        .find(pair => pair.startsWith(`${name}=`))
        ?.slice(name.length + 1)
    /** `rotates`: the IdP session read re-issues `idp_sid`, so the read hop itself sets a target-reaching cookie. */
    type Rotation = 'no' | 'root' | 'narrow'
    const routes = (rotates: Rotation, readSubs: string[]): Record<string, Route> => ({
      ...ssoRoutes,
      [`GET ${TARGET}/login`]: (_req, url) => {
        const to = new URL(`${idp}/authorize`)
        to.searchParams.set('subject', url.searchParams.get('subject') ?? '')
        to.searchParams.set('redirect_uri', `${TARGET}/callback`)
        return res(302, { location: to.href })
      },
      [`GET ${TARGET}/prefs`]: () => res(200, { 'set-cookie': 'prefs=target-prefs-value-17' }),
      [`GET ${idp}/authorize`]: ssoRoutes[`GET ${IDP}/authorize`]!,
      [`GET ${idp}/shadow`]: () =>
        res(200, { 'set-cookie': 'idp_sid=idp-unverified; Path=/session' }),
      [`GET ${idp}/shadow-strict`]: () =>
        res(200, { 'set-cookie': 'idp_sid=idp-unverified; Path=/session; SameSite=Strict' }),
      // Another cookie name, which the sign-in never writes.
      [`GET ${idp}/shadow-other`]: () =>
        res(200, { 'set-cookie': 'alt_sid=idp-unverified; Path=/' }),
      [`GET ${idp}/session`]: req => {
        const alt = cookieOf(req, 'alt_sid')
        const verified = (alt ?? cookieOf(req, 'idp_sid')) === 'idp-verified'
        const claims = verified
          ? { sub: 'ext-v', email_verified: true }
          : { sub: 'ext-u', email_verified: false }
        readSubs.push(claims.sub)
        // Rotates the answering cookie in its own slot, so a shadow's old value leaves the jar.
        const name = alt === undefined ? 'idp_sid' : 'alt_sid'
        const path = rotates === 'narrow' ? '/session' : '/'
        const rotated = { 'set-cookie': `${name}=idp-rotated-session-23; Path=${path}` }
        return res(
          200,
          rotates !== 'no' ? rotated : {},
          JSON.stringify({ id_token: idToken(claims) }),
        )
      },
    })
    const principalOf = async (steps: readonly object[], rotates: Rotation = 'no') => {
      const readSubs: string[] = []
      const h = harness({ routes: routes(rotates, readSubs), idp })
      const session = openAuthHandshakeSession(h.port)
      const spec = { mode: 'external_flow', label: 'sso', steps }
      const { principal } = okExternal(await runProveAuthHandshake(session, spec))
      return { principal, readSubs }
    }
    const read = sessionRead(`${idp}/session`)
    const setsCookie = (method: string, url: string) => ({
      request: { method, url },
      capture: { kind: 'set_cookie' },
    })

    for (const rotates of ['no', 'root'] as const) {
      it(`attributes an unverified-email sign-in (session read rotates: ${rotates})`, async () => {
        const { principal } = await principalOf([signIn('unverified'), read], rotates)
        assert.equal(principal, `external:${idp}#ext-u`)
      })
    }

    it('attributes a token endpoint that sets its own session cookie', async () => {
      const h = harness({
        idp,
        routes: {
          [`POST ${idp}/token`]: () =>
            res(
              200,
              { 'set-cookie': 'idp_sid=idp-token-session-29; Path=/' },
              JSON.stringify({
                access_token: 'opaque-access-token-123',
                id_token: idToken({ sub: 'ext-u', email_verified: false }),
              }),
            ),
        },
      })
      const session = openAuthHandshakeSession(h.port)
      const token = {
        request: { method: 'POST', url: `${idp}/token` },
        capture: [
          { kind: 'json_leaf', path: ['access_token'], carrier: { kind: 'bearer' } },
          { kind: 'id_token', path: ['id_token'] },
        ],
      }
      const spec = { mode: 'external_flow', label: 'oidc', steps: [token] }
      const { principal } = okExternal(await runProveAuthHandshake(session, spec))
      assert.equal(principal, `external:${idp}#ext-u`)
    })

    const reauthorize = `${idp}/authorize?subject=unverified&redirect_uri=${encodeURIComponent(`${idp}/session`)}`
    for (const [name, steps, rotates] of [
      ['a verified email', [signIn('verified'), read], 'no'],
      // The rotating read re-binds every IdP cookie: only the next-IdP-hop check rejects this one.
      [
        'a second IdP authorization before the read',
        [signIn('verified'), setsCookie('GET', reauthorize), read],
        'root',
      ],
      [
        'a target cookie set before the sign-in',
        [setsCookie('GET', '/prefs'), signIn('unverified'), read],
        'no',
      ],
      [
        'a target cookie set after the sign-in',
        [signIn('unverified'), setsCookie('POST', '/login'), read],
        'no',
      ],
    ] as const) {
      it(`leaves the flow tenant-unattributed on ${name}`, async () => {
        assert.equal((await principalOf(steps, rotates)).principal, null)
      })
    }

    it('leaves the flow unattributed when an earlier Path-scoped IdP cookie shadows the session read', async () => {
      const shadow = setsCookie('GET', `${idp}/shadow`)
      const { principal, readSubs } = await principalOf([shadow, signIn('verified'), read])
      assert.deepEqual(readSubs, ['ext-u'], 'the shadow cookie answered the read, not the sign-in')
      assert.equal(principal, null)
    })

    // pmr-5f63fb4f5309: the read re-issues the shadow cookie in its own slot, so no unbound value is left behind.
    for (const [route, rotates] of [
      ['shadow', 'narrow'],
      ['shadow-strict', 'narrow'],
      ['shadow-other', 'root'],
    ] as const) {
      it(`leaves the flow unattributed when the session read rotates the ${route} cookie`, async () => {
        const shadow = setsCookie('GET', `${idp}/${route}`)
        const { principal, readSubs } = await principalOf(
          [shadow, signIn('verified'), read],
          rotates,
        )
        assert.deepEqual(
          readSubs,
          ['ext-u'],
          'the shadow cookie answered the read, not the sign-in',
        )
        assert.equal(principal, null)
      })
    }
  })

  it('fails closed on an unsigned id_token', async () => {
    const h = tokenFlow({ sub: 'ext-9', email_verified: false }, 'none')
    const session = openAuthHandshakeSession(h.port)
    const r = await runProveAuthHandshake(session, tokenSpec(session, { kind: 'bearer' }))
    assert.deepEqual([r.ok, !r.ok && r.reason], [false, 'id_token_unattested'])
  })

  it('fails closed when a declared capture never materializes (absent or duplicate-key leaf)', async () => {
    const h = harness({
      routes: {
        [`POST ${IDP}/token`]: () =>
          res(200, {}, '{"access_token":"tok-first-aaaa","access_token":"tok-last-bbbb"}'),
        [`GET ${TARGET}/login`]: () => res(200, {}, 'no cookie'),
      },
    })
    const session = openAuthHandshakeSession(h.port)
    const dup = await runProveAuthHandshake(session, {
      mode: 'external_flow',
      label: 'dup',
      steps: [
        {
          request: { method: 'POST', url: `${IDP}/token` },
          capture: { kind: 'json_leaf', path: ['access_token'], carrier: { kind: 'bearer' } },
        },
      ],
    })
    assert.deepEqual([dup.ok, !dup.ok && dup.reason], [false, 'capture_missing'])
    const noCookie = await runProveAuthHandshake(session, {
      mode: 'external_flow',
      label: 'nc',
      steps: [{ request: { method: 'GET', url: '/login' }, capture: { kind: 'set_cookie' } }],
    })
    assert.deepEqual([noCookie.ok, !noCookie.ok && noCookie.reason], [false, 'capture_missing'])
  })

  it('fails closed on off-scope steps and redirects', async () => {
    const h = harness({
      routes: { [`GET ${TARGET}/login`]: () => res(302, { location: `${ROGUE}/steal` }) },
    })
    const session = openAuthHandshakeSession(h.port)
    const left = await runProveAuthHandshake(session, {
      mode: 'external_flow',
      label: 'x',
      steps: [{ request: { method: 'GET', url: '/login' } }],
    })
    assert.deepEqual([left.ok, !left.ok && left.reason], [false, 'redirect_left_scope'])
    const off = await runProveAuthHandshake(session, {
      mode: 'external_flow',
      label: 'y',
      steps: [{ request: { method: 'GET', url: `${ROGUE}/x` } }],
    })
    assert.deepEqual([off.ok, !off.ok && off.reason], [false, 'step_off_scope'])
    assert.ok(!h.sent.some(s => s.req.url.startsWith(ROGUE)))
  })
})

describe('kovo.secret', () => {
  const flow = (session: ReturnType<typeof openAuthHandshakeSession>, request: object) =>
    runProveAuthHandshake(session, { mode: 'external_flow', label: 's', steps: [{ request }] })

  it('rejects query-string carriers and foreign-origin substitution before any send', async () => {
    const h = harness({ routes: {} })
    const session = openAuthHandshakeSession(h.port)
    const ph = kovoSecretPlaceholder(session, 'alice', 'password')
    const inQuery = await flow(session, { method: 'GET', url: `${IDP}/login?pw=${ph}` })
    assert.deepEqual([inQuery.ok, !inQuery.ok && inQuery.reason], [false, 'secret_in_url'])
    const foreign = await flow(session, {
      method: 'POST',
      url: `${TARGET}/login`,
      body: `pw=${ph}`,
    })
    assert.deepEqual([foreign.ok, !foreign.ok && foreign.reason], [false, 'secret_foreign_origin'])
    const foreignHeader = await flow(session, {
      method: 'GET',
      url: `${TARGET}/x`,
      headers: { 'x-pw': ph },
    })
    assert.deepEqual(
      [foreignHeader.ok, !foreignHeader.ok && foreignHeader.reason],
      [false, 'secret_foreign_origin'],
    )
    assert.equal(h.sent.length, 0)
    assert.throws(() => kovoSecretPlaceholder(session, 'alice', 'otp'), /no vault value/)
    assert.ok(!ph.includes(PASSWORD))
    session.dispose()
    assert.equal(session.placeholders.size, 0)
  })

  it('substitutes a header carrier on the login origin and masks the response echo', async () => {
    const h = harness({
      routes: {
        [`GET ${IDP}/whoami`]: req => res(401, {}, `bad password ${req.headers?.['x-pw']}`),
      },
    })
    const session = openAuthHandshakeSession(h.port)
    const ph = kovoSecretPlaceholder(session, 'alice', 'password')
    const r = await flow(session, { method: 'GET', url: `${IDP}/whoami`, headers: { 'x-pw': ph } })
    assert.equal(h.sent[0]!.req.headers?.['x-pw'], PASSWORD)
    assert.deepEqual([r.ok, !r.ok && r.reason], [false, 'no_session_established'])
    assert.ok(!r.ok && r.hops[0]!.body.includes('[redacted:kovo.secret:alice:password]'))
    assert.ok(!JSON.stringify(r).includes(PASSWORD))
  })
})
