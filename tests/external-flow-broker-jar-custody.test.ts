/**
 * `external_flow` cookie custody rides ONE path: the broker's RFC-6265 session jar of the flow's jar key. The flow never
 * sets a `Cookie` header itself, and the host's attribution ledger replays the broker's own Set-Cookie parser, so
 * `Max-Age=0`, `Domain`, `Path` and `Secure` mean what the wire meant. Clean-twin pin: an IdP-set `Domain` cookie that
 * reaches the target outside the sign-in chain leaves the flow tenant-unattributed (the scope-blind per-origin jar
 * ignored it and attributed). Round pin: a concurrent same-label handshake fails synchronously with zero wire hops
 * (`HostPersonaSlot` `pending` reservation); a same-label retry rides a fresh broker jar, never a failed attempt's.
 * Hermetic in-memory wire, `$0`, <1s.
 */
import assert from 'node:assert/strict'
import { createHmac, randomUUID } from 'node:crypto'
import { describe, it } from 'node:test'
import type { WireBindingHmac } from '../src/server/boundary/transport/wire-auth-atoms.ts'
import type {
  RoundlessHttpRequest,
  RuntimeHttpResponse,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  type AuthHandshakePort,
  type AuthHandshakeResult,
  kovoSecretPlaceholder,
  openAuthHandshakeSession,
  runProveAuthHandshake,
} from '../src/server/verify/coding-prove/prove-auth-handshake.ts'
import { openRoundAuthHandshake } from '../src/server/verify/coding-prove/prove-auth-handshake-round.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { armQuietWindowAtRoundOpen } from '../src/server/verify/coding-prove/prove-quiet-window.ts'
import { brokerSessionJarWire } from './helpers/broker-session-jar-wire.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const TARGET = 'http://app.lab.test'
const IDP = 'http://idp.lab.test'
const PASSWORD = 'vault-pw-5e1d0c3b9a'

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
const idToken = (claims: object): string =>
  `${b64({ alg: 'RS256', kid: 'k1' })}.${b64(claims)}.${b64('sig-bytes-xyz')}`

/** Flow port over a broker-jar wire: `sent` = what the flow handed the broker, `wire` = what the broker sent. */
function flowHarness(routes: Record<string, Route>) {
  const jar = brokerSessionJarWire()
  const sent: RoundlessHttpRequest[] = []
  const wire: RoundlessHttpRequest[] = []
  const key = Buffer.from('run-key')
  const port: AuthHandshakePort = {
    targetOrigin: TARGET,
    allowedOrigins: new Set([IDP]),
    jarNamespace: 'r1:1',
    declaredPersonas: () => [{ tenant: 't-a' }, { tenant: 't-b' }],
    send: async (jarKey, req) => {
      sent.push(req)
      const onWire = jar.attach(jarKey, req)
      wire.push(onWire)
      const url = new URL(req.url)
      const route = routes[`${req.method} ${url.origin}${url.pathname}`]
      const response = route ? route(onWire, url) : res(404)
      jar.record(jarKey, req.url, response)
      return response
    },
    loginPersona: async () => ({ kind: 'mint_fault', fault: 'mint_unbound' }),
    stepUpFactorCode: () => null,
    personaLoginOrigins: persona => new Set(persona === 'alice' ? [IDP] : []),
    vaultSecret: (persona, slot) => (persona === 'alice' && slot === 'password' ? PASSWORD : null),
    bindWireValue: v => createHmac('sha256', key).update(v).digest('hex') as WireBindingHmac,
    onCounter: () => {},
    now: () => 1_700_000_000_000,
    nextGenerationOrdinal: () => 0,
  }
  return { session: openAuthHandshakeSession(port), sent, wire }
}

const run = (session: ReturnType<typeof openAuthHandshakeSession>, steps: readonly object[]) =>
  runProveAuthHandshake(
    session,
    { mode: 'external_flow', label: 'flow', steps },
    new AbortController().signal,
  )

const reasonOf = (r: AuthHandshakeResult) => (r.ok ? 'ok' : r.reason)
const cookieStep = (url: string) => ({
  request: { method: 'GET', url },
  capture: { kind: 'set_cookie' },
})

describe('external_flow rides the broker session jar (RFC-6265)', () => {
  it('never sets a Cookie header itself; the broker jar carries a Path-scoped cookie only where it reaches', async () => {
    const h = flowHarness({
      [`GET ${TARGET}/login`]: () =>
        res(302, { location: '/app/home', 'set-cookie': 'sid=target-sid-path-91; Path=/app' }),
      [`GET ${TARGET}/app/home`]: () => res(302, { location: '/other' }),
      [`GET ${TARGET}/other`]: () => res(200, {}, 'other'),
    })
    const r = await run(h.session, [cookieStep('/login')])
    assert.equal(reasonOf(r), 'ok')
    assert.ok(
      h.sent.every(req => req.headers?.['cookie'] === undefined),
      'the flow sets no Cookie header',
    )
    const cookieAt = (path: string) =>
      h.wire.find(req => new URL(req.url).pathname === path)?.headers?.['cookie']
    assert.equal(cookieAt('/app/home'), 'sid=target-sid-path-91')
    assert.equal(cookieAt('/other'), undefined, 'Path=/app never rides /other')
  })

  it('Max-Age=0 deletes the target session; a deletion on another Path leaves it standing', async () => {
    const cleared = flowHarness({
      [`GET ${TARGET}/login`]: () =>
        res(302, { location: '/logout', 'set-cookie': 'sid=doomed-sid-0042; Path=/' }),
      [`GET ${TARGET}/logout`]: () => res(200, { 'set-cookie': 'sid=; Path=/; Max-Age=0' }),
    })
    assert.equal(
      reasonOf(await run(cleared.session, [cookieStep('/login')])),
      'no_session_established',
    )
    const otherPath = flowHarness({
      [`GET ${TARGET}/login`]: () =>
        res(302, { location: '/logout', 'set-cookie': 'sid=kept-sid-0043; Path=/' }),
      [`GET ${TARGET}/logout`]: () => res(200, { 'set-cookie': 'sid=; Path=/admin; Max-Age=0' }),
    })
    assert.equal(reasonOf(await run(otherPath.session, [cookieStep('/login')])), 'ok')
  })

  it("a same-label retry after a failed attempt never rides the failed attempt's broker jar", async () => {
    const routes: Record<string, Route> = {
      [`GET ${TARGET}/pre`]: () =>
        res(302, {
          location: 'http://rogue.lab.test/x',
          'set-cookie': 'stale=failed-attempt-31; Path=/',
        }),
      [`GET ${TARGET}/login`]: () =>
        res(302, { location: '/home', 'set-cookie': 'sid=fresh-retry-sid-32; Path=/' }),
      [`GET ${TARGET}/home`]: () => res(200, {}, 'home'),
    }
    const h = flowHarness(routes)
    assert.equal(reasonOf(await run(h.session, [cookieStep('/pre')])), 'redirect_left_scope')
    const retry = await run(h.session, [cookieStep('/login')])
    assert.ok(retry.ok && retry.mode === 'external_flow')
    const home = h.wire.findLast(req => new URL(req.url).pathname === '/home')
    assert.equal(
      home?.headers?.['cookie'],
      'sid=fresh-retry-sid-32',
      "the failed attempt's cookie never rides",
    )
    const clean = flowHarness(routes)
    const twin = await run(clean.session, [cookieStep('/login')])
    assert.ok(twin.ok && twin.mode === 'external_flow')
    assert.equal(retry.credentialFingerprint, twin.credentialFingerprint)
  })

  it('a Secure cookie never reaches a plain-http target: no session is established from it', async () => {
    const h = flowHarness({
      [`GET ${TARGET}/login`]: () =>
        res(302, { location: '/home', 'set-cookie': 'sid=secure-sid-77; Secure' }),
      [`GET ${TARGET}/home`]: () => res(200, {}, 'home'),
    })
    assert.equal(reasonOf(await run(h.session, [cookieStep('/login')])), 'no_session_established')
    assert.equal(h.wire.at(-1)?.headers?.['cookie'], undefined)
  })

  /** Token flow: IdP /token returns access_token + signed unverified-email id_token in ONE response. */
  const tokenRoutes = (idpExtraCookie: string | null): Record<string, Route> => ({
    [`POST ${IDP}/token`]: () =>
      res(
        200,
        idpExtraCookie === null ? {} : { 'set-cookie': idpExtraCookie },
        JSON.stringify({
          access_token: 'opaque-access-token-555',
          id_token: idToken({ sub: 'ext-7', email_verified: false }),
        }),
      ),
    [`GET ${TARGET}/me`]: req =>
      req.headers?.['authorization'] === 'Bearer opaque-access-token-555'
        ? res(200, {}, 'me')
        : res(401),
  })
  const tokenSteps = (session: ReturnType<typeof openAuthHandshakeSession>) => [
    {
      request: {
        method: 'POST',
        url: `${IDP}/token`,
        body: JSON.stringify({ password: kovoSecretPlaceholder(session, 'alice', 'password') }),
      },
      capture: [
        { kind: 'json_leaf', path: ['access_token'], carrier: { kind: 'bearer' } },
        { kind: 'id_token', path: ['id_token'] },
      ],
    },
    { request: { method: 'GET', url: '/me' } },
  ]

  it('vulnerable baseline: a token-endpoint flow attributes the IdP-signed sub', async () => {
    const h = flowHarness(tokenRoutes(null))
    const r = await run(h.session, tokenSteps(h.session))
    assert.ok(r.ok && r.mode === 'external_flow', JSON.stringify(r))
    assert.equal(r.principal, `external:${IDP}#ext-7`)
  })

  it('clean twin: an IdP Domain cookie reaching the target outside the sign-in chain leaves it unattributed', async () => {
    const h = flowHarness(tokenRoutes('shared_sid=idp-domain-sid-31; Domain=lab.test; Path=/'))
    const r = await run(h.session, tokenSteps(h.session))
    assert.ok(r.ok && r.mode === 'external_flow', JSON.stringify(r))
    assert.equal(r.principal, null)
    const meHop = h.wire.find(req => req.url === `${TARGET}/me`)
    assert.equal(
      meHop?.headers?.['cookie'],
      'shared_sid=idp-domain-sid-31',
      'the broker jar carried it to the target',
    )
    assert.ok(!JSON.stringify(r).includes('idp-domain-sid-31'), 'masked from the script')
  })

  it('a host-only IdP cookie never reaches the target and never unbinds the attribution', async () => {
    const h = flowHarness(tokenRoutes('idp_only=idp-host-only-sid-32; Path=/'))
    const r = await run(h.session, tokenSteps(h.session))
    assert.ok(r.ok && r.mode === 'external_flow', JSON.stringify(r))
    assert.equal(r.principal, `external:${IDP}#ext-7`)
  })
})

describe('HostPersonaSlot: synchronous same-label reservation', () => {
  function roundHarness() {
    const counters: string[] = []
    const hops: string[] = []
    let releaseFirst: () => void = () => {}
    const firstHopGate = new Promise<void>(r => (releaseFirst = r))
    const core = buildProveHostCore({
      ...proveHostTestPorts(),
      runId: `slot-${randomUUID()}`,
      targetOrigin: TARGET,
      allowedOrigins: [TARGET, IDP],
      onCounter: name => void counters.push(name),
      send: async (_persona, req) => {
        hops.push(req.url)
        if (hops.length === 1) await firstHopGate
        return res(200, { 'set-cookie': `sid=slot-session-${hops.length}-abcdef; Path=/` })
      },
      endSession: () => {},
      personas: attestedPersonas([
        { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      ]),
    })
    let seq = 0
    const openRound = () => {
      const { state } = openRoundSandbox(
        core,
        ++seq,
        1,
        { args: {} },
        new Set(),
        new Map(),
        [],
        PROOF_ROUND_IO,
        null,
      )
      // Armed as a live proof round is: its sign-ins take no exclusive origin hold, so two rounds overlap.
      armQuietWindowAtRoundOpen(core, state, 'auth_state_machine')
      return { state, api: openRoundAuthHandshake(core, state, {}) }
    }
    return { core, counters, hops, releaseFirst, openRound }
  }
  const spec = {
    kind: 'external_flow',
    flow: { label: 'dup', steps: [cookieStep('/login')] },
  } as const
  const ID = 'auth-handshake:dup'

  for (const where of ['one round', 'two rounds'] as const) {
    it(`a concurrent same-label handshake in ${where} signs in under an id and jar of its own`, async () => {
      const h = roundHarness()
      const r1 = h.openRound()
      const r2 = where === 'one round' ? r1 : h.openRound()
      const first = r1.api.loginAs(spec, r1.state.signal)
      assert.equal(
        h.core.hostPersonaSessions.get(ID)?.kind,
        'pending',
        'reserved before the first await settles',
      )
      const second = await r2.api.loginAs(spec, r2.state.signal)
      assert.equal(second.id, `${ID}#2`)
      assert.deepEqual(
        h.counters.filter(c => c === 'coding_prove.auth_handshake.label_disambiguated'),
        ['coding_prove.auth_handshake.label_disambiguated'],
      )
      assert.equal(h.core.hostPersonaSessions.get(ID)?.kind, 'pending', 'never taken over')
      await assert.rejects(
        h.core.sendFn(
          ID,
          {
            method: 'GET',
            url: `${TARGET}/x`,
            hopCustody: 'isolated_prove' as const,
            round: { kind: 'no_round', reason: 'test' },
          },
          r1.state.signal,
        ),
        /still signing in/,
      )
      h.releaseFirst()
      const ok = await first
      assert.equal(ok.id, ID, JSON.stringify(ok))
      const slot = h.core.hostPersonaSessions.get(ID)
      assert.ok(slot?.kind === 'registered' && slot.owner === r1.state)
      const other = h.core.hostPersonaSessions.get(second.id)
      assert.ok(other?.kind === 'registered' && other.owner === r2.state)
      assert.notEqual(other.jarKey, slot.jarKey)
      assert.notEqual(other.secrets, slot.secrets)
    })
  }

  it('a failed handshake releases its reservation so the label can be retried', async () => {
    const h = roundHarness()
    h.releaseFirst()
    const r = h.openRound()
    await assert.rejects(
      r.api.loginAs(
        {
          kind: 'external_flow',
          flow: {
            label: 'dup',
            steps: [{ request: { method: 'GET', url: 'http://rogue.lab.test/x' } }],
          },
        },
        r.state.signal,
      ),
      { code: 'step_off_scope' },
    )
    assert.ok(!h.core.hostPersonaSessions.has(ID))
    const retry = await r.api.loginAs(spec, r.state.signal)
    assert.equal(retry.id, ID)
  })
})
