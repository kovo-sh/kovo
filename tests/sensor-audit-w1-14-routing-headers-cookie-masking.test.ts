/**
 * Auth custody of host sign-ins, over the production prove host, the real `RequestBroker` and live loopback servers:
 *  - a target that answers `400` without the header every persona shares (`X-Platform`) still serves anonymous, jar,
 *    signed-in and handshake hops while sign-ins are live; an IdP never gets it, and a per-tenant header never rides;
 *  - a cookie-based `external_flow` masks its session cookie when a later body echoes it;
 *  - a flow key the host does not know refuses before anything is sent;
 *  - each cause of a refused bearer counts on its own.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import type { IncomingHttpHeaders } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import {
  brokerRoundIdOf,
  roundSessionBrokerHandle,
} from '../src/server/boundary/auth/broker-session-keys.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { RedeemedForkScope } from '../src/server/boundary/transport/broker-redeemed-tokens.ts'
import { EPHEMERAL_TOKEN_SCAN_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-transport.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { openRoundAuthHandshake } from '../src/server/verify/coding-prove/prove-auth-handshake-round.ts'
import { parseAuthHandshakeSpec } from '../src/server/verify/coding-prove/prove-auth-handshake-spec.ts'
import type { BearerCustodyCause } from '../src/server/verify/coding-prove/prove-auth-jar-bearer.ts'
import { openRoundAuthJars } from '../src/server/verify/coding-prove/prove-auth-jar-transition.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import {
  NO_REDEEMED_TOKEN_BROKER,
  type ProveRedeemedTokenPort,
} from '../src/server/verify/coding-prove/prove-redeemed-token-custody.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { normalizeUserFetchCall } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { sendBrokerProveHop } from '../src/server/verify/replay/broker-prove-hop.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const RUN_ID = 'run-w1-14'
const SID = 'session-cookie-value-91c4e7'
const ACCESS = 'access-token-value-5b20d8f1'
const VAULT = 'persona-vault-credential-7f3a'

interface Seen {
  readonly path: string
  readonly headers: IncomingHttpHeaders
}

/** A loopback app; `gated`: it refuses every request without the platform header. */
async function startApp(t: TestContext, { gated, minted }: { gated: boolean; minted: string }) {
  const seen: Seen[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    req.resume()
    req.on('end', () => {
      const path = req.url ?? '/'
      seen.push({ path, headers: req.headers })
      const send = (status: number, body: unknown, headers = {}): void => {
        res.writeHead(status, { 'content-type': 'application/json', ...headers })
        res.end(JSON.stringify(body))
      }
      if (gated && req.headers['x-platform'] !== 'acme') return send(400, { error: 'platform' })
      if (path === '/login')
        return send(200, { ok: true }, { 'set-cookie': `sid=${SID}; Path=/; HttpOnly` })
      if (path === '/token') return send(200, { access_token: ACCESS })
      if (path === '/mint') return send(200, { access_token: minted })
      const { cookie, authorization } = req.headers
      const isSignedIn = cookie === `sid=${SID}` || authorization === `Bearer ${minted}`
      if (path === '/me')
        return isSignedIn || authorization === `Bearer ${ACCESS}`
          ? send(200, { session: cookie ?? 'bearer' })
          : send(401, { error: 'unauthenticated' })
      return send(200, { public: true })
    })
  })
  return { origin, seen }
}

class VaultBroker extends SealedRunBroker {
  holdSecret(value: string): void {
    this.registerSecret(RUN_ID, 'persona-a', value)
  }
}

type PortOf = (bound: ProveRedeemedTokenPort) => ProveRedeemedTokenPort

async function openRound(
  t: TestContext,
  {
    minted = 'minted-token-value-c81e',
    portOf = p => p,
  }: { minted?: string; portOf?: PortOf } = {},
) {
  const app = await startApp(t, { gated: true, minted })
  const idp = await startApp(t, { gated: false, minted })
  const origins = [app.origin, idp.origin]
  const broker = new VaultBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  broker.bindRunEgressSeal(RUN_ID, {
    ...{ authority: 'run_session', approvedOrigins: origins, sharedPersonas: new Set() },
    forkability: forkableAtS0,
  })
  broker.holdSecret(VAULT)
  t.after(() => broker.closeTransport())
  const grant: Grant = {
    ...{ origin: app.origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 1000 },
    canRead: o => origins.includes(new URL(o).origin),
    audit: () => undefined,
    ...{ personas: new Map(), secrets: [] },
  }
  const scope = (session: string, origin: string, forkScope: RedeemedForkScope) => ({
    ...{ runId: RUN_ID, round: roundSessionBrokerHandle(session), origin, forkScope },
  })
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  const persona = (id: string, tenant: string) => ({
    ...{ id, tenant, role: 'member', authenticated: true, label: null },
    routingHeaders: {
      'X-Platform': { source: 'declared_routing', value: 'acme' },
      'X-Tenant': { source: 'declared_routing', value: tenant },
    } as const,
  })
  const core = buildProveHostCore({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    onCounter: (name, n = 1) => void counters.set(name, (counters.get(name) ?? 0) + n),
    ...{ runId: RUN_ID, targetOrigin: app.origin, allowedOrigins: origins },
    personas: attestedPersonas([persona('alice', 't-a'), persona('bob', 't-b')]),
    redeemedTokens: portOf({
      kind: 'bound',
      register: (session, at, digests, fork) =>
        broker.registerRedeemedTokenDigests(scope(session, at, fork), digests),
      bindBearer: (session, at, token, fork, scheme) =>
        broker.bindRedeemedBearer(scope(session, at, fork), token, scheme),
    }),
    send: async (_persona, req, signal) => {
      const url = new URL(req.url)
      const exchangeId = `w114:x${recordedIds.size + 1}`
      recordedIds.add(exchangeId)
      return sendBrokerProveHop({
        factLog,
        brokerRequest: {
          hopCustody: 'isolated_prove',
          egress: { plane: 'script_http', roundId: brokerRoundIdOf(req.round) },
          origin: url.origin,
          method: (req.method ?? 'GET').toUpperCase() as HttpMethod,
          pathAndQuery: `${url.pathname}${url.search}`,
          headers: { ...(req.headers ?? {}) },
          ...(req.body !== undefined ? { body: req.body } : {}),
          ...(req.session !== undefined ? { session: roundSessionBrokerHandle(req.session) } : {}),
          ...(req.hostVaultSecrets ? { hostVaultSecrets: req.hostVaultSecrets } : {}),
          ...{ runId: RUN_ID, followRedirects: false },
        },
        scriptRequest: req,
        grant,
        actorTenant: null,
        execute: armed => broker.executeHttp(armed, grant, signal),
        exchangeIdOf: () => exchangeId,
        onRecordedUnadmitted: () => undefined,
        onWireBodyRecorded: () => undefined,
      })
    },
  })
  const io = { args: {} }
  const { state } = openRoundSandbox(core, 1, 1, io, new Set(), new Map(), [], PROOF_ROUND_IO, null)
  t.after(async () => {
    for (const release of state.deferred.splice(0).reverse()) await release()
  })
  const auth = openRoundAuthHandshake(core, state, {})
  const openJar = openRoundAuthJars({
    ...{ core, state, scriptFile: 'proof.ts', normalizeScoped: normalizeUserFetchCall },
    csrfProofMode: () => 'token_allowed',
    ...{ frameAt: () => recorded => recorded, gate: op => op(), cleanupWarnings: [] },
  })
  const loginAs = (label: string, ...steps: readonly object[]) =>
    auth.loginAs({ kind: 'external_flow', flow: { label, steps } }, state.signal)
  const fetchAs = (id: string, url: string, headers: Record<string, string> = {}) =>
    dispatchExchange(core, state, id, { method: 'GET', url, headers })
  return { core, state, app, idp, broker, scope, counters, openJar, loginAs, fetchAs }
}

const LOGIN = { request: { method: 'POST', url: '/login' }, capture: { kind: 'set_cookie' } }
const tokenStep = (url: string) => ({
  request: { method: 'POST', url },
  capture: { kind: 'json_leaf', path: ['access_token'], carrier: { kind: 'bearer' } },
})

describe('shared routing headers while host sign-ins are live', () => {
  it('ride every target hop no vault frame routes, never an IdP hop, and never differ by tenant', async t => {
    const r = await openRound(t)
    const jar = r.openJar({ bearer: '/access_token' })
    const jarHop = async (path: string, method = 'GET') =>
      (await jar.fetch(path, { method })) as RecordedProveExchange
    // A denied read, a login, the same read served: what makes a jar an account of its own.
    assert.equal((await jarHop('/me')).status, 401)
    assert.equal((await jarHop('/mint', 'POST')).status, 200)
    const signedIn = await jarHop('/me')
    assert.equal(signedIn.status, 200)
    const account = signedIn.actorPersona
    assert.match(account, /^auth-handshake:kovo\.jar:/)
    assert.ok(r.core.personaMap.has(account), 'the jar account is a live persona of the run')
    assert.equal((await jarHop('/me')).status, 200, 'the jar routes its next hop too')

    const cookieUser = await r.loginAs('cookie', LOGIN)
    const bearerUser = await r.loginAs('bearer', tokenStep(`${r.idp.origin}/token`), {
      request: { method: 'GET', url: '/me' },
    })
    const rideOf = (id: string) => {
      const slot = r.core.hostPersonaSessions.get(id)
      return slot?.kind === 'registered' ? slot.rides.kind : slot?.kind
    }
    assert.equal(rideOf(cookieUser.id), 'anonymous_jar')
    assert.equal(rideOf(bearerUser.id), 'carrier_isolated')
    for (const id of [account, cookieUser.id, bearerUser.id])
      assert.equal((await r.fetchAs(id, '/me')).status, 200, id)
    assert.equal((await r.fetchAs('anonymous', '/public')).status, 200)
    for (const id of ['anonymous', cookieUser.id])
      assert.equal((await r.fetchAs(id, `${r.idp.origin}/public`)).status, 200)

    assert.ok(r.app.seen.length >= 10)
    for (const { path, headers } of r.app.seen) {
      assert.equal(headers['x-platform'], 'acme', path)
      assert.equal(headers['x-tenant'], undefined, path)
    }
    assert.deepEqual(
      r.idp.seen.map(s => s.path),
      ['/token', '/public', '/public'],
    )
    for (const { headers } of r.idp.seen)
      assert.deepEqual([headers['x-platform'], headers['x-tenant']], [undefined, undefined])
  })

  it('a value the script sets itself still wins', async t => {
    const r = await openRound(t)
    const user = await r.loginAs('cookie', LOGIN)
    const sent = await r.fetchAs(user.id, '/me', { 'X-PLATFORM': 'other' })
    assert.equal(sent.status, 400)
    assert.equal(r.app.seen.at(-1)?.headers['x-platform'], 'other')
  })
})

describe('a cookie-based external_flow', () => {
  it('masks its session cookie out of a body that echoes it', async t => {
    const r = await openRound(t)
    const user = await r.loginAs('cookie', LOGIN)
    const slot = r.core.hostPersonaSessions.get(user.id)
    assert.ok(slot?.kind === 'registered')
    assert.ok(slot.secrets.has(SID))
    const me = await r.fetchAs(user.id, '/me')
    assert.equal(r.app.seen.at(-1)?.headers.cookie, `sid=${SID}`, 'the wire carried it')
    assert.equal(me.status, 200)
    assert.match(me.responseBody, /^\{"session":"sid=\[redacted:auth-handshake-session\]"\}$/)
    assert.ok(!JSON.stringify(r.state.exchanges).includes(SID))
  })
})

describe('an external_flow key the host does not know', () => {
  const request = { method: 'POST', url: '/login' }
  const json_leaf = { kind: 'json_leaf', path: ['t'] }
  const cases: readonly (readonly [string, object])[] = [
    ['data', { request: { ...request, data: { user: 'a' } } }],
    ['params', { request: { ...request, params: { next: '/' } } }],
    ['captures', { request, captures: [{ kind: 'set_cookie' }] }],
    ['path', { request, capture: { kind: 'set_cookie', path: ['sid'] } }],
    ['name', { request, capture: { ...json_leaf, carrier: { kind: 'bearer', name: 'x' } } }],
  ]
  for (const [key, step] of cases)
    it(`${key}: refuses by name, with nothing sent`, async t => {
      const names = new RegExp(`unknown [\\w. ]+ key\\(s\\): ${key} \\(accepted: `)
      assert.throws(
        () => parseAuthHandshakeSpec({ mode: 'external_flow', label: 'x', steps: [step] }),
        names,
      )
      const r = await openRound(t)
      // A good first step: the whole flow is read before its first hop.
      await assert.rejects(r.loginAs('x', LOGIN, step), names)
      assert.deepEqual([r.app.seen.length, r.idp.seen.length], [0, 0])
      assert.equal(r.core.hostPersonaSessions.size, 0, 'the label is free again')
    })

  it('the other mode, and the flow itself, refuse one too; a documented flow parses', () => {
    const flow = { mode: 'external_flow', label: 'x', steps: [LOGIN, tokenStep('/token')] }
    for (const bad of [
      { mode: 'persona_login', persona: 'a', label: 'x' },
      { ...flow, json: {} },
    ])
      assert.throws(() => parseAuthHandshakeSpec(bad), /unknown \w+ key\(s\): (label|json) /)
    const parsed = parseAuthHandshakeSpec(flow)
    assert.ok(parsed.mode === 'external_flow' && parsed.steps.length === 2)
  })
})

describe('each cause of a refused bearer counts on its own', () => {
  const PREFIX = 'coding_prove.auth_jar.bearer_refused.minted_bearer_custody_refused'
  type Round = Awaited<ReturnType<typeof openRound>>
  interface Case {
    readonly minted?: string
    readonly portOf?: PortOf
    readonly scheme?: null
    readonly arm?: (r: Round) => void
  }
  const registersAs =
    (outcome: ReturnType<Extract<ProveRedeemedTokenPort, { kind: 'bound' }>['register']>): PortOf =>
    () => ({ kind: 'bound', register: () => outcome, bindBearer: () => null })
  const cases: Readonly<Record<BearerCustodyCause, Case>> = {
    leaf_masked: { minted: '[redacted:persona:alice:secret]' },
    leaf_length_out_of_bounds: { minted: 'short' },
    leaf_off_grammar: { minted: 'two words are no bearer token' },
    broker_unavailable: { portOf: () => NO_REDEEMED_TOKEN_BROKER },
    custody_saturated: { portOf: registersAs({ kind: 'custody_saturated' }) },
    registration_scope_invalid: {
      portOf: registersAs({ kind: 'invalid_scope', reason: 'round is blank' }),
    },
    token_ceiling_reached: {
      arm: ({ broker, scope, state, app }) => {
        const digests = Array.from(
          { length: EPHEMERAL_TOKEN_SCAN_BUDGETS.maxTokensPerRun },
          (_, i) => createHash('sha256').update(`filler-${i}`).digest('hex'),
        )
        broker.registerRedeemedTokenDigests(
          scope(state.session, app.origin, { kind: 'canonical' }),
          digests,
        )
      },
    },
    run_credential: { minted: VAULT },
    bind_refused: { minted: `key-id-0001:${VAULT}`, scheme: null },
  }
  for (const [cause, c] of Object.entries(cases))
    it(cause, async t => {
      const r = await openRound(t, c)
      c.arm?.(r)
      const options = { bearer: '/access_token' }
      const jar = r.openJar(
        c.scheme === null ? { ...options, header: 'x-api-key', scheme: null } : options,
      )
      await jar.fetch('/mint', { method: 'POST' })
      await jar.fetch('/me')
      const refusals = [...r.counters].filter(([name]) => name.includes('.bearer_refused.'))
      assert.deepEqual(refusals, [[`${PREFIX}.${cause}`, 1]])
      assert.equal(r.counters.get('coding_prove.auth_jar.bearer_minted'), undefined)
      const { authorization, 'x-api-key': apiKey } = r.app.seen.at(-1)?.headers ?? {}
      assert.deepEqual([authorization, apiKey], [undefined, undefined], 'never sent')
    })
})
