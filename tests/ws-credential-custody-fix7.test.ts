/**
 * Rung-1 `kovo.ws` credential custody over the production WebSocket egress, the real broker and one run fact log:
 *
 * - a persona's upgrade attests the 64-hex fingerprint its HTTP hops attest, recorded on the run fact, so an earlier
 *   conversation never reads as `custody_snapshot_unrecorded`; a persona whose first hop is a socket is attested too;
 * - a conversation whose frame changed the credential stays unrecorded (no persona is attributable);
 * - `kovo.ws` as a `user.loginAs` persona rides the session its HTTP hops ride, and fails closed once its round ended;
 * - every captured header of an external sign-in, whatever its name, is named to the broker as host-sent.
 *
 * Defensive QA verification only: a loopback server and host-minted fixture values.
 */
import assert from 'node:assert/strict'
import type { IncomingHttpHeaders } from 'node:http'
import { test, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import {
  brokerRoundIdOf,
  roundSessionBrokerHandle,
} from '../src/server/boundary/auth/broker-session-keys.ts'
import { createV9BrokerWebSocketTransport } from '../src/server/engine/live-egress.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { openRoundAuthHandshake } from '../src/server/verify/coding-prove/prove-auth-handshake-round.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { factHostPersonaOf } from '../src/server/verify/coding-prove/prove-host-persona-attribution.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import {
  PRIOR_RUN_GRANTS_CUSTODY_READ,
  PRIOR_RUN_GRANTS_CUSTODY_UNRECORDED,
  provePriorRunGrants,
} from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import { priorRunPersonasOf } from '../src/server/verify/coding-prove/prove-prior-run-personas.ts'
import { runProveWebsocket } from '../src/server/verify/coding-prove/prove-ws-dispatch.ts'
import { factCredentialCustodyOf } from '../src/server/verify/fact-credential-custody.ts'
import { sendBrokerProveHop } from '../src/server/verify/replay/broker-prove-hop.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { realEgressContext } from './helpers/real-egress-context.ts'
import { realGrant } from './helpers/real-grant.ts'
import { acceptWsUpgrade } from './helpers/quirk-kit/quirks-wire.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const OPTS = { timeout: 15_000 }
const ALICE = 'fixture-vault-alice-5d1c7e90'
const BOB = 'fixture-vault-bob-2b8f6a31'
const COOKIE = 'fixture-session-cookie-77aa10'
const TOKEN = 'fixture-session-token-93bc42'
const HEX64 = /^[0-9a-f]{64}$/

async function startApp(t: TestContext) {
  const http: { readonly path: string; readonly headers: IncomingHttpHeaders }[] = []
  const upgrades: IncomingHttpHeaders[] = []
  const { origin, server } = await listenDisposable(t, (req, res) => {
    http.push({ path: req.url ?? '', headers: req.headers })
    if (req.url === '/login') res.setHeader('set-cookie', `sid=${COOKIE}; Path=/; HttpOnly`)
    res.setHeader('content-type', 'application/json')
    res.end(req.url === '/token' ? JSON.stringify({ token: TOKEN }) : '{}')
  })
  server.on('upgrade', (req, socket) => {
    upgrades.push(req.headers)
    acceptWsUpgrade(req, socket, null)
    // After the first client frame: one text frame that repeats what the upgrade presented, then a clean close.
    const echo = Buffer.from(
      `${req.headers.cookie ?? ''}|${String(req.headers['x-api-key'] ?? '')}`,
    )
    const answer = [Buffer.from([0x81, echo.length]), echo, Buffer.from([0x88, 0x00])]
    socket.once('data', () => void socket.write(Buffer.concat(answer)))
    t.after(() => socket.destroy())
  })
  return { origin, http, upgrades }
}

async function openRun(t: TestContext) {
  const app = await startApp(t)
  const { origin } = app
  const bearer = (handle: string, secret: string) =>
    ({
      handle,
      roleLabel: 'member',
      tenantRef: `org-${handle}`,
      authKind: 'bearer',
      secret,
    }) as const
  const run = realGrant(t, {
    origins: [origin],
    maxRpsPerOrigin: 200,
    personas: [bearer('alice', ALICE), bearer('bob', BOB)],
  })
  const runId = run.run.id
  const egress = realEgressContext(run)
  const { factLog } = egress
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  /** What each HTTP hop named as put there by the host. */
  const hostValues: (readonly string[])[] = []
  const ws = createV9BrokerWebSocketTransport(egress)
  let hops = 0
  const core = buildProveHostCore({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    ...{ runId, targetOrigin: origin },
    personas: ['alice', 'bob'].map(id => ({
      ...{ id, tenant: `org-${id}`, role: 'member', authenticated: true, routingHeaders: {} },
    })),
    onCounter: (name, n = 1) => void counters.set(name, (counters.get(name) ?? 0) + n),
    send: async (persona, req, signal) => {
      const url = new URL(req.url)
      const exchangeId = `fix7:x${++hops}`
      recordedIds.add(exchangeId)
      hostValues.push(req.hostVaultSecrets ?? [])
      const vault = persona === 'alice' || persona === 'bob' ? persona : null
      return sendBrokerProveHop({
        factLog,
        brokerRequest: {
          hopCustody: 'isolated_prove',
          egress: { plane: 'script_http', roundId: brokerRoundIdOf(req.round) },
          ...{ origin: url.origin, pathAndQuery: `${url.pathname}${url.search}` },
          method: (req.method ?? 'GET').toUpperCase() as HttpMethod,
          headers: { ...(req.headers ?? {}) },
          ...(req.hostVaultSecrets ? { hostVaultSecrets: req.hostVaultSecrets } : {}),
          ...(req.session !== undefined ? { session: roundSessionBrokerHandle(req.session) } : {}),
          ...(vault ? { persona: vault } : {}),
          ...{ runId, assignmentId: egress.assignmentId, followRedirects: false },
        },
        ...{ scriptRequest: req, grant: run.grant, actorTenant: vault ? `org-${vault}` : null },
        execute: armed => run.broker.executeHttp(armed, run.grant, signal),
        exchangeIdOf: () => exchangeId,
        onRecordedUnadmitted: () => undefined,
        onWireBodyRecorded: () => undefined,
      })
    },
    sendWebsocket: {
      kind: 'bound',
      // The test barrier holds the round's lease, so the run broker gives the conversation one of its own.
      send: (persona, req, _quiesce, exchangeId, round, forkDial, caller) => {
        recordedIds.add(exchangeId)
        return ws(persona, req, { kind: 'hop_lease' }, exchangeId, round, forkDial, caller)
      },
    },
  })
  const io = { args: {} }
  const { state } = openRoundSandbox(core, 1, 1, io, new Set(), new Map(), [], PROOF_ROUND_IO, null)
  const endRound = async () => {
    for (const release of state.deferred.splice(0).reverse()) await release()
  }
  t.after(endRound)
  const http = (persona: string) =>
    dispatchExchange(core, state, persona, { method: 'GET', url: `${origin}/me` })
  const converse = async (persona: string, messages: readonly string[] = ['hi']) => {
    const out = await runProveWebsocket(core, [persona, { url: '/socket', messages }], state)
    return { out, exchange: state.exchanges.find(e => e.exchangeId === out.exchangeId)! }
  }
  const wsFact = () => factLog.orderedExchanges().findLast(f => f.method === 'WS')!
  const priorCustody = () => {
    provePriorRunGrants(core.evidence, [], priorRunPersonasOf(core))
    return {
      read: counters.get(PRIOR_RUN_GRANTS_CUSTODY_READ) ?? 0,
      unrecorded: counters.get(PRIOR_RUN_GRANTS_CUSTODY_UNRECORDED) ?? 0,
    }
  }
  const signIn = (capture: object, path: string) =>
    openRoundAuthHandshake(core, state, {}).loginAs(
      {
        kind: 'external_flow',
        flow: { label: 'fresh', steps: [{ request: { method: 'GET', url: path }, capture }] },
      },
      state.signal,
    )
  return {
    ...{ app, core, state, counters, hostValues, endRound, http, converse, wsFact },
    ...{ priorCustody, signIn },
  }
}

test(
  'TP twin: a socket that repeats its own credential is attested as its HTTP hops are',
  OPTS,
  async t => {
    const r = await openRun(t)
    const http = await r.http('alice')
    const { exchange } = await r.converse('alice', [`{"auth":"${ALICE}"}`])
    assert.match(String(http.credentialFingerprint), HEX64)
    assert.equal(exchange.credentialFingerprint, http.credentialFingerprint)
    const held = factCredentialCustodyOf(r.wsFact())
    assert.ok(held.kind === 'recorded' && held.snapshot.kind === 'attested')
    assert.equal(held.snapshot.fingerprint, http.credentialFingerprint)
    assert.deepEqual(r.wsFact().wireCredentialProvenance?.vaultHeaderNames, ['authorization'])
    assert.deepEqual(r.priorCustody(), { read: 2, unrecorded: 0 })

    const bob = await r.converse('bob')
    assert.notEqual(bob.exchange.credentialFingerprint, http.credentialFingerprint)
  },
)

test('a persona whose first hop is a socket is attested by it', OPTS, async t => {
  const r = await openRun(t)
  const { exchange } = await r.converse('alice')
  assert.match(String(exchange.credentialFingerprint), HEX64)
  assert.equal((await r.http('alice')).credentialFingerprint, exchange.credentialFingerprint)
})

test('clean twin: a credential changed inside a frame stays unrecorded', OPTS, async t => {
  const r = await openRun(t)
  await assert.rejects(r.converse('alice', [`{"auth":"${BOB}"}`]), {
    reasonCode: 'ws_credential_unattested',
  })
  assert.equal(r.state.exchanges.length, 0)
  assert.equal(factCredentialCustodyOf(r.wsFact()).kind, 'unrecorded')
  assert.equal(r.wsFact().wireCredentialProvenance, undefined)
  assert.equal(r.core.attestedCredentials.size, 0)
  assert.deepEqual(r.priorCustody(), { read: 0, unrecorded: 1 })
})

test(
  'a signed-in persona opens its socket on its own session until its round ends',
  OPTS,
  async t => {
    const r = await openRun(t)
    const user = await r.signIn({ kind: 'set_cookie' }, '/login')
    await r.http(user.id)
    assert.equal(r.app.http.at(-1)?.headers.cookie, `sid=${COOKIE}`)
    const { out, exchange } = await r.converse(user.id)
    assert.equal(out.connected, true)
    assert.match(out.frames.find(f => f.direction === 'received')?.data ?? '', /^sid=\[redacted/)
    assert.equal(r.app.upgrades.at(-1)?.cookie, `sid=${COOKIE}`, 'the jar its HTTP hops ride')
    assert.equal(exchange.actorPersona, user.id)
    assert.equal(exchange.credentialFingerprint, user.credentialFingerprint)
    assert.ok(!JSON.stringify([out, exchange, r.wsFact()]).includes(COOKIE), 'masked')
    assert.equal(factHostPersonaOf(r.wsFact())?.persona, user.id)

    await r.converse('anonymous')
    assert.equal(r.app.upgrades.at(-1)?.cookie, undefined, 'clean twin: nobody else rides the jar')

    const dials = r.app.upgrades.length
    const port = r.core.ws
    assert.ok(port.kind === 'bound')
    await r.endRound()
    await assert.rejects(r.converse(user.id), { reasonCode: 'ws_unknown_persona' })
    await assert.rejects(
      port.send(
        user.id,
        { origin: r.app.origin, pathAndQuery: '/socket' },
        { kind: 'hop_lease' } as Parameters<typeof port.send>[2],
        'fix7:late',
        r.state.session,
        null,
        r.state.caller,
      ),
      /ended with its round/,
    )
    assert.equal(r.app.upgrades.length, dials, 'nothing dialed')
  },
)

test('a captured custom header is host-sent on HTTP and rides the socket', OPTS, async t => {
  const r = await openRun(t)
  const capture = {
    ...{ kind: 'json_leaf', path: ['token'] },
    carrier: { kind: 'header', name: 'x-api-key' },
  }
  const user = await r.signIn(capture, '/token')
  await r.http(user.id)
  assert.equal(r.app.http.at(-1)?.headers['x-api-key'], TOKEN)
  assert.ok(r.hostValues.at(-1)?.includes(TOKEN), 'named as host-sent')
  const { out, exchange } = await r.converse(user.id)
  assert.equal(r.app.upgrades.at(-1)?.['x-api-key'], TOKEN)
  assert.equal(r.app.upgrades.at(-1)?.cookie, undefined)
  assert.ok(!JSON.stringify([out, exchange, r.wsFact()]).includes(TOKEN), 'masked')

  await r.http('alice')
  assert.ok(!r.hostValues.at(-1)?.includes(TOKEN), "clean twin: no other persona's hop names it")
})
