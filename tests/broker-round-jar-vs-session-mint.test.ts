/**
 * Rung-1 hermetic guard (C10V13-P0-3): per-round cookie/CSRF jar isolation is decoupled from isolated upstream login
 * minting. Real `CodingProveHost` -> `createSeamSend` -> `toBrokerRequest` -> real `RequestBroker` over an in-process
 * stateful target:
 *
 * - explore rounds (`explore:N`) and non-revocation proof rounds (`rN:M`) ride the persona's EXISTING session through
 *   a round-scoped jar: zero `mintIsolatedSession` calls (zero target logins), while a Set-Cookie captured in one round
 *   is replayed inside that round and never leaks into a sibling round;
 * - a proof round whose oracle contract records a `revocationEvent` still mints its own upstream session, ends only
 *   that session, and leaves the shared persona session live;
 * - the round-end jar release resolves the same broker handle live egress sends (no leaked round jar).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  brokerSessionHandle,
  resolveIsolatedSessionKey,
  roundSessionBrokerHandle,
  upstreamLoginSessionKey,
} from '../src/server/broker-session-isolation.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import { responseCredentialAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import { createSeamSend } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { toBrokerRequest, type V9EngineHttpRequest } from '../src/server/engine/live-egress.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import type { CodingProveHostOptions } from '../src/server/verify/coding-prove/prove-host.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'https://app.round-jar.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const PERSONA = 'alice'
const SHARED_TOKEN = `sess_tok_shared_${'a'.repeat(16)}`

interface WireHop {
  readonly method: string
  readonly path: string
  readonly token: string
  readonly cookie: string
  readonly status: number
}

/** Stateful target: `/api/items` sets a fresh `round_jar` cookie on every GET; `POST /logout` revokes its token. */
function sessionTarget() {
  let minted = 0
  let cookieSeq = 0
  const live = new Set<string>([SHARED_TOKEN])
  const wire: WireHop[] = []
  const login = (): string => {
    const token = `sess_tok_${++minted}_${'b'.repeat(16)}`
    live.add(token)
    return token
  }
  const transport = async (
    url: URL,
    _address: unknown,
    _signal: unknown,
    options?: { method?: string; headers?: Record<string, string> },
  ) => {
    const method = (options?.method ?? 'GET').toUpperCase()
    const header = (name: string) =>
      Object.entries(options?.headers ?? {}).find(([k]) => k.toLowerCase() === name)?.[1] ?? ''
    const token = header('authorization').replace(/^Bearer\s+/i, '')
    const cookie = header('cookie')
    const respHeaders: Record<string, string> = { 'content-type': 'application/json' }
    let status = 200
    let body = '{"ok":true}'
    if (method === 'POST' && url.pathname === '/logout') {
      live.delete(token)
      status = 204
      body = ''
    } else if (!live.has(token)) {
      status = 401
      body = '{"error":"unauthorized"}'
    } else if (url.pathname === '/api/items') {
      respHeaders['set-cookie'] = `round_jar=${++cookieSeq}; Path=/; Secure; HttpOnly`
    }
    wire.push({ method, path: url.pathname, token, cookie, status })
    return { status, headers: respHeaders, body }
  }
  return { login, transport, wire, live }
}

type Send = CodingProveHostOptions['send']
type Evidence = CodingProveHostOptions['evidence']

/** The coding-swarm prove send exactly as production wires it: `createSeamSend` over `toBrokerRequest`. */
function seamProveSend(
  runId: string,
  broker: RequestBroker,
  grant: Grant,
): { send: Send; evidence: Evidence } {
  const factLog = new HostFactLog()
  const ctx = { run: { id: runId, scopeRevision: 1 }, assignmentId: 'a1', grant, secrets: [] }
  let seq = 0
  const v9Transport = async (wire: V9EngineHttpRequest) => {
    const { brokerReq } = toBrokerRequest(ctx as never, wire, () => {})
    const res = await broker.executeHttp(brokerReq, grant, AbortSignal.timeout(5_000))
    const exchangeId = `${runId}:x${++seq}`
    const custody = wire.hostCustody?.({
      exchangeId,
      origin: res.origin,
      method: res.method,
      pathAndQuery: brokerReq.pathAndQuery,
      requestBody: wire.body ?? null,
    })
    factLog.recordExchange({
      ...custody,
      exchangeId,
      origin: res.origin,
      method: res.method,
      pathAndQuery: brokerReq.pathAndQuery,
      status: res.status,
      requestHeaders: { ...(brokerReq.headers ?? {}) },
      rawRequestBody: wire.body ?? null,
      responseHeaders: res.respHeaders,
      rawResponseBody: res.body,
      actor: wire.principalId ?? null,
      durationMs: res.durationMs,
    })
    return {
      exchangeId,
      status: res.status,
      headers: res.respHeaders,
      bodyText: res.body,
      ...responseCredentialAttestationOf(res),
    }
  }
  const st = {
    runId,
    seam: { v9Transport },
    counters: new Map<string, number>(),
    refusals: new Map<string, number>(),
    visited: new Set<string>(),
    bump: () => {},
  }
  const { proveSend } = createSeamSend(st as never, new Set([PERSONA]), () => {})
  return bindRecordedEvidence(factLog, proveSend as Send)
}

function harness(runId: string) {
  const target = sessionTarget()
  const mints: string[] = []
  const persona: ResolvedPersona = {
    id: `persona-${PERSONA}`,
    handle: PERSONA,
    roleLabel: 'member:tenant-a',
    originAllowlist: [ORIGIN],
    authKind: 'bearer',
    headerName: null,
    secret: SHARED_TOKEN,
    canaryMarkers: [],
  }
  const grant: Grant = {
    origin: ORIGIN,
    tier: 3,
    allowLocalLab: false,
    maxRpsPerOrigin: 100,
    canRead: o => o === ORIGIN,
    isStateChangeApproved: () => true,
    audit: () => {},
    personas: new Map([[PERSONA, persona]]),
  }
  const broker = new RequestBroker({
    resolve: async () => [PUBLIC_ADDR],
    mintIsolatedSession: async input => {
      mints.push(input.sessionKey)
      return { headers: { Authorization: `Bearer ${target.login()}` } }
    },
    transport: target.transport as never,
  })
  const { send, evidence } = seamProveSend(runId, broker, grant)
  const released: Array<{ session: string; jars: number }> = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(evidence),
    // The production round-end release (`seam-kernel-port.ts` `endSession`).
    endSession: session =>
      void released.push({
        session,
        jars: broker.releaseRoundSessionJar(runId, roundSessionBrokerHandle(session)),
      }),
    runId,
    targetOrigin: ORIGIN,
    personas: [
      { id: PERSONA, tenant: 'tenant-a', role: 'member', authenticated: true, routingHeaders: {} },
    ],
    send,
  })
  return { host, target, mints, released, close: () => broker.closeTransport() }
}

const EXPLORE = `
await kovo.http('alice', '/api/items')
await kovo.http('alice', '/api/profile')
`

const REVOCATION = `
kovo.bind({ params: { revocationKind: 'logout' } })
kovo.bind({ baselineAuthRead: await kovo.http('alice', '/api/me') })
kovo.bind({ effectBefore: await kovo.http('alice', '/api/settings') })
kovo.bind({ revocationEvent: await kovo.http('alice', '/logout', { method: 'POST', json: {} }) })
kovo.bind({ effectAfter: await kovo.http('alice', '/api/settings') })
kovo.bind({ anonControl: await kovo.http('anonymous', '/api/me') })
kovo.bind({ postRevokeReplay: await kovo.http('alice', '/api/me') })
`

describe('per-round jar isolation never mints an upstream login', () => {
  test('broker handle grammar: round keys -> jar-only handles; upstream-login keys -> explicit isolated sessions', () => {
    for (const key of ['explore:1', 'explore:2', 'r1:3', 'r2:4']) {
      const handle = roundSessionBrokerHandle(key)
      assert.match(handle, /^jar-[0-9a-f]{28}$/, key)
      assert.equal(
        resolveIsolatedSessionKey(
          { session: handle, assignmentId: 'a1' },
          { personaHandle: PERSONA },
        ),
        null,
        `${key}: jar-only, no isolated login`,
      )
    }
    assert.notEqual(
      roundSessionBrokerHandle('r1:3'),
      roundSessionBrokerHandle('r1:4'),
      'rounds never share a jar',
    )
    const upstream = upstreamLoginSessionKey('r1:5')
    assert.equal(roundSessionBrokerHandle(upstream), brokerSessionHandle(upstream))
    assert.ok(
      resolveIsolatedSessionKey(
        { session: roundSessionBrokerHandle(upstream), assignmentId: 'a1' },
        { personaHandle: PERSONA },
      ),
      'an upstream-login round is an explicit isolated session',
    )
    // An explicit control arm stays isolated even on a round jar handle.
    assert.ok(
      resolveIsolatedSessionKey(
        { session: roundSessionBrokerHandle('r1:6'), sessionGroupRole: 'control' },
        { personaHandle: PERSONA },
      ),
    )
  })

  test('explore rounds: zero logins, shared credential, Set-Cookie stays inside its own round', async t => {
    const h = harness('run-round-jar-explore')
    t.after(h.close)
    for (let i = 0; i < 4; i += 1) {
      const out = await h.host.runExploreScript({ script: EXPLORE, timeoutMs: 10_000 })
      assert.equal(out.ok, true, JSON.stringify(out.error))
    }
    assert.deepEqual(h.mints, [], 'no per-round isolated login was minted')
    const authed = h.target.wire.filter(w => w.token !== '')
    assert.equal(authed.length, 8)
    for (const hop of authed)
      assert.equal(hop.token, SHARED_TOKEN, 'rides the persona existing session')
    // Round n: `/api/items` (fresh jar, no round cookie) then `/api/profile` replays round n's own cookie only.
    for (let round = 0; round < 4; round += 1) {
      const [items, profile] = [authed[round * 2]!, authed[round * 2 + 1]!]
      assert.equal(items.path, '/api/items')
      assert.doesNotMatch(
        items.cookie,
        /round_jar=/,
        `round ${round} starts without a sibling round cookie`,
      )
      assert.match(
        profile.cookie,
        new RegExp(`(?:^|; )round_jar=${round + 1}(?:;|$)`),
        `round ${round} jar`,
      )
    }
    assert.equal(h.released.length, 4)
    for (const r of h.released)
      assert.equal(r.jars, 1, `${r.session}: the round jar is released at round end`)
  })

  test('revocation proof round still mints its own upstream session and ends only that session', async t => {
    const h = harness('run-round-jar-revocation')
    t.after(h.close)
    await h.host.runProofScript({
      oracle: 'temporal_revocation',
      mode: 'same_surface_reuse',
      script: REVOCATION,
    })
    assert.ok(h.mints.length >= 1, 'the revocation round minted an isolated upstream session')
    const logouts = h.target.wire.filter(w => w.path === '/logout')
    assert.ok(logouts.length >= 1)
    for (const hop of logouts)
      assert.notEqual(hop.token, SHARED_TOKEN, 'logout never ends the shared session')
    assert.ok(
      h.target.live.has(SHARED_TOKEN),
      'the shared persona session survives the revocation round',
    )
    assert.ok(h.released.length >= 1)
    // The persona's and the anonymous control's round jars are both released under the upstream-login handle.
    for (const r of h.released)
      assert.ok(r.jars >= 1, `${r.session}: the round jars are released at round end`)
  })
})
