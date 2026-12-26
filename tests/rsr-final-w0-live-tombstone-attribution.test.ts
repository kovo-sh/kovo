/**
 * RSR-W0 P1 #6 real-wire loopback (non-kernel, Rung-1 < 5s, defensive clean-twin QA): live host-persona traffic
 * resolves to its round-end tombstone in `priorRunGrants`.
 *
 * Real path, no hand-written facts: 127.0.0.1 notes app <- real `RequestBroker` (isolated-session login mint against the
 * same app) <- production live egress `createV9BrokerTransport` (records every hop into the run `HostFactLog`) <-
 * `createSeamSend` <- `bindRecordedEvidence` <- the run-scoped prove host core (`seamCredentialVaultPort`, host-persona
 * send router) <- a proof round's `user.loginAs` sign-ins and `kovo.http` hops.
 *
 * The live egress records a host sign-in's hop under its TRANSPORT actor: the base vault persona for a `persona_login`
 * generation (`alice`, not `alice#g0`) and `null` for an external flow's anonymous jar. After the round ends, the run's
 * `priorRunGrants` still attribute each hop to the tombstoned incarnation that rode it (tenant, fingerprint,
 * creationSeq), and a plain static / anonymous hop keeps its own attribution (no host persona leaks onto it).
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { seamCredentialVaultPort } from '../src/server/engine/coding-swarm/seam-credential-vault.ts'
import { createSeamSend } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { createV9BrokerTransport, type V9EgressCtx } from '../src/server/engine/live-egress.ts'
import { HostFactLog, type HostExchangeFact } from '../src/server/host-fact-log.ts'
import { openRoundAuthHandshake } from '../src/server/verify/coding-prove/prove-auth-handshake-round.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import {
  buildProveHostCore,
  priorRunGrantsOf,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import { releaseRoundQuiesce } from '../src/server/verify/coding-prove/prove-round-origin-lease.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { HOST_PERSONA_FACT_ATTRIBUTED_COUNTER } from '../src/server/verify/coding-prove/prove-host-persona-attribution.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { primedEventStore } from './helpers/primed-event-store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'

const brokerStore = primedEventStore('rsr-final-w0-live-tombstone-attribution', after)

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const EMAIL = 'alice@notes.example'
const PASSWORD = `pw-${'q'.repeat(20)}-vault`
/** alice's shared run session (her run-start login): a `persona_login` generation never rides it. */
const SHARED_SID = `sid-shared-${'h'.repeat(16)}`

/** Live session id -> its tenant (`tenant-a`: alice's vault logins; `tenant-x`: external flow sign-ins). */
const sessions = new Map<string, string>([[SHARED_SID, 'tenant-a']])
let origin = ''

function reply(res: ServerResponse, status: number, value: unknown, headers = {}): void {
  res
    .writeHead(status, { 'content-type': 'application/json', ...headers })
    .end(JSON.stringify(value))
}

function handle(req: IncomingMessage, res: ServerResponse, raw: string): void {
  const url = new URL(req.url ?? '/', 'http://loopback')
  if (req.method === 'POST' && url.pathname === '/login') {
    const creds = JSON.parse(raw || '{}') as { email?: string; password?: string; sso?: string }
    const tenant =
      creds.email === EMAIL && creds.password === PASSWORD
        ? 'tenant-a'
        : creds.sso === 'x'
          ? 'tenant-x'
          : null
    if (tenant === null) return reply(res, 401, { error: 'bad credentials' })
    const sid = `sid-${randomUUID()}`
    sessions.set(sid, tenant)
    return reply(res, 200, { ok: true }, { 'set-cookie': `sid=${sid}; Path=/; HttpOnly` })
  }
  const sid = /(?:^|; )sid=([^;]+)/.exec(String(req.headers.cookie ?? ''))?.[1] ?? ''
  const tenant = sessions.get(sid)
  if (url.pathname === '/api/notes') {
    if (tenant === undefined) return reply(res, 401, { error: 'login required' })
    return reply(res, 200, { tenant, items: [{ id: `n-${tenant}` }] })
  }
  if (url.pathname === '/public') return reply(res, 200, { ok: true })
  reply(res, 404, {})
}

const server = createServer((req, res) => {
  const chunks: Buffer[] = []
  req.on('data', c => chunks.push(c as Buffer))
  req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
})

before(async () => {
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(async () => {
  server.closeAllConnections()
  await new Promise<void>(resolve => server.close(() => resolve()))
})

function alicePersona(): ResolvedPersona {
  return {
    id: 'persona-alice',
    handle: 'alice',
    roleLabel: 'member:tenant-a',
    tenantRef: 'tenant-a',
    originAllowlist: [origin],
    authKind: 'login',
    headerName: null,
    loginConfig: { adapter: 'json', email: EMAIL, loginUrl: `${origin}/login` },
    secret: PASSWORD,
    canaryMarkers: [],
    session: { headerType: 'cookie', value: `sid=${SHARED_SID}`, adapterUsed: 'json' },
  } as ResolvedPersona
}

/** The production seam path (module doc) over one run fact log. */
function liveProveCore() {
  const runId = `rsr-live-tomb-${randomUUID()}`
  const vault = new Map([['alice', alicePersona()]])
  const grant: Grant = {
    origin,
    tier: 3,
    maxRpsPerOrigin: 300,
    allowLocalLab: true,
    canRead: o => o === origin,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    personas: vault,
  }
  const counters = new Map<string, number>()
  const bump = (name: string, delta = 1) =>
    void counters.set(name, (counters.get(name) ?? 0) + delta)
  // The composition root's isolated-session mint: a real upstream login against the loopback app.
  const broker = new SealedRunBroker({
    rejectUnauthorized: false,
    storage: brokerStore,
    mintIsolatedSession: async () => {
      const res = await fetch(`${origin}/login`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: EMAIL, password: PASSWORD }),
      })
      const sid = /sid=([^;]+)/.exec(res.headers.get('set-cookie') ?? '')?.[1] ?? ''
      return mintedLogin({ headers: { Cookie: `sid=${sid}` } })
    },
  })
  const factLog = new HostFactLog()
  let n = 0
  const egress = {
    host: {
      runtime: liveHostRuntime,
      signal: new AbortController().signal,
      broker,
      storage: { checkBudgetExceeded: () => false, noteEndpointProbe: () => {}, event: () => {} },
      exchangeRecorder: { record: () => ({ id: `${runId}:bx-${++n}` }) },
      trace: { count: () => {} },
    },
    run: { id: runId, scopeRevision: 1 },
    assignmentId: 'a1',
    grant,
    secrets: [],
    metrics: { terminationReason: 'completed', probesSent: 0 },
    recordedExchanges: [],
    exchangeMeta: new Map(),
    disposableObjects: UNTRACKED_DISPOSABLE_OBJECTS,
    principalTiers: new Map(),
    deadlineMs: Date.now() + 60_000,
    breaker: new OriginBudgetBreaker(resolveHostTimeoutConfig()),
    factLog,
  } as unknown as V9EgressCtx
  const seam = {
    hostRuntime: liveHostRuntime,
    v9Transport: createV9BrokerTransport(egress),
    storage: { event() {}, run: (id: string) => ({ id, approvedPersonaIds: ['persona-alice'] }) },
    onEvent: () => {},
    v9ProveRoundBroker: { workerId: 'a1', broker },
    swarmRuntime: { factLog, persistSwarmLead: () => {}, personas: vault },
  } as unknown as V9Option7ExecutionSeam
  const st = { runId, seam, counters, refusals: new Map(), visited: new Set<string>(), bump }
  const { proveSend } = createSeamSend(st as never, new Set(['alice']), () => {}, seam.v9Transport!)
  const recording = bindRecordedEvidence(factLog, proveSend)
  const core = buildProveHostCore({
    ...proveHostTestPorts(recording.evidence),
    runId,
    targetOrigin: origin,
    send: recording.send,
    onCounter: (name, delta) => bump(name, delta),
    personas: attestedPersonas([
      { id: 'alice', tenant: 'tenant-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    credentialVault: seamCredentialVaultPort(seam, runId, [origin], bump),
  })
  const openRound = () => {
    const { state } = openRoundSandbox(
      core,
      1,
      1,
      { args: {} },
      new Set(),
      new Map(),
      [],
      PROOF_ROUND_IO,
      null,
    )
    const api = openRoundAuthHandshake(core, state, {})
    const teardown = () => {
      for (const fn of state.deferred.splice(0).reverse()) fn()
      releaseRoundQuiesce(core, state.session)
    }
    return { state, api, teardown }
  }
  return { core, factLog, counters, openRound, close: () => broker.closeTransport() }
}

const SSO_FLOW = {
  kind: 'external_flow',
  flow: {
    label: 'sso',
    steps: [
      {
        request: {
          method: 'POST',
          url: '/login',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ sso: 'x' }),
        },
        capture: { kind: 'set_cookie' },
      },
    ],
  },
} as const

/** The run fact a round hop recorded (looked up by the host fact-log id the round exchange carries). */
function factOf(log: HostFactLog, exchangeId: string): Readonly<HostExchangeFact> {
  const fact = log.getExchange(exchangeId)
  assert.ok(fact, `no run fact for ${exchangeId}`)
  return fact
}

describe('RSR-W0 P1 #6: live host-persona hops resolve to their round-end tombstone', () => {
  it('persona_login (base vault actor) and external flow (null actor) hops attribute to their tombstones', async t => {
    const h = liveProveCore()
    t.after(h.close)
    const r1 = h.openRound()
    const g0 = await r1.api.loginAs({ kind: 'persona_login', persona: 'alice' }, r1.state.signal)
    const sso = await r1.api.loginAs(SSO_FLOW, r1.state.signal)
    assert.equal(g0.id, 'alice#g0')
    assert.equal(sso.id, 'auth-handshake:sso')
    const notesG0 = await dispatchExchange(h.core, r1.state, g0.id, { url: '/api/notes' })
    const notesSso = await dispatchExchange(h.core, r1.state, sso.id, { url: '/api/notes' })
    // Negative controls on the same run log: a static persona hop and an anonymous hop.
    const notesStatic = await dispatchExchange(h.core, r1.state, 'alice', { url: '/api/notes' })
    const publicAnon = await dispatchExchange(h.core, r1.state, 'anonymous', { url: '/public' })
    assert.equal(notesG0.status, 200)
    assert.equal(notesSso.status, 200)
    assert.match(String(notesSso.responseBody), /tenant-x/, 'the external sign-in rode its own jar')
    r1.teardown()

    // The live egress recorded each host hop under its TRANSPORT actor, never the host persona id.
    const fG0 = factOf(h.factLog, notesG0.exchangeId)
    const fSso = factOf(h.factLog, notesSso.exchangeId)
    assert.equal(fG0.actor, 'alice', 'a generation rides the base vault persona on the wire')
    assert.equal(fSso.actor, null, 'an external flow rides the anonymous principal on its own jar')
    assert.equal(h.counters.get(HOST_PERSONA_FACT_ATTRIBUTED_COUNTER), 2)

    // Round end tombstoned both sign-ins with their attribution metadata.
    const tomb = (id: string) => {
      const slot = h.core.hostPersonaSessions.get(id)
      assert.ok(slot?.kind === 'tombstone', `${id} is tombstoned`)
      return slot.incarnation
    }
    const tG0 = tomb(g0.id)
    const tSso = tomb(sso.id)
    assert.equal(tG0.tenant, 'tenant-a')
    assert.ok(tG0.fingerprint !== null && tSso.fingerprint !== null)
    assert.ok(tG0.creationSeq < fG0.seq && tSso.creationSeq < fSso.seq)

    const grants = priorRunGrantsOf(h.core, []).priorRunGrants
    const grantOf = (id: string) => grants.find(g => g.exchangeId === id)
    const gG0 = grantOf(fG0.exchangeId)
    assert.equal(gG0?.actorPersona, g0.id, 'resolved to the generation, not the base vault actor')
    assert.equal(gG0?.actorTenant, 'tenant-a', 'the tombstone keeps the real tenant (never null)')
    assert.equal(gG0?.actorRole, 'member')
    assert.ok(gG0?.credentialFingerprint, 'the hop keeps a credential fingerprint')
    const gSso = grantOf(fSso.exchangeId)
    assert.equal(gSso?.actorPersona, sso.id, 'an anonymous-jar hop resolves to its sign-in')
    assert.equal(gSso?.credentialFingerprint, tSso.fingerprint, 'the incarnation fingerprint')
    // Tenant-unattributed external flow (no IdP-attested principal): its tenant stays unknown, never invented.
    assert.equal(gSso?.actorTenant, null)

    // Clean twins: hops that never rode a host persona keep their own attribution (no leak, 0 FP).
    assert.equal(grantOf(notesStatic.exchangeId)?.actorPersona, 'alice')
    assert.equal(grantOf(notesStatic.exchangeId)?.actorTenant, 'tenant-a')
    const anonGrant = grantOf(publicAnon.exchangeId)
    assert.ok(anonGrant, 'the anonymous hop is on the run log')
    assert.notEqual(anonGrant.actorPersona, g0.id)
    assert.notEqual(anonGrant.actorPersona, sso.id)
  })
})
