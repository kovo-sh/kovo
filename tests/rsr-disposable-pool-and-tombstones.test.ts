/**
 * RSR-W0 (`DECISION: RSR-EXEC: a + b`, non-kernel): round-owned host sign-ins never leak across the round boundary
 * (Rung-1, < 5s, defensive clean-twin QA over the real run-scoped prove host core and recorded exchanges).
 *
 * Tombstones: a `persona_login` generation (`<persona>#g<n>`) registered by round 1 becomes a non-sendable tombstone at
 * round end. A stale handle or a replay of it fails closed on every host path (the run core's `sendFn`, the dispatch
 * persona gate, round persona listing, `passwordCanary` custody) and never reaches the transport as an unknown static
 * persona; only a later round's fresh sign-in may re-occupy the id.
 *
 * Slot-normalized binding shape: round 2's fresh generation of the same persona (`#g1` vs `#g0`: same tenant + role)
 * reproduces round 1's firstSight binding shape. Rejecting clean twins pinned (0% FP): an owner or probe principal of
 * another tenant, or two distinct tenant-unattributed principals, still diverge.
 *
 * Real-wire loopback twin: a two-round `tenancy_canary` read whose prober signs in afresh each round (`org_b#g0` in
 * Round 1, `org_b#g1` in Round 2) against a 127.0.0.1 notes app, recorded in a real `HostFactLog` and judged by the
 * untouched `createKernel()` (`proveHostTestPorts`): the vulnerable app confirms (Round 2 reproduces the binding), the
 * clean twin rejects (0 FP).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  checkRoundPair,
  firstSightBindingShape,
  type FirstSightInference,
  type SettledRoundView,
} from '../src/server/verify/coding-prove/prove-auto-infer.ts'
import { openRoundAuthHandshake } from '../src/server/verify/coding-prove/prove-auth-handshake-round.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import {
  buildProveHostCore,
  dispatchPersonaOf,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { mintPasswordCanary } from '../src/server/verify/coding-prove/prove-host-mints-nonauthz.ts'
import { roundPersonasOf } from '../src/server/verify/coding-prove/prove-host-persona-sessions.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:41778'
const ALICE = { kind: 'persona_login', persona: 'alice' } as const

function harness() {
  const sent: { readonly persona: string; readonly req: RuntimeHttpRequest }[] = []
  let logins = 0
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    runId: `rsr-tombstone-${randomUUID()}`,
    targetOrigin: ORIGIN,
    send: async (persona, req) => {
      sent.push({ persona, req })
      return { status: 200, headers: {}, body: '' }
    },
    endSession: () => {},
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    credentialVault: {
      kind: 'bound',
      personaLoginUniverse: () => 'round_universe',
      loginPersona: async () => {
        const headers = { cookie: `sid=rsr-tombstone-session-${logins++}` }
        return { kind: 'mint_unconfirmed', headers, exchange: { kind: 'no_liveness_read' } }
      },
      stepUpFactorCode: () => null,
      personaLoginOrigins: () => new Set(),
      vaultSecret: () => null,
    },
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
    const first = state.deferred.length
    const api = openRoundAuthHandshake(core, state, {})
    const teardown = () => {
      for (const fn of state.deferred.slice(first)) fn()
    }
    return { state, api, teardown }
  }
  return { core, sent, openRound }
}

describe('RSR-W0 round-end tombstones', () => {
  it('an ended round generation is never sendable, listed, dispatched or rotated', async () => {
    const { core, sent, openRound } = harness()
    const r1 = openRound()
    const g0 = await r1.api.loginAs(ALICE, r1.state.signal)
    assert.equal(g0.id, 'alice#g0')
    const before = sent.length
    const me = {
      method: 'GET',
      url: `${ORIGIN}/me`,
      hopCustody: 'isolated_prove' as const,
      round: { kind: 'no_round', reason: 'test' } as const,
    }
    await core.sendFn(g0.id, me, r1.state.signal)
    assert.equal(sent.length, before + 1, 'live in its own round')
    r1.teardown()
    const tomb = core.hostPersonaSessions.get(g0.id)
    assert.equal(tomb?.kind, 'tombstone')
    assert.equal(tomb.incarnation.tenant, 't-a', 'the tombstone keeps the ended incarnation tenant')
    assert.ok(!core.personaMap.has(g0.id))

    const r2 = openRound()
    const stale = {
      method: 'GET',
      url: `${ORIGIN}/me`,
      hopCustody: 'isolated_prove' as const,
      round: { kind: 'no_round', reason: 'test' } as const,
    }
    await assert.rejects(core.sendFn(g0.id, stale, r2.state.signal), /never sendable again/)
    assert.equal(sent.length, before + 1, 'the stale generation never reached the transport')
    assert.throws(() => dispatchPersonaOf(core, r2.state, g0.id, 'round_dial'))
    assert.ok(!roundPersonasOf(core, r2.state).some(p => p.id === g0.id))
    const minted = mintPasswordCanary(core, r2.state, { persona: g0.id })
    assert.deepEqual(minted, { kind: 'unarmed', persona: g0.id, reason: 'unknown_persona' })

    const g1 = await r2.api.loginAs(ALICE, r2.state.signal)
    assert.equal(g1.id, 'alice#g1', 'the run allocator never reuses a tombstoned generation')
    r2.teardown()
    assert.deepEqual(
      [...core.hostPersonaSessions.values()].map(s => s.kind),
      ['tombstone', 'tombstone'],
    )
  })

  it('a later round fresh sign-in re-occupies a tombstoned id; a live id is never overwritten', async () => {
    const { core, openRound } = harness()
    // The allocator's next id is already tombstoned (an ended round's sign-in of the same id).
    core.runLedger.nextHandshakeGenerationOrdinal('alice')
    const ended = {
      tenant: 't-a',
      role: 'member',
      fingerprint: 'fp-old',
      creationSeq: 0,
      previous: null,
    }
    core.hostPersonaSessions.set('alice#g1', { kind: 'tombstone', incarnation: ended })
    const r = openRound()
    const fresh = await r.api.loginAs(ALICE, r.state.signal)
    assert.equal(fresh.id, 'alice#g1')
    const slot = core.hostPersonaSessions.get('alice#g1')
    assert.ok(slot?.kind === 'registered' && slot.owner === r.state)
    assert.equal(slot.incarnation.previous, ended, 're-occupying chains the ended incarnation')
    // A still-pending reservation of another round keeps failing closed (never re-occupied).
    const other = openRound()
    core.hostPersonaSessions.set('alice#g2', {
      kind: 'pending',
      owner: other.state,
      previous: null,
    })
    await assert.rejects(r.api.loginAs(ALICE, r.state.signal), /already registered/)
    r.teardown()
    other.teardown()
  })
})

const TENANT: Readonly<Record<string, string | null>> = {
  'org_a#g0': 'tenant-a',
  'org_a#g1': 'tenant-a',
  org_c: 'tenant-c',
  'org_b#g0': 'tenant-b',
  'org_b#g1': 'tenant-b',
  org_d: 'tenant-d',
  'sso:x': null,
  'sso:y': null,
}

let seq = 0
function ex(
  over: Partial<RecordedProveExchange> & { exchangeId: string; actorPersona: string },
): RecordedProveExchange {
  const path = over.path ?? '/api/notes'
  return {
    seq: (seq += 1),
    origin: 'http://app.test',
    method: 'GET',
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: path,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: '',
    responseJson: undefined,
    actorTenant: TENANT[over.actorPersona] ?? null,
    actorRole: 'member',
    credentialFingerprint: `fp-${over.actorPersona}`,
    usedHandles: [],
    ...over,
  }
}

/** One settled first-sight round: `owner` creates the object, `prober` probes it. */
function roundOf(owner: string, prober: string, id: string): SettledRoundView {
  const create = ex({
    exchangeId: 'create',
    actorPersona: owner,
    method: 'POST',
    status: 201,
    responseBody: JSON.stringify({ id }),
  })
  const probe = ex({
    exchangeId: 'probe',
    actorPersona: prober,
    path: `/api/notes/${id}`,
    roleTag: 'probe',
  })
  const inferred: FirstSightInference = {
    status: 'bound',
    source: 'first_sight',
    targetObjectId: id,
    ownerPrincipal: owner,
    ownerTenant: TENANT[owner] ?? 'unattributed',
    firstSeenSeq: 1,
    usedAtSeq: 2,
    sourceExchangeId: 'create',
    anchorExchangeId: 'create',
    sourcePlane: 'json_leaf',
    probeSlot: 'path',
  }
  return {
    confirmed: true,
    exchanges: [create, probe],
    firstSight: { inferred, precedence: 'first_sight' },
  }
}

describe('RSR-W0 firstSightBindingShape normalizes principals by (tenant, role) slot', () => {
  const isolation = { deletePreProbeArm: false, quietWindow: null }

  it('fresh per-round generations of the same owner and prober reproduce the binding', () => {
    const r1 = roundOf('org_a#g0', 'org_b#g0', 'n-7f3a9c2e41')
    const r2 = roundOf('org_a#g1', 'org_b#g1', 'n-55d0e1aa02')
    assert.equal(firstSightBindingShape(r1), firstSightBindingShape(r2))
    assert.deepEqual(checkRoundPair(r1, r2, isolation), { diff: null, bindingDiverged: false })
  })

  it('clean twins still diverge: another owner tenant, another probe tenant, another role', () => {
    const r1 = roundOf('org_a#g0', 'org_b#g0', 'n-7f3a9c2e41')
    const twins = [
      roundOf('org_c', 'org_b#g1', 'n-55d0e1aa02'),
      roundOf('org_a#g1', 'org_d', 'n-55d0e1aa02'),
      (() => {
        const r = roundOf('org_a#g1', 'org_b#g1', 'n-55d0e1aa02')
        const [create, probe] = r.exchanges
        return { ...r, exchanges: [{ ...create!, actorRole: 'admin' }, probe!] }
      })(),
    ]
    for (const r2 of twins) {
      assert.notEqual(firstSightBindingShape(r1), firstSightBindingShape(r2))
      assert.equal(checkRoundPair(r1, r2, isolation).bindingDiverged, true)
    }
  })

  it('tenant-unattributed principals keep their persona id (never merged into one slot)', () => {
    const r1 = roundOf('org_a#g0', 'sso:x', 'n-7f3a9c2e41')
    const same = roundOf('org_a#g1', 'sso:x', 'n-55d0e1aa02')
    const other = roundOf('org_a#g1', 'sso:y', 'n-55d0e1aa02')
    assert.equal(firstSightBindingShape(r1), firstSightBindingShape(same))
    assert.notEqual(firstSightBindingShape(r1), firstSightBindingShape(other))
    assert.equal(checkRoundPair(r1, other, isolation).bindingDiverged, true)
  })
})

/** Notes app: `x-session` for the static persona, a `sid` cookie for host sign-ins; `clean` enforces ownership. */
async function startNotesApp(t: TestContext) {
  const sessions = new Map<string, string>([['tok-a', 'tenant-a']])
  const notes = new Map<string, { id: string; tenant: string; body: string }>()
  let clean = false
  const reply = (res: ServerResponse, status: number, value: unknown) => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(value))
  }
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string) => {
    const sid = /(?:^|; )sid=([^;]+)/.exec(String(req.headers.cookie ?? ''))?.[1] ?? ''
    const tenant = sessions.get(String(req.headers['x-session'] ?? '')) ?? sessions.get(sid)
    const url = new URL(req.url ?? '/', 'http://loopback')
    if (!tenant) return reply(res, 401, { error: 'unauthorized' })
    if (url.pathname === '/api/notes' && req.method === 'POST') {
      const note = { id: randomUUID(), tenant, body: String(JSON.parse(raw || '{}').body ?? '') }
      notes.set(note.id, note)
      return reply(res, 201, note)
    }
    if (url.pathname === '/api/notes')
      return reply(res, 200, { items: [...notes.values()].filter(n => n.tenant === tenant) })
    const note = notes.get(url.pathname.split('/')[3] ?? '')
    if (!note) return reply(res, 404, { error: 'not_found' })
    if (clean && note.tenant !== tenant) return reply(res, 403, { error: 'forbidden' })
    return reply(res, 200, note)
  }
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  t.after(
    () => new Promise<void>(resolve => (srv.closeAllConnections(), srv.close(() => resolve()))),
  )
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  /** The upstream login of `org_b`: a fresh `sid` session of tenant-b per sign-in. */
  const login = (): string => {
    const sid = `sid-b-${randomUUID()}`
    sessions.set(sid, 'tenant-b')
    return sid
  }
  return { origin: `http://127.0.0.1:${addr.port}`, login, setClean: () => void (clean = true) }
}

/**
 * Real loopback HTTP -> real `HostFactLog` (host-sealed tenant + disjoint host clock windows) -> real `CodingProveHost`
 * settlement -> untouched `createKernel()`. A host sign-in rides its broker jar: the vault login stores the minted `sid`
 * under the session key, and every hop on that jar carries it (the broker's isolated-session custody).
 */
function notesProveHost(app: Awaited<ReturnType<typeof startNotesApp>>) {
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const jars = new Map<string, string>()
  const logins: string[] = []
  let seq = 0
  let clockMs = Date.now()
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: `rsr-twin-${randomUUID()}`,
    targetOrigin: app.origin,
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const jarSid = req.session === undefined ? undefined : jars.get(req.session)
      const auth: Record<string, string> =
        jarSid !== undefined
          ? { cookie: `sid=${jarSid}` }
          : actor === 'org_a'
            ? { 'x-session': 'tok-a' }
            : {}
      const requestHeaders = { ...req.headers, ...auth }
      const body = typeof req.body === 'string' ? req.body : undefined
      const res = await fetch(url, { method: req.method, headers: requestHeaders, body, signal })
      const responseBody = await res.text()
      const responseHeaders = Object.fromEntries(res.headers)
      const exchangeId = `rsr-twin:x${++seq}`
      const startedAt = (clockMs += 10)
      factLog.recordExchange({
        exchangeId,
        origin: url.origin,
        method: req.method.toUpperCase(),
        pathAndQuery: `${url.pathname}${url.search}`,
        status: res.status,
        requestHeaders,
        rawRequestBody: body ?? null,
        responseHeaders,
        rawResponseBody: responseBody,
        actor,
        actorTenant: jarSid !== undefined ? 'tenant-b' : actor === 'org_a' ? 'tenant-a' : null,
        ...{ startedAt, endedAt: startedAt + 5, durationMs: 5 },
      })
      recordedIds.add(exchangeId)
      const headers = { ...responseHeaders, 'x-kovo-exchange-id': exchangeId }
      return { status: res.status, headers, body: responseBody }
    },
    personas: attestedPersonas([
      { id: 'org_a', tenant: 'tenant-a', role: 'member', authenticated: true, routingHeaders: {} },
      { id: 'org_b', tenant: 'tenant-b', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    credentialVault: {
      kind: 'bound',
      personaLoginUniverse: () => 'round_universe',
      loginPersona: async (_persona, sessionKey) => {
        const sid = app.login()
        jars.set(sessionKey, sid)
        logins.push(sessionKey)
        const headers = { cookie: `sid=${sid}` }
        return { kind: 'mint_unconfirmed', headers, exchange: { kind: 'no_liveness_read' } }
      },
      stepUpFactorCode: () => null,
      personaLoginOrigins: () => new Set(),
      vaultSecret: () => null,
    },
  })
  return { host, logins }
}

describe('RSR-W0 real-wire loopback twin: per-round fresh sign-ins reproduce the firstSight binding', () => {
  const script = `
    const created = (await (await kovo.http('org_a', { method: 'POST', url: '/api/notes', json: { body: 'a' } })).json());
    await kovo.http('org_a', { method: 'GET', url: '/api/notes/' + created.id });
    const b = await kovo.users.anon.loginAs(kovo.users.all.find(u => u.id === 'org_b'));
    await kovo.http(b.id, { method: 'POST', url: '/api/notes', json: { body: 'b' } });
    kovo.bind({ attackerBaseline: await kovo.http(b.id, { method: 'GET', url: '/api/notes' }) });
    await kovo.diff({ probe: () => kovo.http(b.id, { method: 'GET', url: '/api/notes/' + created.id }) });
  `
  const read = { oracle: 'tenancy_canary', mode: 'read', script } as const

  it('vulnerable: org_b#g0 and org_b#g1 bind the same slot and the kernel confirms', async t => {
    const app = await startNotesApp(t)
    const { host, logins } = notesProveHost(app)
    const out = await host.runProofScript(read)
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.equal(out.confirmed, true)
    assert.equal(logins.length, 2, 'one fresh upstream sign-in per round')
    assert.match(logins[0]!, /#g0$/)
    assert.match(logins[1]!, /#g1$/)
  })

  it('clean twin: the fresh sign-in is denied the owner note, the round rejects (0 FP)', async t => {
    const app = await startNotesApp(t)
    app.setClean()
    const out = await notesProveHost(app).host.runProofScript(read)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data', JSON.stringify(out))
  })
})
